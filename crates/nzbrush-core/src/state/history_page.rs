use super::sql::{db_err, query_rows, row_to_history, HISTORY_SELECT_COLS};
use super::{HistoryRecord, HistoryTotals, Result, StateStore};
use rusqlite::{params_from_iter, types::Value};

/// An absent list accepts everything, while an empty list matches nothing.
/// Explicit category/status filters intersect with the structured search terms.
#[derive(Default)]
pub struct HistoryFilter {
    pub categories: Option<Vec<String>>,
    pub statuses: Option<Vec<String>>,
    pub ids: Option<Vec<String>>,
    pub terms: Vec<String>,
}

pub struct HistoryPage {
    pub rows: Vec<HistoryRecord>,
    pub timeline_ids: std::collections::HashSet<String>,
    pub added_at: std::collections::HashMap<String, i64>,
    pub saved_nzbs: std::collections::HashSet<String>,
    pub totals: HistoryTotals,
    pub unfiltered: usize,
}

impl HistoryFilter {
    /// Same predicates for live post-processing rows which are not in SQLite yet.
    pub fn matches(&self, h: &HistoryRecord) -> bool {
        let accepts = |list: &Option<Vec<String>>, value: &str| {
            list.as_ref()
                .is_none_or(|v| v.iter().any(|s| s.eq_ignore_ascii_case(value)))
        };
        if !accepts(&self.categories, &h.category)
            || !accepts(&self.statuses, &h.status)
            || self
                .ids
                .as_ref()
                .is_some_and(|ids| !ids.contains(&h.nzo_id))
        {
            return false;
        }
        if self.terms.is_empty() {
            return true;
        }
        let name = h.name.to_ascii_lowercase();
        let failure = h.fail_message.to_ascii_lowercase();
        self.terms.iter().all(|term| {
            let term = term.to_ascii_lowercase();
            name.contains(&term) || failure.contains(&term)
        })
    }

    fn predicates(&self, excluded: &[String]) -> (String, Vec<Value>) {
        let mut sql = String::new();
        let mut values = Vec::new();
        // Lists occupy one parameter each even for bulk ID queries.
        for (column, list) in [
            ("category COLLATE NOCASE IN", self.categories.as_deref()),
            ("status COLLATE NOCASE IN", self.statuses.as_deref()),
            ("nzo_id IN", self.ids.as_deref()),
            ("nzo_id NOT IN", (!excluded.is_empty()).then_some(excluded)),
        ] {
            if let Some(list) = list {
                sql.push_str(&format!(" AND {column} (SELECT value FROM json_each(?))"));
                values.push(Value::Text(serde_json::json!(list).to_string()));
            }
        }
        // instr treats % and _ literally. SQLite lower/NOCASE fold ASCII like Rust's
        // to_ascii_lowercase. Bound expression depth for very long user queries.
        if self.terms.len() > 16 {
            sql.push_str(
                " AND NOT EXISTS (
                    SELECT 1 FROM json_each(?) t
                    WHERE instr(lower(history.name), lower(t.value)) = 0
                      AND instr(lower(history.fail_message), lower(t.value)) = 0
                 )",
            );
            values.push(Value::Text(serde_json::json!(self.terms).to_string()));
        } else {
            for term in &self.terms {
                sql.push_str(" AND (instr(lower(name), ?) OR instr(lower(fail_message), ?))");
                let needle = Value::Text(term.to_ascii_lowercase());
                values.push(needle.clone());
                values.push(needle);
            }
        }
        (sql, values)
    }
}

impl StateStore {
    /// One read snapshot for the selected archive view, filtered totals and stable page.
    /// Only the requested rows have logs, telemetry and secrets materialized.
    pub fn history_page(
        &self,
        archived: Option<bool>,
        filter: &HistoryFilter,
        excluded: &[String],
        start: usize,
        limit: usize,
        now: i64,
    ) -> Result<HistoryPage> {
        let scope = match archived {
            Some(true) => "FROM history WHERE archived = 1",
            Some(false) => "FROM history WHERE archived = 0",
            None => "FROM history WHERE 1",
        };
        let (predicate, mut values) = filter.predicates(excluded);
        let from = format!("{scope}{predicate}");
        let mut conn = self.read_conn();
        let tx = conn.transaction().map_err(db_err)?;
        let totals_sql = format!(
            "SELECT COUNT(*), COALESCE(MAX(completed),0),
            COALESCE(SUM(bytes),0),
            COALESCE(SUM(bytes) FILTER (WHERE completed >= ?),0),
            COALESCE(SUM(bytes) FILTER (WHERE completed >= ?),0),
            COALESCE(SUM(bytes) FILTER (WHERE completed >= ?),0) {from}"
        );
        let cutoffs = [1, 7, 30].map(|days| Value::Integer(now.saturating_sub(days * 86_400)));
        let totals = tx
            .query_row(
                &totals_sql,
                params_from_iter(cutoffs.iter().chain(values.iter())),
                |r| {
                    Ok(HistoryTotals {
                        count: r.get(0)?,
                        last_update: r.get::<_, i64>(1)?.max(0),
                        bytes: r.get::<_, i64>(2)? as u64,
                        day_bytes: r.get::<_, i64>(3)? as u64,
                        week_bytes: r.get::<_, i64>(4)? as u64,
                        month_bytes: r.get::<_, i64>(5)? as u64,
                    })
                },
            )
            .map_err(db_err)?;
        let unfiltered = if predicate.is_empty() {
            totals.count
        } else {
            tx.query_row(&format!("SELECT COUNT(*) {scope}"), [], |r| r.get(0))
                .map_err(db_err)?
        };
        let mut rows = if limit == 0 || start >= totals.count {
            Vec::new()
        } else {
            let sql = format!(
                "SELECT {HISTORY_SELECT_COLS} {from} ORDER BY completed DESC, nzo_id LIMIT ? OFFSET ?"
            );
            values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
            values.push(Value::Integer(i64::try_from(start).unwrap_or(i64::MAX)));
            query_rows(&tx, &sql, params_from_iter(values.iter()), row_to_history)?
        };
        // One indexed lookup per page without loading the (potentially large) XML.
        let mut timeline_ids = std::collections::HashSet::new();
        let mut added_at = std::collections::HashMap::new();
        let mut saved_nzbs = std::collections::HashSet::new();
        if !rows.is_empty() {
            let ids: Vec<_> = rows.iter().map(|r| &r.nzo_id).collect();
            let ids =
                serde_json::to_string(&ids).map_err(|e| super::NzbError::Storage(e.to_string()))?;
            timeline_ids.extend(query_rows(
                &tx,
                "SELECT t.nzo_id FROM json_each(?1) x JOIN history_timelines t ON t.nzo_id=x.value",
                [&ids],
                |r| r.get::<_, String>(0),
            )?);
            // A retained job can still supply its enqueue time after payload cleanup.
            for (id, created_at, saved) in query_rows(
                &tx,
                "SELECT j.nzo_id, j.created_at,
                        j.status IN ('Completed','Failed') AND p.nzo_id IS NOT NULL
                 FROM json_each(?1) x JOIN jobs j ON j.nzo_id=x.value
                 LEFT JOIN job_payloads p ON p.nzo_id=j.nzo_id",
                [ids],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )? {
                if saved {
                    saved_nzbs.insert(id.clone());
                }
                added_at.insert(id, created_at);
            }
        }
        tx.commit().map_err(db_err)?;
        drop(conn);
        // Older failure writers attached zero-filled summaries to traces.
        // Partial publications have real stage timings even when status is Failed.
        for row in &mut rows {
            if row.status == "Failed"
                && row.stage_timings.is_none()
                && timeline_ids.contains(&row.nzo_id)
            {
                row.perf_telemetry = None;
            }
        }
        Ok(HistoryPage {
            timeline_ids,
            added_at,
            saved_nzbs,
            rows: rows.into_iter().map(|h| self.resolve_history(h)).collect(),
            totals,
            unfiltered,
        })
    }
}
