//! SecretStore protection, reference reuse, and post-commit reclamation helpers for `StateStore`.

use super::sql::{db_err, extract_nzb_head_secret_refs};
use super::StateStore;
use crate::config::secret_store::{extract_secret_refs_from_text, is_secret_ref, SecretStore};
use crate::error::Result;
use crate::nzb::{rewrite_nzb_meta_passwords, NzbMetaRewriteAction};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{HashMap, HashSet};

pub(super) const JOB_PAYLOAD_SECRET_REFS_META_KEY: &str = "job_payload_secret_refs_v1";

/// One-time backfill of `job_payload_secret_refs` for pre-upgrade databases (or restored legacy
/// backups) using fast `<head>`-only scanning. Subsequent opens short-circuit on `state_meta`
/// without touching `job_payloads`.
pub(super) fn backfill_job_payload_secret_refs_if_needed(conn: &Connection) -> Result<()> {
    let done: Option<i64> = conn
        .query_row(
            "SELECT value FROM state_meta WHERE key = ?1",
            params![JOB_PAYLOAD_SECRET_REFS_META_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    if done == Some(1) {
        return Ok(());
    }
    let tx = conn.unchecked_transaction().map_err(db_err)?;
    tx.execute("DELETE FROM job_payload_secret_refs", [])
        .map_err(db_err)?;
    {
        let mut select = tx
            .prepare("SELECT nzo_id, nzb_xml FROM job_payloads")
            .map_err(db_err)?;
        let mut insert = tx
            .prepare(
                "INSERT OR IGNORE INTO job_payload_secret_refs (nzo_id, secret_ref)
                 VALUES (?1, ?2)",
            )
            .map_err(db_err)?;
        let mut rows = select.query([]).map_err(db_err)?;
        let mut refs = HashSet::new();
        while let Some(r) = rows.next().map_err(db_err)? {
            let nzo_id: String = r.get(0).map_err(db_err)?;
            let nzb_xml = r.get::<_, super::payload::Xml>(1).map_err(db_err)?.0;
            refs.clear();
            extract_nzb_head_secret_refs(&nzb_xml, &mut refs);
            for secret_ref in &refs {
                insert
                    .execute(params![&nzo_id, secret_ref])
                    .map_err(db_err)?;
            }
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO state_meta (key, value) VALUES (?1, 1)",
        params![JOB_PAYLOAD_SECRET_REFS_META_KEY],
    )
    .map_err(db_err)?;
    tx.commit().map_err(db_err)?;
    Ok(())
}

/// Protect any non-empty, non-`sec:` password metadata values inside `nzb_xml`
/// (`<meta type="password">`, `<meta type="retry_password">`, `<meta type="retry_password_*">`)
/// into `SecretStore` before writing to SQLite.
pub(super) fn protect_nzb_xml(secret_store: Option<&SecretStore>, nzb_xml: &str) -> Result<String> {
    let mut ignored = Vec::new();
    protect_nzb_xml_reusing(secret_store, None, &[], nzb_xml, &mut ignored)
}

/// Protect an optional password column for SQLite while reusing `existing_ref` when unchanged.
///
/// Any replaced or cleared `sec:<id>` reference from `existing_ref` is appended to
/// `reclaim_candidates` so the caller can reclaim it AFTER the SQLite write commits.
pub(super) fn protect_password_reusing(
    secret_store: Option<&SecretStore>,
    existing_ref: Option<&str>,
    new_pw: Option<&str>,
    reclaim_candidates: &mut Vec<String>,
) -> Result<Option<String>> {
    let existing_sec = existing_ref.map(str::trim).filter(|r| is_secret_ref(r));
    match new_pw {
        None => {
            if let Some(old) = existing_sec {
                reclaim_candidates.push(old.to_string());
            }
            Ok(None)
        }
        Some("") => {
            if let Some(old) = existing_sec {
                reclaim_candidates.push(old.to_string());
            }
            Ok(Some(String::new()))
        }
        Some(s) if is_secret_ref(s) => {
            if let Some(old) = existing_sec {
                if old != s {
                    reclaim_candidates.push(old.to_string());
                }
            }
            Ok(Some(s.to_string()))
        }
        Some(s) => match secret_store {
            Some(ss) => {
                let (new_ref, old_ref) = ss.reuse_or_put_secret(existing_sec, s)?;
                if let Some(old) = old_ref {
                    reclaim_candidates.push(old);
                }
                Ok(Some(new_ref))
            }
            None => Ok(Some(s.to_string())),
        },
    }
}

/// Protect password-bearing `<meta>` elements in `nzb_xml`, reusing any existing `sec:<id>`
/// references from `existing_raw_xml` or `extra_reuse_refs` whose stored plaintext matches.
///
/// Any `sec:<id>` reference present in `existing_raw_xml` that is no longer referenced in the
/// resulting XML is pushed onto `reclaim_candidates` for post-commit reclamation.
pub(super) fn protect_nzb_xml_reusing(
    secret_store: Option<&SecretStore>,
    existing_raw_xml: Option<&str>,
    extra_reuse_refs: &[&str],
    nzb_xml: &str,
    reclaim_candidates: &mut Vec<String>,
) -> Result<String> {
    protect_nzb_xml_tracking(
        secret_store,
        existing_raw_xml,
        extra_reuse_refs,
        nzb_xml,
        reclaim_candidates,
        None,
    )
}

// Track only freshly allocated references, including partial work if a later
// metadata write fails. Caller-owned and reused references must survive rollback.
pub(super) fn protect_nzb_xml_tracking(
    secret_store: Option<&SecretStore>,
    existing_raw_xml: Option<&str>,
    extra_reuse_refs: &[&str],
    nzb_xml: &str,
    reclaim_candidates: &mut Vec<String>,
    mut created: Option<&mut Vec<String>>,
) -> Result<String> {
    let mut old_xml_refs: HashSet<String> = HashSet::new();
    let mut by_key_existing: HashMap<String, String> = HashMap::new();
    if let Some(raw_old) = existing_raw_xml.filter(|s| !s.is_empty()) {
        extract_nzb_head_secret_refs(raw_old, &mut old_xml_refs);
        let _ = rewrite_nzb_meta_passwords(raw_old, |meta_type, value| {
            if let Some(v) = value.filter(|s| is_secret_ref(s)) {
                by_key_existing.insert(meta_type.to_ascii_lowercase(), v.to_string());
            }
            Ok(NzbMetaRewriteAction::Keep)
        });
    }

    let Some(ss) = secret_store else {
        return Ok(nzb_xml.to_string());
    };
    if nzb_xml.is_empty() {
        reclaim_candidates.extend(old_xml_refs);
        return Ok(String::new());
    }

    // Build candidate pool of reusable refs (existing XML refs + caller hints, e.g. jobs.password).
    let mut reuse_pool: Vec<String> = Vec::new();
    for &hint in extra_reuse_refs {
        let trimmed = hint.trim();
        if is_secret_ref(trimmed) && !reuse_pool.iter().any(|r| r == trimmed) {
            reuse_pool.push(trimmed.to_string());
        }
    }
    for r in &old_xml_refs {
        if !reuse_pool.iter().any(|existing| existing == r) {
            reuse_pool.push(r.clone());
        }
    }

    let mut used_refs: HashSet<String> = HashSet::new();
    let rewritten = rewrite_nzb_meta_passwords(nzb_xml, |meta_type, value| match value {
        None => Ok(NzbMetaRewriteAction::Keep),
        Some(s) if is_secret_ref(s) => {
            used_refs.insert(s.to_string());
            Ok(NzbMetaRewriteAction::Keep)
        }
        Some(s) => {
            let key_lower = meta_type.to_ascii_lowercase();
            // Prefer exact-key match first, then any matching ref in the reuse pool (so moving a
            // password between `<meta type="password">`, `retry_password`, and `jobs.password`
            // creates zero duplicate entries).
            let mut matched_existing: Option<String> = None;
            if let Some(key_ref) = by_key_existing.get(&key_lower) {
                if ss.get_secret(key_ref)?.as_deref() == Some(s) {
                    matched_existing = Some(key_ref.clone());
                }
            }
            if matched_existing.is_none() {
                for cand in &reuse_pool {
                    if ss.get_secret(cand)?.as_deref() == Some(s) {
                        matched_existing = Some(cand.clone());
                        break;
                    }
                }
            }
            let (chosen_ref, _) = ss.reuse_or_put_secret(matched_existing.as_deref(), s)?;
            if matched_existing.as_ref() != Some(&chosen_ref) {
                if let Some(refs) = created.as_deref_mut() {
                    refs.push(chosen_ref.clone());
                }
            }
            if !reuse_pool.iter().any(|r| r == &chosen_ref) {
                reuse_pool.push(chosen_ref.clone());
            }
            used_refs.insert(chosen_ref.clone());
            Ok(NzbMetaRewriteAction::Replace(chosen_ref))
        }
    })?;

    for old in old_xml_refs {
        if !used_refs.contains(&old) {
            reclaim_candidates.push(old);
        }
    }
    Ok(rewritten)
}

fn push_opt_refs(val: Option<String>, out: &mut Vec<String>) {
    if let Some(s) = val {
        let mut set = HashSet::new();
        extract_secret_refs_from_text(&s, &mut set);
        out.extend(set);
    }
}

fn push_opt_nzb_head_refs(val: Option<String>, out: &mut Vec<String>) {
    if let Some(s) = val {
        let mut set = HashSet::new();
        extract_nzb_head_secret_refs(&s, &mut set);
        out.extend(set);
    }
}

fn collect_payload_index_refs_for_nzo(
    conn: &Connection,
    nzo_id: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    let mut stmt = conn
        .prepare_cached("SELECT secret_ref FROM job_payload_secret_refs WHERE nzo_id = ?1")
        .map_err(db_err)?;
    let mut rows = stmt.query(params![nzo_id]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        out.push(r.get::<_, String>(0).map_err(db_err)?);
    }
    Ok(())
}

/// Collect all `sec:<id>` refs associated with a job row across `jobs`, `job_payload_secret_refs`,
/// `pending_fetches`, and `retry_sources` BEFORE deletion or replacement.
pub(super) fn collect_job_secret_refs_on_conn(
    conn: &Connection,
    nzo_id: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    if let Some((pw, idx_pw, fail_url, inline_xml)) = conn
        .query_row(
            "SELECT password, indexer_password, failure_url, nzb_xml FROM jobs WHERE nzo_id = ?1",
            params![nzo_id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?
    {
        push_opt_refs(pw, out);
        push_opt_refs(idx_pw, out);
        push_opt_refs(fail_url, out);
        push_opt_nzb_head_refs(inline_xml, out);
    }
    collect_payload_index_refs_for_nzo(conn, nzo_id, out)?;
    for table in ["pending_fetches", "retry_sources"] {
        let sql = format!("SELECT raw_url, opts_json FROM {table} WHERE nzo_id = ?1");
        if let Some((raw_url, opts_json)) = conn
            .query_row(&sql, params![nzo_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .optional()
            .map_err(db_err)?
        {
            push_opt_refs(Some(raw_url), out);
            push_opt_refs(Some(opts_json), out);
        }
    }
    Ok(())
}

/// Collect all `sec:<id>` refs associated with a `history` row (plus its terminal `jobs`
/// secret columns, `retry_sources`, `pending_fetches`, and indexed `job_payload_secret_refs`
/// rows) BEFORE deleting that history row.
pub(super) fn collect_history_secret_refs_on_conn(
    conn: &Connection,
    nzo_id: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    if let Some((pw, fail_url)) = conn
        .query_row(
            "SELECT password, failure_url FROM history WHERE nzo_id = ?1",
            params![nzo_id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?
    {
        push_opt_refs(pw, out);
        push_opt_refs(fail_url, out);
    }
    if let Some((pw, idx_pw, fail_url, inline_xml)) = conn
        .query_row(
            "SELECT password, indexer_password, failure_url, nzb_xml
             FROM jobs
             WHERE nzo_id = ?1
               AND status IN ('Completed', 'Failed', 'Deleted')",
            params![nzo_id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?
    {
        push_opt_refs(pw, out);
        push_opt_refs(idx_pw, out);
        push_opt_refs(fail_url, out);
        push_opt_nzb_head_refs(inline_xml, out);
    }
    for table in ["retry_sources", "pending_fetches"] {
        let sql = format!("SELECT raw_url, opts_json FROM {table} WHERE nzo_id = ?1");
        if let Some((raw_url, opts_json)) = conn
            .query_row(&sql, params![nzo_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .optional()
            .map_err(db_err)?
        {
            push_opt_refs(Some(raw_url), out);
            push_opt_refs(Some(opts_json), out);
        }
    }
    collect_payload_index_refs_for_nzo(conn, nzo_id, out)?;
    Ok(())
}

/// Collect candidate `sec:<id>` refs that `purge_history` is about to remove.
pub(super) fn collect_purge_history_secret_refs_on_conn(
    conn: &Connection,
    out: &mut Vec<String>,
) -> Result<()> {
    {
        let mut stmt = conn
            .prepare("SELECT password, failure_url FROM history WHERE archived = 0")
            .map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            push_opt_refs(r.get(0).map_err(db_err)?, out);
            push_opt_refs(r.get(1).map_err(db_err)?, out);
        }
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT password, indexer_password, failure_url, nzb_xml
                 FROM jobs
                 WHERE nzo_id IN (SELECT nzo_id FROM history WHERE archived = 0)
                   AND status IN ('Completed', 'Failed', 'Deleted')",
            )
            .map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            push_opt_refs(r.get(0).map_err(db_err)?, out);
            push_opt_refs(r.get(1).map_err(db_err)?, out);
            push_opt_refs(r.get(2).map_err(db_err)?, out);
            push_opt_nzb_head_refs(r.get(3).map_err(db_err)?, out);
        }
    }
    for table in ["retry_sources", "pending_fetches"] {
        let sql = format!(
            "SELECT raw_url, opts_json FROM {table}
             WHERE nzo_id IN (SELECT nzo_id FROM history WHERE archived = 0)"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            push_opt_refs(r.get(0).map_err(db_err)?, out);
            push_opt_refs(r.get(1).map_err(db_err)?, out);
        }
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT secret_ref FROM job_payload_secret_refs
                 WHERE (
                     nzo_id IN (SELECT nzo_id FROM history WHERE archived = 0)
                     AND NOT EXISTS (
                         SELECT 1 FROM jobs
                         WHERE jobs.nzo_id = job_payload_secret_refs.nzo_id
                           AND jobs.status NOT IN ('Completed', 'Failed', 'Deleted')
                     )
                 ) OR NOT EXISTS (
                     SELECT 1 FROM jobs WHERE jobs.nzo_id = job_payload_secret_refs.nzo_id
                 )",
            )
            .map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            out.push(r.get::<_, String>(0).map_err(db_err)?);
        }
    }
    Ok(())
}

/// Collect `pending_fetches` refs for `nzo_id` before deleting that row.
pub(super) fn collect_pending_fetch_refs_on_conn(
    conn: &Connection,
    nzo_id: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    if let Some((raw_url, opts_json)) = conn
        .query_row(
            "SELECT raw_url, opts_json FROM pending_fetches WHERE nzo_id = ?1",
            params![nzo_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(db_err)?
    {
        push_opt_refs(Some(raw_url), out);
        push_opt_refs(Some(opts_json), out);
    }
    Ok(())
}

/// Collect `rss_items.url_secret_ref` values for `feed_name` before clearing that feed's items.
pub(super) fn collect_rss_feed_secret_refs_on_conn(
    conn: &Connection,
    feed_name: &str,
    out: &mut Vec<String>,
) -> Result<()> {
    let mut stmt = conn
        .prepare(
            "SELECT url_secret_ref FROM rss_items
             WHERE feed_name = ?1 AND url_secret_ref IS NOT NULL",
        )
        .map_err(db_err)?;
    let mut rows = stmt.query(params![feed_name]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        push_opt_refs(r.get(0).map_err(db_err)?, out);
    }
    Ok(())
}

fn scan_column_refs(
    conn: &Connection,
    sql: &str,
    col_count: usize,
    out: &mut HashSet<String>,
) -> Result<()> {
    let mut stmt = conn.prepare(sql).map_err(db_err)?;
    let mut rows = stmt.query([]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        for idx in 0..col_count {
            if let Some(val) = r.get::<_, Option<String>>(idx).map_err(db_err)? {
                extract_secret_refs_from_text(&val, out);
            }
        }
    }
    Ok(())
}

const SECRET_REF_EXISTS_QUERIES: [&str; 7] = [
    "SELECT 1 FROM job_payload_secret_refs WHERE secret_ref = ?1 LIMIT 1",
    "SELECT 1 FROM jobs WHERE password = ?1 OR indexer_password = ?1 OR failure_url = ?1 LIMIT 1",
    "SELECT 1 FROM history WHERE password = ?1 OR failure_url = ?1 LIMIT 1",
    "SELECT 1 FROM rss_items WHERE url_secret_ref = ?1 LIMIT 1",
    "SELECT 1 FROM pending_fetches WHERE instr(raw_url, ?1) > 0 OR instr(opts_json, ?1) > 0 LIMIT 1",
    "SELECT 1 FROM retry_sources WHERE instr(raw_url, ?1) > 0 OR instr(opts_json, ?1) > 0 LIMIT 1",
    "SELECT 1 FROM jobs WHERE nzb_xml IS NOT NULL AND instr(nzb_xml, ?1) > 0 LIMIT 1",
];

/// Fast targeted check for whether a single `sec:<id>` reference is still referenced anywhere
/// in SQLite. Uses `idx_job_payload_secret_refs_ref` and never reads `job_payloads.nzb_xml`.
pub(super) fn is_secret_ref_referenced_in_conn(
    conn: &Connection,
    secret_ref: &str,
) -> Result<bool> {
    for sql in SECRET_REF_EXISTS_QUERIES {
        let mut stmt = conn.prepare_cached(sql).map_err(db_err)?;
        let found: Option<i64> = stmt
            .query_row(params![secret_ref], |r| r.get(0))
            .optional()
            .map_err(db_err)?;
        if found.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn collect_all_referenced_secret_refs_on_conn(conn: &Connection) -> Result<HashSet<String>> {
    let mut live = HashSet::new();
    scan_column_refs(
        conn,
        "SELECT password, indexer_password, failure_url FROM jobs",
        3,
        &mut live,
    )?;
    {
        let mut stmt = conn
            .prepare("SELECT nzb_xml FROM jobs WHERE nzb_xml IS NOT NULL")
            .map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            if let Some(xml) = r.get::<_, Option<String>>(0).map_err(db_err)? {
                extract_nzb_head_secret_refs(&xml, &mut live);
            }
        }
    }
    scan_column_refs(
        conn,
        "SELECT password, failure_url FROM history",
        2,
        &mut live,
    )?;
    scan_column_refs(
        conn,
        "SELECT raw_url, opts_json FROM pending_fetches",
        2,
        &mut live,
    )?;
    scan_column_refs(
        conn,
        "SELECT raw_url, opts_json FROM retry_sources",
        2,
        &mut live,
    )?;
    scan_column_refs(
        conn,
        "SELECT url_secret_ref FROM rss_items WHERE url_secret_ref IS NOT NULL",
        1,
        &mut live,
    )?;
    {
        let mut stmt = conn
            .prepare("SELECT DISTINCT secret_ref FROM job_payload_secret_refs")
            .map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        while let Some(r) = rows.next().map_err(db_err)? {
            live.insert(r.get::<_, String>(0).map_err(db_err)?);
        }
    }
    Ok(live)
}

impl StateStore {
    /// Scan every SQLite table capable of holding `sec:<id>` references (using the indexed
    /// `job_payload_secret_refs` table rather than reading `job_payloads.nzb_xml`) and return
    /// the full set of currently referenced secret keys.
    pub fn collect_all_referenced_secret_refs(&self) -> Result<HashSet<String>> {
        let conn = self.conn.lock();
        collect_all_referenced_secret_refs_on_conn(&conn)
    }

    /// Reclaim any candidate `sec:<id>` references that are no longer referenced by ANY row in
    /// SQLite. Always invoke AFTER the mutating SQLite transaction has committed and released
    /// `self.conn`.
    pub(super) fn reclaim_unreferenced_secret_refs(&self, candidates: &[String]) {
        if candidates.is_empty() {
            return;
        }
        let Some(ref ss) = self.secret_store else {
            return;
        };
        let mut unique: Vec<String> = Vec::new();
        for c in candidates {
            let trimmed = c.trim();
            if is_secret_ref(trimmed) && !unique.iter().any(|u| u == trimmed) {
                unique.push(trimmed.to_string());
            }
        }
        if unique.is_empty() {
            return;
        }
        let to_remove: Vec<String> = {
            let conn = self.conn.lock();
            if unique.len() <= 8 {
                let mut unreferenced = Vec::new();
                for candidate in unique {
                    match is_secret_ref_referenced_in_conn(&conn, &candidate) {
                        Ok(false) => unreferenced.push(candidate),
                        Ok(true) => {}
                        Err(_) => return,
                    }
                }
                unreferenced
            } else {
                let Ok(live) = collect_all_referenced_secret_refs_on_conn(&conn) else {
                    return;
                };
                unique.into_iter().filter(|r| !live.contains(r)).collect()
            }
        };
        if !to_remove.is_empty() {
            let _ = ss.remove_secrets_batch(&to_remove);
        }
    }

    /// Execute `f` and reclaim any unreferenced candidate `sec:<id>` refs ONLY if `f` returns `Ok`.
    pub(super) fn with_secret_reclaim<T>(
        &self,
        f: impl FnOnce(&mut Vec<String>) -> Result<T>,
    ) -> Result<T> {
        let mut reclaim_candidates = Vec::new();
        let res = f(&mut reclaim_candidates)?;
        self.reclaim_unreferenced_secret_refs(&reclaim_candidates);
        Ok(res)
    }
}

pub(super) fn query_job_opt_col(
    conn: &Connection,
    sql: &str,
    nzo_id: &str,
) -> Result<Option<Option<String>>> {
    conn.query_row(sql, params![nzo_id], |r| r.get::<_, Option<String>>(0))
        .optional()
        .map_err(db_err)
}

/// Resolve any `sec:<uuid>` password metadata values inside `nzb_xml` back to plaintext in memory.
///
/// If a `sec:<uuid>` reference cannot be resolved (missing from `SecretStore` or no `SecretStore`
/// attached), the `<meta>` tag is removed so a raw `"sec:<uuid>"` token is never returned as a
/// password candidate.
pub(super) fn resolve_nzb_xml(secret_store: Option<&SecretStore>, nzb_xml: &str) -> String {
    if nzb_xml.is_empty() {
        return String::new();
    }
    rewrite_nzb_meta_passwords(nzb_xml, |_meta_type, value| match value {
        Some(s) if is_secret_ref(s) => {
            let resolved = secret_store
                .and_then(|ss| ss.get_secret(s).ok().flatten())
                .filter(|v| !v.is_empty());
            match resolved {
                Some(plain) => Ok(NzbMetaRewriteAction::Replace(plain)),
                None => Ok(NzbMetaRewriteAction::Remove),
            }
        }
        _ => Ok(NzbMetaRewriteAction::Keep),
    })
    .unwrap_or_else(|_| nzb_xml.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nzb::{extract_nzb_meta_password, extract_nzb_meta_passwords, parse_nzb};
    use crate::state::test_helpers::{nzb_doc_with_pw, nzb_file};
    use crate::state::{JobRecord, JobStatus, StateStore};
    use rusqlite::Connection;
    use std::sync::Arc;
    use tempfile::tempdir;

    #[test]
    fn nzb_xml_meta_passwords_protected_in_db_and_retry_merge_without_mutating_content_hash() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw_primary = "SENTINEL_PRIMARY_META_PW_01&<>";
        let pw_supp = "SENTINEL_SUPP_META_PW_02!#";

        let mut base_doc = nzb_doc_with_pw(
            "hash_base",
            pw_primary,
            vec![nzb_file(
                "archive.part01.rar",
                "m-p1",
                2,
                512,
                1_700_000_000,
            )],
        );
        base_doc.content_hash = crate::nzb::NzbDocument::compute_content_hash(&base_doc.files);
        let expected_base_hash = base_doc.content_hash.clone();

        let mut job = JobRecord::test_new("nzo_meta_pw_1", dir.path().join("work"));
        job.status = JobStatus::Failed;
        job.password = Some(pw_primary.into());
        job.content_hash = expected_base_hash.clone();
        store.insert_job(&job, &base_doc).unwrap();

        // Raw SQLite `job_payloads.nzb_xml` must store `sec:<uuid>`, never plaintext.
        {
            let raw_conn = Connection::open(&db_path).unwrap();
            let raw_xml: String = raw_conn
                .query_row(
                    "SELECT nzb_xml FROM job_payloads WHERE nzo_id = 'nzo_meta_pw_1'",
                    [],
                    |r| r.get::<_, crate::state::payload::Xml>(0).map(|v| v.0),
                )
                .unwrap();
            assert!(!raw_xml.contains(pw_primary));
            assert!(!raw_xml.contains("SENTINEL_PRIMARY_META_PW_01"));
            let raw_meta_pw = extract_nzb_meta_password(&raw_xml).unwrap();
            assert!(
                is_secret_ref(&raw_meta_pw),
                "expected sec:<uuid> in job_payloads, got {raw_meta_pw}"
            );
        }

        // Loading resolves exact plaintext password (with XML entities round-tripped) and preserves content_hash.
        let loaded_xml = store.get_job_nzb_xml("nzo_meta_pw_1").unwrap().unwrap();
        assert_eq!(
            extract_nzb_meta_password(&loaded_xml).as_deref(),
            Some(pw_primary)
        );
        let reparsed = parse_nzb(loaded_xml.as_bytes(), false).unwrap();
        assert_eq!(reparsed.document.meta.password.as_deref(), Some(pw_primary));
        assert_eq!(reparsed.document.content_hash, expected_base_hash);

        // Supplemental NZB retry merge with a second distinct `<meta type="password">`.
        let supp_doc = nzb_doc_with_pw(
            "hash_supp",
            pw_supp,
            vec![nzb_file(
                "archive.part02.rar",
                "m-p2",
                2,
                512,
                1_700_000_001,
            )],
        );
        let expected_merged_hash = crate::nzb::NzbDocument::compute_content_hash(&[
            base_doc.files[0].clone(),
            supp_doc.files[0].clone(),
        ]);
        store.merge_retry_nzb("nzo_meta_pw_1", &supp_doc).unwrap();

        // Raw DB and WAL must contain ZERO plaintext bytes for either primary or supplemental password.
        for path in [&db_path, &dir.path().join("state.db-wal")] {
            if let Ok(bytes) = std::fs::read(path) {
                let text = String::from_utf8_lossy(&bytes);
                for needle in [pw_primary, "SENTINEL_PRIMARY_META_PW_01", pw_supp] {
                    assert!(
                        !text.contains(needle),
                        "plaintext '{needle}' leaked into {}",
                        path.display()
                    );
                }
            }
        }

        // Both primary and supplemental retry passwords resolve cleanly in order and content_hash matches.
        let merged_xml = store.get_job_nzb_xml("nzo_meta_pw_1").unwrap().unwrap();
        assert_eq!(
            extract_nzb_meta_passwords(&merged_xml),
            vec![pw_primary.to_string(), pw_supp.to_string()]
        );
        let merged_doc = parse_nzb(merged_xml.as_bytes(), false).unwrap().document;
        assert_eq!(merged_doc.content_hash, expected_merged_hash);

        // Opening without matching SecretStore must drop password meta tags (never return "sec:...").
        let unattached = StateStore::open(&db_path).unwrap();
        let unattached_xml = unattached
            .get_job_nzb_xml("nzo_meta_pw_1")
            .unwrap()
            .unwrap();
        assert!(extract_nzb_meta_passwords(&unattached_xml).is_empty());
        assert!(!unattached_xml.contains("sec:"));
        let unattached_doc = parse_nzb(unattached_xml.as_bytes(), false)
            .unwrap()
            .document;
        assert_eq!(unattached_doc.meta.password, None);
        assert_eq!(unattached_doc.content_hash, expected_merged_hash);

        // Exported backup must strip password meta tags completely while keeping valid XML + files.
        let backup_path = dir.path().join("backup.db");
        store.backup_to(&backup_path).unwrap();
        let backup_bytes = std::fs::read(&backup_path).unwrap();
        let backup_text = String::from_utf8_lossy(&backup_bytes);
        for needle in [pw_primary, "SENTINEL_PRIMARY_META_PW_01", pw_supp] {
            assert!(!backup_text.contains(needle), "backup leaked {needle}");
        }
        let backup_store = StateStore::open(&backup_path).unwrap();
        let backup_xml = backup_store
            .get_job_nzb_xml("nzo_meta_pw_1")
            .unwrap()
            .unwrap();
        assert!(extract_nzb_meta_passwords(&backup_xml).is_empty());
        assert!(!backup_xml.contains("sec:"));
        let backup_doc = parse_nzb(backup_xml.as_bytes(), false).unwrap().document;
        assert_eq!(backup_doc.content_hash, expected_merged_hash);
    }

    #[test]
    fn rewrite_nzb_meta_passwords_handles_case_quotes_cdata_entities_and_extra_password_key() {
        let dir = tempdir().unwrap();
        let ss = SecretStore::open(dir.path()).unwrap();
        let raw = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Demo</meta>
    <META foo="1" TYPE='Password'>  pw&amp;1  </META>
    <meta type="RETRY_PASSWORD"><![CDATA[pw<2>]]></meta>
    <meta type="password" />
  </head>
  <file poster="p" date="1" subject="&quot;a.rar&quot; yEnc (1/1)">
    <groups><group>alt.test</group></groups>
    <segments><segment bytes="10" number="1">m1@test</segment></segments>
  </file>
</nzb>
"#;
        let protected = protect_nzb_xml(Some(&ss), raw).unwrap();
        assert!(!protected.contains("pw&amp;1"));
        assert!(!protected.contains("pw<2>"));
        let raw_pws = extract_nzb_meta_passwords(&protected);
        assert_eq!(raw_pws.len(), 2);
        assert!(raw_pws.iter().all(|p| is_secret_ref(p)));

        let resolved = resolve_nzb_xml(Some(&ss), &protected);
        assert_eq!(
            extract_nzb_meta_passwords(&resolved),
            vec!["  pw&1  ".to_string(), "pw<2>".to_string()]
        );

        let stripped = crate::nzb::strip_nzb_meta_passwords(&protected);
        assert!(extract_nzb_meta_passwords(&stripped).is_empty());
        assert!(!stripped.contains("sec:"));
        let parsed = parse_nzb(stripped.as_bytes(), false).unwrap();
        assert_eq!(parsed.document.files.len(), 1);
        assert_eq!(parsed.document.meta.title.as_deref(), Some("Demo"));
    }

    fn count_occurrences_in_credentials(secret_store: &SecretStore, needle: &str) -> usize {
        std::fs::read_to_string(secret_store.file_path())
            .map(|text| text.matches(needle).count())
            .unwrap_or(0)
    }

    #[test]
    fn history_rerun_reclaims_new_secrets_on_conflict_and_insert_failure() {
        let dir = tempdir().unwrap();
        let ss = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(dir.path().join("state.db"), Arc::clone(&ss))
                .unwrap();
        let doc = nzb_doc_with_pw(
            "hash",
            "meta_secret_8520",
            vec![nzb_file("a.rar", "mid", 1, 100, 1_700_000_000)],
        );
        let mut source = JobRecord::test_new("source", dir.path().join("source"));
        source.status = JobStatus::Completed;
        source.password = Some("job_secret_8520".into());
        store.insert_job(&source, &doc).unwrap();
        store
            .upsert_history(&crate::state::HistoryRecord::test_new(
                "source",
                "source",
                "Completed",
            ))
            .unwrap();

        // Force a primary key conflict after the eligibility check.
        assert!(store.insert_history_rerun("source", &source, &doc).is_err());
        assert!(!store
            .insert_history_rerun("missing", &source, &doc)
            .unwrap());
        for pw in ["meta_secret_8520", "job_secret_8520"] {
            assert_eq!(count_occurrences_in_credentials(&ss, pw), 1);
        }
        assert_eq!(
            store.get_job("source").unwrap().unwrap().password,
            source.password
        );
        assert!(store
            .get_job_nzb_xml("source")
            .unwrap()
            .unwrap()
            .contains("meta_secret_8520"));
    }

    #[test]
    fn p2_02_update_job_reuses_secret_ref_and_delete_reclaims_all_copies() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw1 = "SENTINEL_P2_02_PW_ONE_554433";
        let pw2 = "SENTINEL_P2_02_PW_TWO_998877";
        let nzb = nzb_doc_with_pw(
            "hash_p202",
            pw1,
            vec![nzb_file("a.rar", "m1", 1, 100, 1_700_000_000)],
        );
        let mut job = JobRecord::test_new("job_p202", dir.path().join("work"));
        job.password = Some(pw1.into());
        store.insert_job(&job, &nzb).unwrap();

        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw1),
            1,
            "insert_job must reuse one ref across jobs.password and job_payloads.nzb_xml"
        );
        let raw_ref_initial: String = Connection::open(&db_path)
            .unwrap()
            .query_row(
                "SELECT password FROM jobs WHERE nzo_id = 'job_p202'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(is_secret_ref(&raw_ref_initial));

        // Codex probe: call update_job 10 times with unchanged password -> exact same ref, 1 copy!
        for step in 0..10u64 {
            job.bytes_downloaded = step * 10;
            store.update_job(&job).unwrap();
        }
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw1), 1);
        let raw_ref_after_10: String = Connection::open(&db_path)
            .unwrap()
            .query_row(
                "SELECT password FROM jobs WHERE nzo_id = 'job_p202'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            raw_ref_after_10, raw_ref_initial,
            "update_job with unchanged password must reuse the existing sec:<uuid> reference"
        );

        // Also test a job WITHOUT nzb meta password: updating password reclaims old sentinel immediately.
        let plain_nzb = crate::state::test_helpers::nzb_doc(
            "hash_plain",
            vec![nzb_file("b.rar", "m2", 1, 100, 1_700_000_000)],
        );
        let pw_solo_1 = "SENTINEL_SOLO_PW_A_111";
        let pw_solo_2 = "SENTINEL_SOLO_PW_B_222";
        let mut solo = JobRecord::test_new("job_solo", dir.path().join("work2"));
        solo.password = Some(pw_solo_1.into());
        store.insert_job(&solo, &plain_nzb).unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_solo_1),
            1
        );
        for _ in 0..10 {
            store.update_job(&solo).unwrap();
        }
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_solo_1),
            1
        );
        solo.password = Some(pw_solo_2.into());
        store.update_job(&solo).unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_solo_1),
            0,
            "replaced job password ref must be reclaimed from credentials.json"
        );
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_solo_2),
            1
        );
        assert!(store.delete_job("job_solo").unwrap());
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_solo_2),
            0
        );

        // Changing job_p202 password to pw2 and then deleting job_p202 reclaims BOTH pw1 and pw2.
        assert!(store
            .edit_job_options("job_p202", None, None, None, Some(pw2))
            .unwrap());
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw2), 1);
        assert!(store.delete_job("job_p202").unwrap());
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw1), 0);
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw2), 0);
    }

    #[test]
    fn p2_02_shared_ref_survives_job_delete_and_reclaims_on_history_delete() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw_shared = "SENTINEL_SHARED_JOB_HIST_771122";
        let nzb = crate::state::test_helpers::nzb_doc(
            "hash_shared",
            vec![nzb_file("s.rar", "ms1", 1, 100, 1_700_000_000)],
        );
        let mut job = JobRecord::test_new("shared_1", dir.path().join("work"));
        job.password = Some(pw_shared.into());
        store.insert_job(&job, &nzb).unwrap();

        let mut hist = crate::state::HistoryRecord::test_new("shared_1", "shared_1", "Completed");
        hist.password = Some(pw_shared.into());
        store.upsert_history(&hist).unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_shared),
            1,
            "history row must reuse the job's sec:<uuid> reference"
        );

        // Deleting job MUST keep history's password resolvable!
        assert!(store.delete_job("shared_1").unwrap());
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_shared),
            1
        );
        assert_eq!(
            store
                .get_history_item("shared_1")
                .unwrap()
                .unwrap()
                .password
                .as_deref(),
            Some(pw_shared)
        );

        // Deleting history MUST reclaim the final reference!
        assert!(store.delete_history_item("shared_1").unwrap());
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_shared),
            0
        );
    }

    #[test]
    fn p2_02_rss_upsert_replace_clear_and_purge_history_reclaim_secrets() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let url_a = "https://idx.example/get?apikey=SENTINEL_RSS_A";
        let url_b = "https://idx.example/get?apikey=SENTINEL_RSS_B";
        let ref_a = secret_store.put_secret(url_a).unwrap();
        let ref_b = secret_store.put_secret(url_b).unwrap();

        let mut item = crate::state::RssItemRecord {
            feed_name: "feed1".into(),
            guid: "guid1".into(),
            title: "Show.S01E01".into(),
            url: "https://idx.example/get?apikey=[REDACTED]".into(),
            pub_date: 1_700_000_000,
            size_bytes: 1024,
            category: "tv".into(),
            status: "matched".into(),
            nzo_id: None,
            filter_fields: Default::default(),
            url_secret_ref: Some(ref_a),
        };
        store.upsert_rss_item(&item).unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_RSS_A"),
            1
        );

        // Replacing url_secret_ref on the same RSS item reclaims ref_a.
        item.url_secret_ref = Some(ref_b);
        store.upsert_rss_item(&item).unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_RSS_A"),
            0
        );
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_RSS_B"),
            1
        );

        // Clearing RSS feed items reclaims ref_b.
        store.clear_rss_items("feed1").unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_RSS_B"),
            0
        );

        // Unarchived history purged via purge_history reclaims its password; archived stays intact.
        let mut h_unarch = crate::state::HistoryRecord::test_new("h_u", "h_u", "Completed");
        h_unarch.password = Some("SENTINEL_PURGE_UNARCH".into());
        store.upsert_history(&h_unarch).unwrap();
        let mut h_arch = crate::state::HistoryRecord::test_new("h_a", "h_a", "Completed");
        h_arch.archived = true;
        h_arch.password = Some("SENTINEL_PURGE_ARCH".into());
        store.upsert_history(&h_arch).unwrap();

        assert_eq!(store.purge_history().unwrap(), 1);
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_PURGE_UNARCH"),
            0
        );
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_PURGE_ARCH"),
            1
        );
    }

    #[test]
    fn p2_01_delete_history_item_releases_terminal_job_secrets_and_preserves_metadata() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        for (nzo_id, job_status, hist_status, tag) in [
            ("term_comp", JobStatus::Completed, "Completed", "COMP"),
            ("term_fail", JobStatus::Failed, "Failed", "FAIL"),
        ] {
            let pw = format!("SENTINEL_P201_DEL_PW_{tag}");
            let idx_pw = format!("SENTINEL_P201_DEL_IDXPW_{tag}");
            let fail_url_raw =
                format!("https://idx.example/fail?apikey=SENTINEL_P201_DEL_FU_{tag}");
            let fail_url_ref = secret_store.put_secret(&fail_url_raw).unwrap();
            let content_hash = format!("hash_p201_{tag}");

            let nzb = nzb_doc_with_pw(
                &content_hash,
                &pw,
                vec![nzb_file(
                    "arc.rar",
                    &format!("m-{tag}"),
                    1,
                    128,
                    1_700_000_000,
                )],
            );
            let mut job = JobRecord::test_new(nzo_id, dir.path().join(nzo_id));
            job.password = Some(pw.clone());
            job.failure_url = Some(fail_url_ref.clone());
            job.content_hash = content_hash.clone();
            job.final_dir = Some(dir.path().join(format!("final_{tag}")));
            store.insert_job(&job, &nzb).unwrap();
            store.set_job_indexer_password(nzo_id, &idx_pw).unwrap();

            job.status = job_status;
            job.completed_at = Some(1_700_000_123);
            store.update_job(&job).unwrap();

            let mut hist = crate::state::HistoryRecord::test_new(nzo_id, nzo_id, hist_status);
            hist.password = Some(pw.clone());
            hist.failure_url = Some(fail_url_ref.clone());
            hist.content_hash = content_hash.clone();
            store.upsert_history(&hist).unwrap();

            assert_eq!(count_occurrences_in_credentials(&secret_store, &pw), 1);
            assert_eq!(count_occurrences_in_credentials(&secret_store, &idx_pw), 1);
            assert_eq!(
                count_occurrences_in_credentials(&secret_store, &fail_url_raw),
                1
            );

            // Delete ONLY the history item (without calling delete_job).
            assert!(store.delete_history_item(nzo_id).unwrap());

            // Terminal job row survives with non-sensitive metadata intact, sensitive fields cleared.
            let kept = store
                .get_job(nzo_id)
                .unwrap()
                .expect("terminal job must remain");
            assert_eq!(kept.status, job_status);
            assert_eq!(kept.content_hash, content_hash);
            assert_eq!(kept.completed_at, Some(1_700_000_123));
            assert_eq!(
                kept.final_dir,
                Some(dir.path().join(format!("final_{tag}")))
            );
            assert_eq!(kept.password, None);
            assert_eq!(kept.failure_url, None);
            assert_eq!(store.get_job_indexer_password(nzo_id).unwrap(), None);
            assert_eq!(store.get_job_nzb_xml(nzo_id).unwrap(), None);

            // Zero copies remain in credentials.json immediately and get_secret returns None.
            assert_eq!(count_occurrences_in_credentials(&secret_store, &pw), 0);
            assert_eq!(count_occurrences_in_credentials(&secret_store, &idx_pw), 0);
            assert_eq!(
                count_occurrences_in_credentials(&secret_store, &fail_url_raw),
                0
            );
            assert_eq!(secret_store.get_secret(&fail_url_ref).unwrap(), None);
        }

        // Reopen + startup orphan GC leaves 0 copies and 0 pruned (already cleanly reclaimed).
        let reopened =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();
        let live = reopened.collect_all_referenced_secret_refs().unwrap();
        assert_eq!(secret_store.prune_unreferenced_secrets(&live).unwrap(), 0);
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, "SENTINEL_P201_DEL_"),
            0
        );
    }

    #[test]
    fn p2_01_purge_history_releases_terminal_job_secrets_and_protects_archived_and_active() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw_comp = "SENTINEL_P201_PURGE_COMP_PW";
        let idx_comp = "SENTINEL_P201_PURGE_COMP_IDX";
        let fu_comp_raw = "https://idx.example/fail?apikey=SENTINEL_P201_PURGE_COMP_FU";
        let fu_comp_ref = secret_store.put_secret(fu_comp_raw).unwrap();

        let pw_fail = "SENTINEL_P201_PURGE_FAIL_PW";
        let idx_fail = "SENTINEL_P201_PURGE_FAIL_IDX";
        let fu_fail_raw = "https://idx.example/fail?apikey=SENTINEL_P201_PURGE_FAIL_FU";
        let fu_fail_ref = secret_store.put_secret(fu_fail_raw).unwrap();

        let pw_arch = "SENTINEL_P201_PURGE_ARCH_PW";
        let pw_shared = "SENTINEL_P201_SHARED_ACTIVE_PW";
        let shared_pw_ref = secret_store.put_secret(pw_shared).unwrap();

        // 1. Completed unarchived job + history
        let mut comp_job = JobRecord::test_new("p_comp", dir.path().join("p_comp"));
        comp_job.password = Some(pw_comp.into());
        comp_job.failure_url = Some(fu_comp_ref.clone());
        comp_job.content_hash = "hash_p_comp".into();
        let comp_nzb = nzb_doc_with_pw(
            "hash_p_comp",
            pw_comp,
            vec![nzb_file("c.rar", "mc1", 1, 100, 1_700_000_000)],
        );
        store.insert_job(&comp_job, &comp_nzb).unwrap();
        store.set_job_indexer_password("p_comp", idx_comp).unwrap();
        comp_job.status = JobStatus::Completed;
        store.update_job(&comp_job).unwrap();
        let mut comp_hist = crate::state::HistoryRecord::test_new("p_comp", "p_comp", "Completed");
        comp_hist.password = Some(pw_comp.into());
        comp_hist.failure_url = Some(fu_comp_ref.clone());
        store.upsert_history(&comp_hist).unwrap();

        // 2. Failed unarchived job + history
        let mut fail_job = JobRecord::test_new("p_fail", dir.path().join("p_fail"));
        fail_job.password = Some(pw_fail.into());
        fail_job.failure_url = Some(fu_fail_ref.clone());
        fail_job.content_hash = "hash_p_fail".into();
        let fail_nzb = nzb_doc_with_pw(
            "hash_p_fail",
            pw_fail,
            vec![nzb_file("f.rar", "mf1", 1, 100, 1_700_000_000)],
        );
        store.insert_job(&fail_job, &fail_nzb).unwrap();
        store.set_job_indexer_password("p_fail", idx_fail).unwrap();
        fail_job.status = JobStatus::Failed;
        store.update_job(&fail_job).unwrap();
        let mut fail_hist = crate::state::HistoryRecord::test_new("p_fail", "p_fail", "Failed");
        fail_hist.password = Some(pw_fail.into());
        fail_hist.failure_url = Some(fu_fail_ref.clone());
        store.upsert_history(&fail_hist).unwrap();

        // 3. Completed archived job + history (MUST keep its secrets on purge_history)
        let mut arch_job = JobRecord::test_new("p_arch", dir.path().join("p_arch"));
        arch_job.password = Some(pw_arch.into());
        let arch_nzb = nzb_doc_with_pw(
            "hash_p_arch",
            pw_arch,
            vec![nzb_file("a.rar", "ma1", 1, 100, 1_700_000_000)],
        );
        store.insert_job(&arch_job, &arch_nzb).unwrap();
        arch_job.status = JobStatus::Completed;
        store.update_job(&arch_job).unwrap();
        let mut arch_hist = crate::state::HistoryRecord::test_new("p_arch", "p_arch", "Completed");
        arch_hist.archived = true;
        arch_hist.password = Some(pw_arch.into());
        store.upsert_history(&arch_hist).unwrap();

        // 4. Terminal job sharing exact same sec:<ref> as a DIFFERENT active Queued job
        let mut term_shared = JobRecord::test_new("p_term_shared", dir.path().join("p_ts"));
        term_shared.password = Some(shared_pw_ref.clone());
        let plain_nzb = crate::state::test_helpers::nzb_doc(
            "hash_plain_s",
            vec![nzb_file("s.rar", "ms1", 1, 100, 1_700_000_000)],
        );
        store.insert_job(&term_shared, &plain_nzb).unwrap();
        term_shared.status = JobStatus::Completed;
        store.update_job(&term_shared).unwrap();
        let mut term_shared_hist =
            crate::state::HistoryRecord::test_new("p_term_shared", "p_term_shared", "Completed");
        term_shared_hist.password = Some(shared_pw_ref.clone());
        store.upsert_history(&term_shared_hist).unwrap();

        let mut active_other = JobRecord::test_new("p_active_other", dir.path().join("p_ao"));
        active_other.status = JobStatus::Queued;
        active_other.password = Some(shared_pw_ref.clone());
        store.insert_job(&active_other, &plain_nzb).unwrap();

        // Purge all unarchived history (p_comp, p_fail, p_term_shared = 3 rows).
        assert_eq!(store.purge_history().unwrap(), 3);

        // Purged Completed and Failed terminal jobs have secrets cleared & reclaimed, metadata kept.
        for (id, hash) in [("p_comp", "hash_p_comp"), ("p_fail", "hash_p_fail")] {
            let j = store.get_job(id).unwrap().unwrap();
            assert_eq!(j.content_hash, hash);
            assert_eq!(j.password, None);
            assert_eq!(j.failure_url, None);
            assert_eq!(store.get_job_indexer_password(id).unwrap(), None);
        }
        for needle in [
            pw_comp,
            idx_comp,
            fu_comp_raw,
            pw_fail,
            idx_fail,
            fu_fail_raw,
        ] {
            assert_eq!(
                count_occurrences_in_credentials(&secret_store, needle),
                0,
                "secret '{needle}' must be reclaimed after purge_history"
            );
        }
        assert_eq!(secret_store.get_secret(&fu_comp_ref).unwrap(), None);
        assert_eq!(secret_store.get_secret(&fu_fail_ref).unwrap(), None);

        // Archived job still has its secret intact.
        assert_eq!(
            store
                .get_job("p_arch")
                .unwrap()
                .unwrap()
                .password
                .as_deref(),
            Some(pw_arch)
        );
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw_arch), 1);

        // Active job sharing the same sec:<ref> as a deleted history row MUST NOT lose its secret!
        assert_eq!(
            store.get_job("p_term_shared").unwrap().unwrap().password,
            None
        );
        assert_eq!(
            store
                .get_job("p_active_other")
                .unwrap()
                .unwrap()
                .password
                .as_deref(),
            Some(pw_shared)
        );
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, pw_shared),
            1
        );
        assert_eq!(
            secret_store.get_secret(&shared_pw_ref).unwrap().as_deref(),
            Some(pw_shared)
        );
    }

    fn list_indexed_payload_refs(db_path: &std::path::Path) -> Vec<(String, String)> {
        let conn = Connection::open(db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT nzo_id, secret_ref FROM job_payload_secret_refs ORDER BY nzo_id, secret_ref")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    #[test]
    fn p3_01_job_payload_secret_refs_stays_consistent_across_insert_retry_merge_rekey_and_delete() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw_old = "SENTINEL_P301_IDX_OLD_111";
        let pw_new = "SENTINEL_P301_IDX_NEW_222";

        // Plain NZB with no password produces 0 index rows.
        let plain_nzb = crate::state::test_helpers::nzb_doc(
            "hash_plain_idx",
            vec![nzb_file("plain.bin", "m-plain", 1, 100, 1_700_000_000)],
        );
        store
            .insert_job(
                &JobRecord::test_new("plain_1", dir.path().join("p1")),
                &plain_nzb,
            )
            .unwrap();
        assert!(list_indexed_payload_refs(&db_path).is_empty());

        // Encrypted NZB inserts 1 index row matching the protected `<meta type="password">`.
        let nzb_old = nzb_doc_with_pw(
            "hash_old_idx",
            pw_old,
            vec![nzb_file("arc.part01.rar", "m-old", 1, 100, 1_700_000_000)],
        );
        let mut job = JobRecord::test_new("enc_1", dir.path().join("enc_1"));
        job.status = JobStatus::Failed;
        job.password = Some(pw_old.into());
        store.insert_job(&job, &nzb_old).unwrap();

        let refs_after_insert = list_indexed_payload_refs(&db_path);
        assert_eq!(refs_after_insert.len(), 1);
        assert_eq!(refs_after_insert[0].0, "enc_1");
        let old_ref = refs_after_insert[0].1.clone();
        assert_eq!(
            secret_store.get_secret(&old_ref).unwrap().as_deref(),
            Some(pw_old)
        );

        // Full replacement via retry merge with a new password updates index & reclaims old ref.
        let nzb_new = nzb_doc_with_pw(
            "hash_new_idx",
            pw_new,
            vec![nzb_file("arc.part01.rar", "m-new", 1, 100, 1_700_000_001)],
        );
        store.merge_retry_nzb("enc_1", &nzb_new).unwrap();
        let refs_after_merge = list_indexed_payload_refs(&db_path);
        assert_eq!(refs_after_merge.len(), 1);
        assert_eq!(refs_after_merge[0].0, "enc_1");
        let new_ref = refs_after_merge[0].1.clone();
        assert_ne!(new_ref, old_ref);
        assert_eq!(
            secret_store.get_secret(&new_ref).unwrap().as_deref(),
            Some(pw_new)
        );
        assert_eq!(secret_store.get_secret(&old_ref).unwrap(), None);
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw_old), 0);

        // Mark the retried job Failed again, then rekey: index row moves to the new `nzo_id`.
        let mut failed_again = store.get_job("enc_1").unwrap().unwrap();
        failed_again.status = JobStatus::Failed;
        store.update_job(&failed_again).unwrap();
        let mut hist = crate::state::HistoryRecord::test_new("enc_1", "enc_1", "Failed");
        hist.password = Some(pw_new.into());
        store.upsert_history(&hist).unwrap();
        assert!(store.rekey_failed_job_for_retry("enc_1", "enc_2").unwrap());
        let refs_after_rekey = list_indexed_payload_refs(&db_path);
        assert_eq!(
            refs_after_rekey,
            vec![("enc_2".to_string(), new_ref.clone())]
        );

        // Exported backup scrubs `job_payload_secret_refs` completely.
        let backup_path = dir.path().join("backup_p301.db");
        store.backup_to(&backup_path).unwrap();
        assert!(list_indexed_payload_refs(&backup_path).is_empty());

        // Deleting history of terminal `enc_2` clears index + reclaims secret.
        let mut hist2 = crate::state::HistoryRecord::test_new("enc_2", "enc_2", "Failed");
        hist2.password = Some(pw_new.into());
        store.upsert_history(&hist2).unwrap();
        assert!(store.delete_history_item("enc_2").unwrap());
        assert!(list_indexed_payload_refs(&db_path).is_empty());
        assert_eq!(secret_store.get_secret(&new_ref).unwrap(), None);
        assert_eq!(count_occurrences_in_credentials(&secret_store, pw_new), 0);
    }

    #[test]
    fn p3_01_legacy_job_payloads_backfill_populates_index_once_and_protects_startup_gc() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw_legacy = "SENTINEL_P301_LEGACY_BACKFILL_PW";
        let legacy_ref = secret_store.put_secret(pw_legacy).unwrap();
        let plain_nzb = crate::state::test_helpers::nzb_doc(
            "hash_legacy_bf",
            vec![nzb_file("leg.rar", "m-leg", 1, 100, 1_700_000_000)],
        );
        store
            .insert_job(
                &JobRecord::test_new("leg_1", dir.path().join("leg_1")),
                &plain_nzb,
            )
            .unwrap();
        drop(store);

        // Simulate a pre-upgrade DB: raw XML in `job_payloads` has `<meta type="password">sec:...`,
        // `job_payload_secret_refs` is empty, and the backfill flag is absent from `state_meta`.
        {
            let raw = Connection::open(&db_path).unwrap();
            let raw_xml = format!(
                "<?xml version=\"1.0\"?><nzb><head><meta type=\"password\">{legacy_ref}</meta></head><file poster=\"p\" date=\"1\" subject=\"a.rar\"><groups><group>alt.test</group></groups><segments><segment bytes=\"10\" number=\"1\">m1@test</segment></segments></file></nzb>"
            );
            raw.execute(
                "UPDATE job_payloads SET nzb_xml = ?1 WHERE nzo_id = 'leg_1'",
                params![raw_xml],
            )
            .unwrap();
            raw.execute("DELETE FROM job_payload_secret_refs", [])
                .unwrap();
            raw.execute(
                "DELETE FROM state_meta WHERE key = ?1",
                params![JOB_PAYLOAD_SECRET_REFS_META_KEY],
            )
            .unwrap();
        }

        // Reopen triggers one-time backfill -> index populated and startup orphan GC protects secret!
        let reopened =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();
        assert_eq!(
            list_indexed_payload_refs(&db_path),
            vec![("leg_1".to_string(), legacy_ref.clone())]
        );
        let live = reopened.collect_all_referenced_secret_refs().unwrap();
        assert!(live.contains(&legacy_ref));
        assert_eq!(secret_store.prune_unreferenced_secrets(&live).unwrap(), 0);
        assert_eq!(
            secret_store.get_secret(&legacy_ref).unwrap().as_deref(),
            Some(pw_legacy)
        );
        drop(reopened);

        // Second open must NOT rescan `job_payloads` once the `state_meta` flag is set.
        {
            let raw = Connection::open(&db_path).unwrap();
            let flag: i64 = raw
                .query_row(
                    "SELECT value FROM state_meta WHERE key = ?1",
                    params![JOB_PAYLOAD_SECRET_REFS_META_KEY],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(flag, 1);
            // Manually clear index without clearing flag: reopening must short-circuit cleanly.
            raw.execute("DELETE FROM job_payload_secret_refs", [])
                .unwrap();
        }
        let _second_open =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();
        assert!(
            list_indexed_payload_refs(&db_path).is_empty(),
            "subsequent opens must short-circuit on state_meta flag without rescanning job_payloads"
        );
    }

    #[test]
    fn edited_fetch_password_supersedes_ingest_candidate_before_encoding() {
        let dir = tempdir().unwrap();
        let ss = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(dir.path().join("state.db"), ss.clone()).unwrap();
        let mut original = JobRecord::test_new("fetch", dir.path().join("fetch"));
        original.status = JobStatus::Fetching;
        store
            .insert_placeholder_job_with_fetch(&original, "https://example.invalid/file", "{}")
            .unwrap();
        let mut edited = original.clone();
        edited.password = Some(" user edit ".into());
        store.update_job(&edited).unwrap();
        let mut ready = original.clone();
        ready.status = JobStatus::Queued;
        ready.password = Some("metadata".into());
        let doc = nzb_doc_with_pw(
            "hash",
            "metadata",
            vec![nzb_file("a.rar", "a", 2, 1024, 123)],
        );
        assert!(store
            .replace_fetched_placeholder(&mut ready, &doc, Some(&original))
            .unwrap());
        assert_eq!(ready.password, edited.password);
        assert_eq!(
            store.get_job("fetch").unwrap().unwrap().password,
            edited.password
        );
        assert!(!store
            .replace_fetched_placeholder(&mut ready, &doc, Some(&original))
            .unwrap());
        assert_eq!(count_occurrences_in_credentials(&ss, " user edit "), 1);
    }

    #[test]
    fn password_edit_during_placeholder_encoding_keeps_fetch_and_latest_password() {
        for edit in [Some("  new password  "), None] {
            let dir = tempdir().unwrap();
            let ss = Arc::new(SecretStore::open(dir.path()).unwrap());
            let store = StateStore::open_with_secret_store(dir.path().join("state.db"), ss.clone())
                .unwrap();
            let mut job = JobRecord::test_new("fetch", dir.path().join("fetch"));
            job.status = JobStatus::Fetching;
            job.password = Some("old password".into());
            store
                .insert_placeholder_job_with_fetch(&job, "https://example.invalid/file", "{}")
                .unwrap();
            job.status = JobStatus::Queued;
            job.password = Some("obsolete candidate".into());
            let doc = nzb_doc_with_pw(
                "hash",
                "metadata candidate",
                vec![nzb_file("a.rar", "a", 128, 1024, 123)],
            );
            std::thread::scope(|scope| {
                let writer = store.conn.lock();
                let replace = scope.spawn(|| store.replace_placeholder_job_with_nzb(&job, &doc));
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while count_occurrences_in_credentials(&ss, "metadata candidate") == 0 {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "preparation blocked on writer"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let old: String = writer
                    .query_row("SELECT password FROM jobs WHERE nzo_id='fetch'", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                let new = edit.map(|v| ss.put_secret(v).unwrap());
                writer
                    .execute("UPDATE jobs SET password=?1 WHERE nzo_id='fetch'", [new])
                    .unwrap();
                ss.remove_secret(&old).unwrap();
                drop(writer);
                assert!(replace.join().unwrap().unwrap());
            });
            let saved = store.get_job("fetch").unwrap().unwrap();
            assert_eq!(saved.status, JobStatus::Queued);
            assert_eq!(saved.password.as_deref(), edit);
            assert_eq!(store.get_file_segments("fetch", 0).unwrap().len(), 128);
            assert_eq!(
                store
                    .conn
                    .lock()
                    .query_row("SELECT count(*) FROM pending_fetches", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
            assert_eq!(
                count_occurrences_in_credentials(&ss, "obsolete candidate"),
                0
            );
            assert_eq!(
                count_occurrences_in_credentials(&ss, "metadata candidate"),
                1
            );
            assert!(store
                .get_job_nzb_xml("fetch")
                .unwrap()
                .unwrap()
                .contains("metadata candidate"));
        }
    }

    #[test]
    fn cancellation_during_placeholder_preparation_reclaims_new_credentials() {
        let dir = tempdir().unwrap();
        let ss = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(dir.path().join("state.db"), ss.clone()).unwrap();
        let mut job = JobRecord::test_new("fetch", dir.path().join("fetch"));
        job.status = JobStatus::Fetching;
        store.insert_placeholder_job(&job).unwrap();
        job.status = JobStatus::Queued;
        let pw = "pending-replace-canary";
        job.password = Some(pw.into());
        let doc = crate::state::test_helpers::nzb_doc(
            "hash",
            vec![nzb_file("a.rar", "a", 128, 1024, 123)],
        );
        std::thread::scope(|scope| {
            let writer = store.conn.lock();
            let replace = scope.spawn(|| store.replace_placeholder_job_with_nzb(&job, &doc));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while count_occurrences_in_credentials(&ss, pw) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "preparation blocked on writer"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            writer
                .execute("DELETE FROM jobs WHERE nzo_id='fetch'", [])
                .unwrap();
            drop(writer);
            assert!(!replace.join().unwrap().unwrap());
        });
        assert_eq!(count_occurrences_in_credentials(&ss, pw), 0);
        assert!(store.get_job("fetch").unwrap().is_none());
    }

    #[test]
    fn p3_01_replace_placeholder_reclaim_uses_index_without_scanning_large_payloads() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        // Populate 20 historical jobs with large synthetic NZB payloads (~6 MB total XML).
        let mut large_xml = String::with_capacity(310_000);
        large_xml.push_str("<?xml version=\"1.0\"?><nzb><head><meta type=\"title\">Big</meta></head><file poster=\"p\" date=\"1\" subject=\"big.bin\"><groups><group>alt.test</group></groups><segments>");
        for seg in 1..=3500 {
            large_xml.push_str(&format!(
                "<segment bytes=\"750000\" number=\"{seg}\">big-seg-{seg:05}-padding-for-payload-size@example.net</segment>"
            ));
        }
        large_xml.push_str("</segments></file></nzb>");
        assert!(large_xml.len() > 250_000);

        let tiny_nzb = crate::state::test_helpers::nzb_doc(
            "hash_tiny",
            vec![nzb_file("t.bin", "mt1", 1, 100, 1_700_000_000)],
        );
        for i in 0..20 {
            let id = format!("hist_big_{i}");
            let mut j = JobRecord::test_new(&id, dir.path().join(&id));
            j.status = JobStatus::Completed;
            store.insert_job(&j, &tiny_nzb).unwrap();
        }
        {
            let raw = Connection::open(&db_path).unwrap();
            let mut stmt = raw
                .prepare("UPDATE job_payloads SET nzb_xml = ?1 WHERE nzo_id = ?2")
                .unwrap();
            for i in 0..20 {
                stmt.execute(params![&large_xml, format!("hist_big_{i}")])
                    .unwrap();
            }
        }

        // Verify SQLite query plan uses `idx_job_payload_secret_refs_ref` and never touches `job_payloads`.
        {
            let raw = Connection::open(&db_path).unwrap();
            let plan_details: Vec<String> = raw
                .prepare(
                    "EXPLAIN QUERY PLAN SELECT 1 FROM job_payload_secret_refs WHERE secret_ref = ?1 LIMIT 1",
                )
                .unwrap()
                .query_map(params!["sec:00000000-0000-0000-0000-000000000000"], |r| {
                    r.get::<_, String>(3)
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(
                plan_details
                    .iter()
                    .any(|d| d.contains("idx_job_payload_secret_refs_ref")),
                "expected index seek on idx_job_payload_secret_refs_ref, got {plan_details:?}"
            );
            assert!(
                SECRET_REF_EXISTS_QUERIES
                    .iter()
                    .all(|q| !q.contains("job_payloads")),
                "reclamation queries must never touch job_payloads"
            );
        }

        // Insert a Fetching placeholder with a protected pending_fetches URL, then replace it.
        let url_secret = "https://idx.example/get?apikey=SENTINEL_P301_FETCH_URL";
        let url_ref = secret_store.put_secret(url_secret).unwrap();
        let mut ph = JobRecord::test_new("fetch_ph_1", dir.path().join("fetch_ph_1"));
        ph.status = JobStatus::Fetching;
        store
            .insert_placeholder_job_with_fetch(&ph, &url_ref, "{}")
            .unwrap();
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, url_secret),
            1
        );

        let mut ready = ph.clone();
        ready.status = JobStatus::Queued;
        let started = std::time::Instant::now();
        assert!(store
            .replace_placeholder_job_with_nzb(&ready, &tiny_nzb)
            .unwrap());
        let elapsed = started.elapsed();

        // Protected URL ref must be reclaimed cleanly, and hot-path latency stays tiny.
        assert_eq!(secret_store.get_secret(&url_ref).unwrap(), None);
        assert_eq!(
            count_occurrences_in_credentials(&secret_store, url_secret),
            0
        );
        assert!(
            elapsed < std::time::Duration::from_millis(250),
            "replace_placeholder_job_with_nzb took {elapsed:?} (must not scan large job_payloads)"
        );
    }
}
