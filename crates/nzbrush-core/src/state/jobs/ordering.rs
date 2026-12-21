use super::super::sql::{db_err, query_rows};
use super::super::*;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueMoveTarget<'a> {
    Top,
    Bottom,
    Up,
    Down,
    Before(&'a str),
    After(&'a str),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueMoveReport {
    pub updated: usize,
    pub moved: usize,
    pub total: usize,
    pub failed_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct QueueOrderRow {
    nzo_id: String,
    priority: Priority,
    status: JobStatus,
}

fn load_active_order_rows_in_tx(
    tx: &rusqlite::Transaction<'_>,
) -> Result<(Vec<QueueOrderRow>, Vec<QueueOrderRow>)> {
    let rows = query_rows(
        tx,
        "SELECT nzo_id, priority, status FROM jobs
          WHERE status NOT IN ('Completed', 'Failed', 'Deleted')
          ORDER BY priority DESC, queue_order ASC",
        [],
        |r| {
            let prio_i32: i32 = r.get(1)?;
            let status_s: String = r.get(2)?;
            Ok(QueueOrderRow {
                nzo_id: r.get(0)?,
                priority: Priority::from_i32(prio_i32).unwrap_or(Priority::Normal),
                status: JobStatus::parse(&status_s),
            })
        },
    )?;
    let mut movable = Vec::with_capacity(rows.len());
    let mut postproc = Vec::new();
    for row in rows {
        if row.status.is_postproc() {
            postproc.push(row);
        } else {
            movable.push(row);
        }
    }
    Ok((movable, postproc))
}

fn persist_order_rows_in_tx(
    tx: &rusqlite::Transaction<'_>,
    movable: &[QueueOrderRow],
    postproc: &[QueueOrderRow],
) -> Result<()> {
    let mut stmt = tx
        .prepare_cached("UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1")
        .map_err(db_err)?;
    for (idx, row) in movable.iter().chain(postproc.iter()).enumerate() {
        stmt.execute(params![row.nzo_id, (idx + 1) as i64])
            .map_err(db_err)?;
    }
    Ok(())
}

/// Only reorder pending slots. Active downloads, unfinished URL fetches and
/// post-processing jobs retain their positions. All SQL expressions are literals.
pub(super) fn auto_sort_in_tx(tx: &rusqlite::Transaction<'_>, mode: &str) -> Result<()> {
    let order = match mode.trim() {
        "remaining asc" => "COALESCE(1.0 * bytes_downloaded / NULLIF(bytes_total, 0), 0) DESC",
        "remaining_bytes asc" => "MAX(0, bytes_total - bytes_downloaded) ASC",
        "avg_age desc" => "post_date IS NULL, post_date ASC",
        "avg_age asc" => "post_date IS NULL, post_date DESC",
        "name asc" => "name COLLATE NOCASE ASC",
        "name desc" => "name COLLATE NOCASE DESC",
        "size asc" => "bytes_total ASC",
        "size desc" => "bytes_total DESC",
        _ => return Ok(()),
    };
    let sorted = query_rows(
        tx,
        &format!(
            "SELECT nzo_id, priority, queue_order FROM jobs WHERE status IN ('Queued', 'Paused')
        ORDER BY priority DESC, {order}, queue_order ASC, rowid ASC"
        ),
        [],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i32>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut update = tx
        .prepare_cached("UPDATE jobs SET queue_order=?2 WHERE nzo_id=?1")
        .map_err(db_err)?;
    for tier in sorted.chunk_by(|a, b| a.1 == b.1) {
        let mut slots: Vec<_> = tier.iter().map(|row| row.2).collect();
        slots.sort_unstable();
        // Two concurrent ingests can have sampled the same next_queue_order.
        for i in 1..slots.len() {
            slots[i] = slots[i].max(slots[i - 1].saturating_add(1));
        }
        for ((id, _, current), slot) in tier.iter().zip(slots) {
            if *current != slot {
                update.execute(params![id, slot]).map_err(db_err)?;
            }
        }
    }
    Ok(())
}

impl StateStore {
    /// Reuse enqueue ordering under a single writer transaction. A manual
    /// reorder stays in force for static modes until the next enqueue.
    pub fn refresh_progress_order(&self, mode: &str) -> Result<bool> {
        if !matches!(mode, "remaining asc" | "remaining_bytes asc") {
            return Ok(false);
        }
        let mut conn = self.conn.lock();
        let before = conn.total_changes();
        let tx = conn.transaction().map_err(db_err)?;
        auto_sort_in_tx(&tx, mode)?;
        tx.commit().map_err(db_err)?;
        Ok(conn.total_changes() != before)
    }

    /// Sort active jobs by `name`, `size`, `avg_age`/`age`, `priority`, or `cat` and persist `queue_order`.
    pub fn sort_active_jobs(&self, sort_by: &str, ascending: bool) -> Result<bool> {
        let mut jobs = self.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(true);
        }
        jobs.sort_by(|a, b| {
            let ord = match sort_by.to_ascii_lowercase().as_str() {
                "name" | "filename" => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
                "size" | "bytes" => a.bytes_total.cmp(&b.bytes_total),
                "avg_age" | "age" | "date" => {
                    a.post_date.unwrap_or(0).cmp(&b.post_date.unwrap_or(0))
                }
                "cat" | "category" => a
                    .category
                    .to_ascii_lowercase()
                    .cmp(&b.category.to_ascii_lowercase()),
                "priority" => a.priority.cmp(&b.priority),
                _ => a.queue_order.cmp(&b.queue_order),
            };
            if ascending {
                ord
            } else {
                ord.reverse()
            }
        });
        self.persist_queue_order(&jobs)?;
        Ok(true)
    }

    pub fn persist_queue_order(&self, jobs: &[JobRecord]) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached("UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1")
                .map_err(db_err)?;
            for (idx, job) in jobs.iter().enumerate() {
                stmt.execute(params![job.nzo_id, (idx + 1) as i64])
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// Atomically reorder one movable (`!status.is_postproc()`) queue job inside a single SQLite
    /// transaction. Accepts either a 0-based numeric index into movable jobs or another movable
    /// `nzo_id`. Preserves `(priority DESC, queue_order ASC)` without mutating any job's priority,
    /// and returns `Ok(Some((actual_movable_position, priority_i32)))` or `Ok(None)` if either
    /// source or target is missing, terminal, or in post-processing.
    pub fn switch_movable_job_tx(
        &self,
        nzo_id: &str,
        target: &str,
    ) -> Result<Option<(usize, i32)>> {
        let src_id = nzo_id.trim();
        let tgt = target.trim();
        if src_id.is_empty() || tgt.is_empty() {
            return Ok(None);
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let (mut movable, postproc) = load_active_order_rows_in_tx(&tx)?;
        let Some(cur_pos) = movable.iter().position(|j| j.nzo_id == src_id) else {
            return Ok(None);
        };
        let target_index = if let Ok(idx) = tgt.parse::<usize>() {
            idx
        } else if let Some(other_pos) = movable.iter().position(|j| j.nzo_id == tgt) {
            other_pos
        } else {
            return Ok(None);
        };
        let item = movable.remove(cur_pos);
        let prio_i32 = item.priority.as_i32();
        let moved_id = item.nzo_id.clone();
        let insert_at = target_index.min(movable.len());
        movable.insert(insert_at, item);
        movable.sort_by_key(|a| std::cmp::Reverse(a.priority.as_i32()));
        let actual_pos = movable
            .iter()
            .position(|j| j.nzo_id == moved_id)
            .unwrap_or(insert_at);
        persist_order_rows_in_tx(&tx, &movable, &postproc)?;
        tx.commit().map_err(db_err)?;
        Ok(Some((actual_pos, prio_i32)))
    }

    /// Atomically move one or more movable (`!status.is_postproc()`) queue jobs within their
    /// priority tier(s) inside a single SQLite transaction, preserving relative queue order for
    /// multi-select operations and never mutating any job's priority.
    pub fn move_movable_jobs_tx(
        &self,
        ids: &[&str],
        target: QueueMoveTarget<'_>,
    ) -> Result<std::result::Result<QueueMoveReport, String>> {
        let mut unique_ids: Vec<&str> = Vec::with_capacity(ids.len());
        let mut seen_req: HashSet<&str> = HashSet::with_capacity(ids.len());
        for &raw_id in ids {
            let id = raw_id.trim();
            if !id.is_empty() && seen_req.insert(id) {
                unique_ids.push(id);
            }
        }
        let total = unique_ids.len();
        if total == 0 {
            return Ok(Ok(QueueMoveReport::default()));
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let (mut movable, postproc) = load_active_order_rows_in_tx(&tx)?;
        let before_pos: HashMap<String, usize> = movable
            .iter()
            .enumerate()
            .map(|(idx, r)| (r.nzo_id.clone(), idx))
            .collect();
        let prio_by_id: HashMap<&str, Priority> = movable
            .iter()
            .map(|r| (r.nzo_id.as_str(), r.priority))
            .collect();

        let mut updated = 0usize;
        let mut failed_ids: Vec<String> = Vec::new();
        let mut valid_set: HashSet<&str> = HashSet::with_capacity(total);

        match target {
            QueueMoveTarget::Before(raw_anchor) | QueueMoveTarget::After(raw_anchor) => {
                let anchor_id = raw_anchor.trim();
                let Some(&anchor_prio) = prio_by_id.get(anchor_id) else {
                    return Ok(Err(
                        "Target queue job is unavailable or in post-processing".to_string()
                    ));
                };
                let mut prio_mismatch_count = 0usize;
                for &id in &unique_ids {
                    match prio_by_id.get(id) {
                        Some(&p) if p == anchor_prio => {
                            valid_set.insert(id);
                            updated += 1;
                        }
                        Some(_) => {
                            prio_mismatch_count += 1;
                            failed_ids.push(id.to_string());
                        }
                        None => {
                            failed_ids.push(id.to_string());
                        }
                    }
                }
                drop(prio_by_id);
                if updated == 0 && prio_mismatch_count > 0 {
                    return Ok(Err(
                        "Cannot reorder across different priority tiers; change priority first"
                            .to_string(),
                    ));
                }
                // An anchor inside the selected moving set is a no-op so multi-select drops
                // onto any member of the selection never flip their relative queue order.
                if !valid_set.contains(anchor_id) && !valid_set.is_empty() {
                    let mut extracted = Vec::with_capacity(valid_set.len());
                    let mut remaining = Vec::with_capacity(movable.len());
                    for row in movable {
                        if valid_set.contains(row.nzo_id.as_str()) {
                            extracted.push(row);
                        } else {
                            remaining.push(row);
                        }
                    }
                    let anchor_pos = remaining
                        .iter()
                        .position(|r| r.nzo_id == anchor_id)
                        .expect("anchor_id remains in remaining");
                    let insert_pos = match target {
                        QueueMoveTarget::Before(_) => anchor_pos,
                        QueueMoveTarget::After(_) => anchor_pos + 1,
                        _ => unreachable!(),
                    };
                    remaining.splice(insert_pos..insert_pos, extracted);
                    movable = remaining;
                }
            }
            QueueMoveTarget::Top
            | QueueMoveTarget::Bottom
            | QueueMoveTarget::Up
            | QueueMoveTarget::Down => {
                for &id in &unique_ids {
                    if prio_by_id.contains_key(id) {
                        valid_set.insert(id);
                        updated += 1;
                    } else {
                        failed_ids.push(id.to_string());
                    }
                }
                drop(prio_by_id);
                if !valid_set.is_empty() {
                    let mut tier_start = 0usize;
                    while tier_start < movable.len() {
                        let tier_prio = movable[tier_start].priority.as_i32();
                        let mut tier_end = tier_start + 1;
                        while tier_end < movable.len()
                            && movable[tier_end].priority.as_i32() == tier_prio
                        {
                            tier_end += 1;
                        }
                        let tier = &mut movable[tier_start..tier_end];
                        match target {
                            QueueMoveTarget::Top => {
                                let mut selected = Vec::new();
                                let mut unselected = Vec::with_capacity(tier.len());
                                for row in tier.iter().cloned() {
                                    if valid_set.contains(row.nzo_id.as_str()) {
                                        selected.push(row);
                                    } else {
                                        unselected.push(row);
                                    }
                                }
                                if !selected.is_empty() && !unselected.is_empty() {
                                    selected.extend(unselected);
                                    tier.clone_from_slice(&selected);
                                }
                            }
                            QueueMoveTarget::Bottom => {
                                let mut unselected = Vec::with_capacity(tier.len());
                                let mut selected = Vec::new();
                                for row in tier.iter().cloned() {
                                    if valid_set.contains(row.nzo_id.as_str()) {
                                        selected.push(row);
                                    } else {
                                        unselected.push(row);
                                    }
                                }
                                if !selected.is_empty() && !unselected.is_empty() {
                                    unselected.extend(selected);
                                    tier.clone_from_slice(&unselected);
                                }
                            }
                            QueueMoveTarget::Up => {
                                for i in 1..tier.len() {
                                    if valid_set.contains(tier[i].nzo_id.as_str())
                                        && !valid_set.contains(tier[i - 1].nzo_id.as_str())
                                    {
                                        tier.swap(i, i - 1);
                                    }
                                }
                            }
                            QueueMoveTarget::Down => {
                                for i in (0..tier.len().saturating_sub(1)).rev() {
                                    if valid_set.contains(tier[i].nzo_id.as_str())
                                        && !valid_set.contains(tier[i + 1].nzo_id.as_str())
                                    {
                                        tier.swap(i, i + 1);
                                    }
                                }
                            }
                            QueueMoveTarget::Before(_) | QueueMoveTarget::After(_) => {
                                unreachable!()
                            }
                        }
                        tier_start = tier_end;
                    }
                }
            }
        }

        let moved = movable
            .iter()
            .enumerate()
            .filter(|&(new_idx, row)| {
                valid_set.contains(row.nzo_id.as_str())
                    && before_pos.get(&row.nzo_id).copied() != Some(new_idx)
            })
            .count();
        if moved > 0 {
            persist_order_rows_in_tx(&tx, &movable, &postproc)?;
            tx.commit().map_err(db_err)?;
        }
        Ok(Ok(QueueMoveReport {
            updated,
            moved,
            total,
            failed_ids,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_helpers::empty_nzb;

    fn seed_job(
        store: &StateStore,
        work_root: &Path,
        id: &str,
        priority: Priority,
        status: JobStatus,
        order: i64,
    ) {
        let mut job = JobRecord::test_new(id, work_root.join(id));
        job.priority = priority;
        job.status = status;
        job.paused = status == JobStatus::Paused;
        job.queue_order = order;
        store.insert_job(&job, &empty_nzb()).unwrap();
        // `insert_job` assigns `next_queue_order`; override `queue_order` & `status` explicitly.
        job.queue_order = order;
        store.update_job(&job).unwrap();
        store
            .conn
            .lock()
            .execute(
                "UPDATE jobs SET queue_order = ?2 WHERE nzo_id = ?1",
                params![id, order],
            )
            .unwrap();
    }

    fn movable_ids(store: &StateStore) -> Vec<String> {
        store
            .list_active_jobs()
            .unwrap()
            .into_iter()
            .filter(|j| !j.status.is_postproc())
            .map(|j| j.nzo_id)
            .collect()
    }

    #[test]
    fn enqueue_sort_is_stable_by_priority_and_handles_url_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        for (id, name, bytes, done, date, priority, status, pos) in [
            (
                "one",
                "z",
                100,
                80,
                30,
                Priority::Normal,
                JobStatus::Paused,
                1,
            ),
            (
                "two",
                "a",
                10,
                1,
                10,
                Priority::Normal,
                JobStatus::Queued,
                2,
            ),
            (
                "three",
                "m",
                50,
                10,
                20,
                Priority::Normal,
                JobStatus::Queued,
                2,
            ),
            (
                "first",
                "zz",
                500,
                0,
                50,
                Priority::High,
                JobStatus::Queued,
                3,
            ),
        ] {
            let mut job = JobRecord::test_new(id, dir.path().join(id));
            job.name = name.into();
            job.priority = priority;
            job.bytes_total = bytes;
            job.bytes_downloaded = done;
            job.post_date = Some(date);
            job.status = status;
            job.queue_order = pos;
            store
                .enqueue_sorted(&job, &empty_nzb(), None, "name asc")
                .unwrap();
        }
        assert_eq!(movable_ids(&store), ["first", "two", "three", "one"]);
        for (mode, expected) in [
            ("name desc", ["one", "three", "two"]),
            ("size asc", ["two", "three", "one"]),
            ("size desc", ["one", "three", "two"]),
            ("avg_age desc", ["two", "three", "one"]),
            ("avg_age asc", ["one", "three", "two"]),
            ("remaining_bytes asc", ["two", "one", "three"]),
            ("remaining asc", ["one", "three", "two"]),
        ] {
            let mut conn = store.conn.lock();
            let tx = conn.transaction().unwrap();
            auto_sort_in_tx(&tx, mode).unwrap();
            tx.commit().unwrap();
            drop(conn);
            assert_eq!(movable_ids(&store)[1..], expected, "{mode}");
        }
        let mut job = JobRecord::test_new("url", dir.path().join("url"));
        job.status = JobStatus::Fetching;
        job.queue_order = 5;
        store.insert_placeholder_job(&job).unwrap();
        job.status = JobStatus::Queued;
        job.name = "b".into();
        assert!(store
            .replace_fetched_placeholder_sorted(&mut job, &empty_nzb(), None, "name asc")
            .unwrap());
        assert_eq!(movable_ids(&store), ["first", "two", "url", "three", "one"]);
    }

    #[test]
    fn progress_refresh_only_moves_pending_slots_and_writes_changes_once() {
        use JobStatus::*;
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        for (id, status, slot, total, done) in [
            ("a", Queued, 1, 100, 5),
            ("active", Downloading, 2, 50, 49),
            ("b", Paused, 3, 1000, 900),
            ("pp", Repairing, 4, 1, 1),
            ("fetch", Fetching, 5, 0, 0),
            ("high", Queued, 6, 40, 30),
        ] {
            let prio = if id == "high" {
                Priority::High
            } else {
                Priority::Normal
            };
            seed_job(&store, dir.path(), id, prio, status, slot);
            store
                .conn
                .lock()
                .execute(
                    "UPDATE jobs SET bytes_total=?2,bytes_downloaded=?3 WHERE nzo_id=?1",
                    params![id, total, done],
                )
                .unwrap();
        }
        let order = || {
            ["a", "active", "b", "pp", "fetch", "high"]
                .map(|id| store.get_job(id).unwrap().unwrap().queue_order)
        };
        assert!(store.refresh_progress_order("remaining asc").unwrap());
        assert_eq!(order(), [3, 2, 1, 4, 5, 6]);
        for mode in ["remaining asc", "name asc", ""] {
            assert!(!store.refresh_progress_order(mode).unwrap());
        }
        assert!(store.refresh_progress_order("remaining_bytes asc").unwrap());
        assert_eq!(order(), [1, 2, 3, 4, 5, 6]);
        store
            .conn
            .lock()
            .execute("UPDATE jobs SET bytes_downloaded=990 WHERE nzo_id='b'", [])
            .unwrap();
        assert!(store.refresh_progress_order("remaining_bytes asc").unwrap());
        assert_eq!(order(), [3, 2, 1, 4, 5, 6]);
    }

    #[test]
    fn switch_and_move_exclude_postproc_and_preserve_priority_tiers() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        seed_job(
            &store,
            dir.path(),
            "pp-high",
            Priority::High,
            JobStatus::Verifying,
            1,
        );
        seed_job(
            &store,
            dir.path(),
            "h1",
            Priority::High,
            JobStatus::Queued,
            2,
        );
        seed_job(
            &store,
            dir.path(),
            "h2",
            Priority::High,
            JobStatus::Queued,
            3,
        );
        seed_job(
            &store,
            dir.path(),
            "n1",
            Priority::Normal,
            JobStatus::Queued,
            4,
        );
        seed_job(
            &store,
            dir.path(),
            "n2",
            Priority::Normal,
            JobStatus::Paused,
            5,
        );
        seed_job(
            &store,
            dir.path(),
            "n3",
            Priority::Normal,
            JobStatus::Queued,
            6,
        );
        seed_job(
            &store,
            dir.path(),
            "pp-norm",
            Priority::Normal,
            JobStatus::Unpacking,
            7,
        );

        // Moving or targeting a post-processing job is rejected.
        assert_eq!(store.switch_movable_job_tx("pp-high", "0").unwrap(), None);
        assert_eq!(store.switch_movable_job_tx("h1", "pp-norm").unwrap(), None);

        // Switching `h2` to index 0 places it ahead of `h1` without `pp-high` shifting indices.
        assert_eq!(
            store.switch_movable_job_tx("h2", "0").unwrap(),
            Some((0, Priority::High.as_i32()))
        );
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);

        // Switching `n3` to numeric index 0 clamps it to the top of its Normal priority tier (pos 2)
        // without mutating `n3`'s priority.
        assert_eq!(
            store.switch_movable_job_tx("n3", "0").unwrap(),
            Some((2, Priority::Normal.as_i32()))
        );
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n3", "n1", "n2"]);
        assert_eq!(
            store.get_job("n3").unwrap().unwrap().priority,
            Priority::Normal
        );

        // Multi-select Up/Down/Top/Bottom preserve relative queue order regardless of call order.
        let rep_up = store
            .move_movable_jobs_tx(&["n2", "n1"], QueueMoveTarget::Up)
            .unwrap()
            .unwrap();
        assert_eq!(
            rep_up,
            QueueMoveReport {
                updated: 2,
                moved: 2,
                total: 2,
                failed_ids: Vec::new(),
            }
        );
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);

        // Cross-priority Before/After is rejected with a clear error and mutates nothing.
        let cross_err = store
            .move_movable_jobs_tx(&["n1"], QueueMoveTarget::Before("h2"))
            .unwrap()
            .unwrap_err();
        assert!(cross_err.contains("priority"));
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);

        // Targeting a postproc job in Before/After is rejected.
        let pp_err = store
            .move_movable_jobs_tx(&["n1"], QueueMoveTarget::After("pp-norm"))
            .unwrap()
            .unwrap_err();
        assert!(pp_err.contains("post-processing"));

        // Dropping a contiguous or non-contiguous multi-selection onto any anchor inside
        // the selection itself (Before or After) is a no-op and preserves relative order.
        for (sel, tgt) in [
            (&["n1", "n2"][..], QueueMoveTarget::Before("n1")),
            (&["n1", "n2"][..], QueueMoveTarget::After("n1")),
            (&["n1", "n2"][..], QueueMoveTarget::Before("n2")),
            (&["n1", "n2"][..], QueueMoveTarget::After("n2")),
            (&["n1", "n3"][..], QueueMoveTarget::Before("n1")),
            (&["n1", "n3"][..], QueueMoveTarget::After("n1")),
            (&["n1", "n3"][..], QueueMoveTarget::Before("n3")),
            (&["n1", "n3"][..], QueueMoveTarget::After("n3")),
        ] {
            let rep = store.move_movable_jobs_tx(sel, tgt).unwrap().unwrap();
            assert_eq!(rep.moved, 0);
            assert_eq!(rep.updated, 2);
            assert_eq!(movable_ids(&store), vec!["h2", "h1", "n1", "n2", "n3"]);
        }

        // Non-contiguous multi-selection dropped Before/After an unselected job preserves relative order.
        let rep_after_n2 = store
            .move_movable_jobs_tx(&["n3", "n1"], QueueMoveTarget::After("n2"))
            .unwrap()
            .unwrap();
        assert_eq!(rep_after_n2.moved, 1);
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n2", "n1", "n3"]);
        let rep_before_n2 = store
            .move_movable_jobs_tx(&["n3", "n2"], QueueMoveTarget::Before("n1"))
            .unwrap()
            .unwrap();
        assert_eq!(rep_before_n2.moved, 1);
        assert_eq!(movable_ids(&store), vec!["h2", "h1", "n2", "n3", "n1"]);
    }
}
