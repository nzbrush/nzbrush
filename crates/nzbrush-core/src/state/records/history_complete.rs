use super::*;

impl StateStore {
    /// Acknowledge failed attempts without claiming that files were published.
    /// A retry may already have claimed a row. Check eligibility and make both
    /// state changes under the same writer transaction.
    pub fn mark_history_completed(&self, ids: &[&str]) -> Result<(usize, usize)> {
        let mut reclaim = Vec::new();
        let mut changed = 0;
        let mut skipped = 0;
        {
            let conn = self.conn.lock();
            let tx = conn.unchecked_transaction().map_err(db_err)?;
            for &id in ids {
                let status = tx
                    .query_row(
                        "SELECT h.status FROM history h LEFT JOIN jobs j USING(nzo_id)
                     WHERE h.nzo_id=?1 AND (j.nzo_id IS NULL OR j.status=h.status)",
                        [id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                match status.as_deref() {
                    Some("Completed") => continue,
                    Some("Failed") => {}
                    _ => {
                        skipped += 1;
                        continue;
                    }
                }
                tx.execute(
                    "UPDATE jobs SET status='Completed', paused=0, fail_message=''
                     WHERE nzo_id=?1 AND status='Failed'",
                    [id],
                )
                .map_err(db_err)?;
                changed += tx
                    .execute(
                        "UPDATE history SET status='Completed', fail_message=''
                     WHERE nzo_id=?1 AND status='Failed'",
                        [id],
                    )
                    .map_err(db_err)?;
                // Failed addurl has no jobs row. Its replay request must not remain retryable.
                if self.secret_store.is_some() {
                    secret_lifecycle::collect_job_secret_refs_on_conn(&tx, id, &mut reclaim)?;
                }
                tx.execute("DELETE FROM retry_sources WHERE nzo_id=?1", [id])
                    .map_err(db_err)?;
            }
            tx.commit().map_err(db_err)?;
        }
        self.reclaim_unreferenced_secret_refs(&reclaim);
        Ok((changed, skipped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_as_completed_retires_failed_fetch_source_without_changing_other_rows() {
        let temp = tempfile::tempdir().unwrap();
        let store = StateStore::open(temp.path().join("state.db")).unwrap();
        for id in ["url", "other"] {
            let mut job = JobRecord::test_new(id, temp.path().join(id));
            job.status = JobStatus::Fetching;
            store
                .insert_placeholder_job_with_fetch(&job, "https://example.invalid/file", "{}")
                .unwrap();
            store.take_failed_fetch_placeholder(id).unwrap();
            store
                .upsert_history(&HistoryRecord::test_new(id, id, "Failed"))
                .unwrap();
        }
        let seq = store.history_update_seq().unwrap();
        assert_eq!(
            store
                .mark_history_completed(&["url", "url", "none"])
                .unwrap(),
            (1, 1)
        );
        assert!(store.history_update_seq().unwrap() > seq);
        assert!(!store.history_retry_available("url").unwrap());
        assert!(store.history_retry_available("other").unwrap());
        assert_eq!(
            store.get_history_item("url").unwrap().unwrap().status,
            "Completed"
        );
        let seq = store.history_update_seq().unwrap();
        assert_eq!(store.mark_history_completed(&["url"]).unwrap(), (0, 0));
        assert_eq!(store.history_update_seq().unwrap(), seq);
    }
}
