use super::super::sql::db_err;
use super::super::*;

/// Retain 31 days of API call timestamps so widening an indexer's rolling window
/// (up to 720h / 30 days) still reflects recent historical calls accurately.
const INDEXER_QUOTA_MAX_RETENTION_SECS: i64 = 31 * 86_400;

/// Read-only snapshot of an indexer's rolling-window API call usage and remaining budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerApiQuotaStatus {
    pub used: u32,
    pub limit: Option<u32>,
    pub window_hours: u32,
    pub remaining: Option<u32>,
    pub exceeded: bool,
    pub retry_after_secs: Option<u64>,
}

/// Result of attempting to atomically reserve a single outbound indexer API call slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexerApiQuotaReservation {
    Allowed {
        row_id: i64,
        used: u32,
        limit: Option<u32>,
        window_hours: u32,
    },
    Exceeded {
        used: u32,
        limit: u32,
        window_hours: u32,
        retry_after_secs: u64,
    },
}

fn effective_quota_window_secs(window_hours: u32) -> (u32, i64) {
    let effective_hours = window_hours.clamp(1, crate::config::MAX_INDEXER_API_LIMIT_WINDOW_HOURS);
    (effective_hours, i64::from(effective_hours) * 3600)
}

fn compute_quota_retry_after_secs(
    oldest_called_at: Option<i64>,
    window_secs: i64,
    now_secs: i64,
) -> u64 {
    oldest_called_at
        .map(|t| {
            t.saturating_add(window_secs)
                .saturating_sub(now_secs)
                .max(1) as u64
        })
        .unwrap_or(window_secs as u64)
}

fn query_indexer_quota_window(
    conn: &rusqlite::Connection,
    indexer_id: &str,
    limit: Option<u32>,
    window_secs: i64,
    now_secs: i64,
) -> Result<(u32, Option<u64>)> {
    let window_cutoff = now_secs.saturating_sub(window_secs);
    let used_i64: i64 = conn
        .query_row(
            "SELECT COUNT(*)
             FROM indexer_api_calls
             WHERE indexer_id = ?1 AND called_at > ?2",
            params![indexer_id, window_cutoff],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let used = u32::try_from(used_i64.max(0)).unwrap_or(u32::MAX);

    let retry_after_secs = if let Some(max) = limit.filter(|&max| used >= max) {
        let offset = i64::from(used.saturating_sub(max));
        let nth_oldest: Option<i64> = conn
            .query_row(
                "SELECT called_at
                 FROM indexer_api_calls
                 WHERE indexer_id = ?1 AND called_at > ?2
                 ORDER BY called_at ASC
                 LIMIT 1 OFFSET ?3",
                params![indexer_id, window_cutoff, offset],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Some(compute_quota_retry_after_secs(
            nth_oldest,
            window_secs,
            now_secs,
        ))
    } else {
        None
    };

    Ok((used, retry_after_secs))
}

impl StateStore {
    /// Atomically prune expired retention rows, check the indexer's rolling-window call count,
    /// and insert a new call record if within `limit`.
    pub fn try_reserve_indexer_api_call(
        &self,
        indexer_id: &str,
        limit: Option<u32>,
        window_hours: u32,
        kind: &str,
        now_secs: i64,
    ) -> Result<IndexerApiQuotaReservation> {
        let (effective_hours, window_secs) = effective_quota_window_secs(window_hours);
        let retention_cutoff = now_secs.saturating_sub(INDEXER_QUOTA_MAX_RETENTION_SECS);

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;

        tx.execute(
            "DELETE FROM indexer_api_calls WHERE called_at <= ?1",
            params![retention_cutoff],
        )
        .map_err(db_err)?;

        let (used, retry_after_secs) =
            query_indexer_quota_window(&tx, indexer_id, limit, window_secs, now_secs)?;

        if let (Some(max), Some(retry_after_secs)) = (limit, retry_after_secs) {
            tx.commit().map_err(db_err)?;
            return Ok(IndexerApiQuotaReservation::Exceeded {
                used,
                limit: max,
                window_hours: effective_hours,
                retry_after_secs,
            });
        }

        tx.execute(
            "INSERT INTO indexer_api_calls (indexer_id, called_at, kind) VALUES (?1, ?2, ?3)",
            params![indexer_id, now_secs, kind],
        )
        .map_err(db_err)?;
        let row_id = tx.last_insert_rowid();
        tx.commit().map_err(db_err)?;

        Ok(IndexerApiQuotaReservation::Allowed {
            row_id,
            used: used.saturating_add(1),
            limit,
            window_hours: effective_hours,
        })
    }

    /// Release a previously reserved API call row (e.g. when aborted before sending on the wire).
    pub fn release_indexer_api_call(&self, row_id: i64) -> Result<bool> {
        let conn = self.conn.lock();
        let deleted = conn
            .execute(
                "DELETE FROM indexer_api_calls WHERE id = ?1",
                params![row_id],
            )
            .map_err(db_err)?;
        Ok(deleted > 0)
    }

    /// Read-only snapshot of an indexer's rolling-window API quota status at `now_secs`.
    pub fn indexer_api_quota_status(
        &self,
        indexer_id: &str,
        limit: Option<u32>,
        window_hours: u32,
        now_secs: i64,
    ) -> Result<IndexerApiQuotaStatus> {
        let (effective_hours, window_secs) = effective_quota_window_secs(window_hours);
        let conn = self.read_conn();
        let (used, retry_after_secs) =
            query_indexer_quota_window(&conn, indexer_id, limit, window_secs, now_secs)?;
        let remaining = limit.map(|l| l.saturating_sub(used));
        let exceeded = retry_after_secs.is_some();

        Ok(IndexerApiQuotaStatus {
            used,
            limit,
            window_hours: effective_hours,
            remaining,
            exceeded,
            retry_after_secs,
        })
    }

    /// Delete all recorded API call history for a removed indexer.
    pub fn delete_indexer_api_calls(&self, indexer_id: &str) -> Result<usize> {
        let conn = self.conn.lock();
        let deleted = conn
            .execute(
                "DELETE FROM indexer_api_calls WHERE indexer_id = ?1",
                params![indexer_id],
            )
            .map_err(db_err)?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod indexer_quota_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn rolling_window_expiration_and_exact_retry_after() {
        let store = StateStore::open("").unwrap();

        let r1 = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 1_000)
            .unwrap();
        assert!(matches!(
            r1,
            IndexerApiQuotaReservation::Allowed {
                used: 1,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));

        let r2 = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "nzb_fetch", 1_050)
            .unwrap();
        assert!(matches!(
            r2,
            IndexerApiQuotaReservation::Allowed {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));

        let r3 = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 1_100)
            .unwrap();
        assert_eq!(
            r3,
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 3_500,
            }
        );

        let st = store
            .indexer_api_quota_status("idx-1", Some(2), 1, 1_100)
            .unwrap();
        assert_eq!(
            st,
            IndexerApiQuotaStatus {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                remaining: Some(0),
                exceeded: true,
                retry_after_secs: Some(3_500),
            }
        );

        let r_before = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 4_599)
            .unwrap();
        assert_eq!(
            r_before,
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 1,
            }
        );

        let r_after = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 4_600)
            .unwrap();
        assert!(matches!(
            r_after,
            IndexerApiQuotaReservation::Allowed {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));

        let r_next = store
            .try_reserve_indexer_api_call("idx-1", Some(2), 1, "search", 4_600)
            .unwrap();
        assert_eq!(
            r_next,
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 50,
            }
        );
    }

    #[test]
    fn atomic_boundary_and_release_reclaims_quota_slot() {
        let store = StateStore::open("").unwrap();

        let r1 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_000)
            .unwrap();
        let r2 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_001)
            .unwrap();
        let r3 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_002)
            .unwrap();
        let row_id_3 = match r3 {
            IndexerApiQuotaReservation::Allowed {
                row_id, used: 3, ..
            } => row_id,
            other => panic!("expected 3rd reservation allowed, got {other:?}"),
        };
        assert!(matches!(
            r1,
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));
        assert!(matches!(
            r2,
            IndexerApiQuotaReservation::Allowed { used: 2, .. }
        ));

        let r4 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_003)
            .unwrap();
        assert!(matches!(
            r4,
            IndexerApiQuotaReservation::Exceeded {
                used: 3,
                limit: 3,
                ..
            }
        ));

        assert!(store.release_indexer_api_call(row_id_3).unwrap());
        assert!(!store.release_indexer_api_call(row_id_3).unwrap());

        let status = store
            .indexer_api_quota_status("idx-a", Some(3), 24, 10_003)
            .unwrap();
        assert_eq!(status.used, 2);
        assert_eq!(status.remaining, Some(1));
        assert!(!status.exceeded);
        assert_eq!(status.retry_after_secs, None);

        let r5 = store
            .try_reserve_indexer_api_call("idx-a", Some(3), 24, "search", 10_004)
            .unwrap();
        assert!(matches!(
            r5,
            IndexerApiQuotaReservation::Allowed { used: 3, .. }
        ));
    }

    #[test]
    fn quota_persists_across_state_store_reopen() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.db");

        {
            let store = StateStore::open(&db_path).unwrap();
            assert!(matches!(
                store
                    .try_reserve_indexer_api_call("idx-persist", Some(2), 24, "search", 50_000)
                    .unwrap(),
                IndexerApiQuotaReservation::Allowed { used: 1, .. }
            ));
            assert!(matches!(
                store
                    .try_reserve_indexer_api_call("idx-persist", Some(2), 24, "search", 50_010)
                    .unwrap(),
                IndexerApiQuotaReservation::Allowed { used: 2, .. }
            ));
        }

        let reopened = StateStore::open(&db_path).unwrap();
        let st = reopened
            .indexer_api_quota_status("idx-persist", Some(2), 24, 50_020)
            .unwrap();
        assert_eq!(st.used, 2);
        assert_eq!(st.remaining, Some(0));
        assert!(st.exceeded);
        assert_eq!(st.retry_after_secs, Some(86_380));

        assert!(matches!(
            reopened
                .try_reserve_indexer_api_call("idx-persist", Some(2), 24, "search", 50_020)
                .unwrap(),
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                retry_after_secs: 86_380,
                ..
            }
        ));
    }

    #[test]
    fn widening_window_retains_recent_calls_and_retention_prunes_old_rows() {
        let store = StateStore::open("").unwrap();
        let base = 10_000_000i64;

        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-w", Some(5), 1, "search", base)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));

        let t_2h = base + 7_200;
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-w", Some(5), 1, "search", t_2h)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));

        let st_24h = store
            .indexer_api_quota_status("idx-w", Some(5), 24, t_2h)
            .unwrap();
        assert_eq!(st_24h.used, 2);
        assert_eq!(st_24h.remaining, Some(3));

        let t_32d = base + 32 * 86_400;
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-w", Some(5), 720, "search", t_32d)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed { used: 1, .. }
        ));
        let st_30d = store
            .indexer_api_quota_status("idx-w", Some(5), 720, t_32d)
            .unwrap();
        assert_eq!(st_30d.used, 1);
    }

    #[test]
    fn delete_indexer_api_calls_and_unlimited_tracking() {
        let store = StateStore::open("").unwrap();

        for i in 0..3 {
            let res = store
                .try_reserve_indexer_api_call("idx-a", None, 24, "search", 1_000 + i)
                .unwrap();
            assert!(matches!(
                res,
                IndexerApiQuotaReservation::Allowed {
                    limit: None,
                    window_hours: 24,
                    ..
                }
            ));
        }
        store
            .try_reserve_indexer_api_call("idx-b", Some(10), 24, "search", 1_005)
            .unwrap();

        let st_a = store
            .indexer_api_quota_status("idx-a", None, 24, 1_010)
            .unwrap();
        assert_eq!(st_a.used, 3);
        assert_eq!(st_a.remaining, None);
        assert!(!st_a.exceeded);
        assert_eq!(st_a.retry_after_secs, None);

        assert_eq!(store.delete_indexer_api_calls("idx-a").unwrap(), 3);
        assert_eq!(
            store
                .indexer_api_quota_status("idx-a", None, 24, 1_010)
                .unwrap()
                .used,
            0
        );
        assert_eq!(
            store
                .indexer_api_quota_status("idx-b", Some(10), 24, 1_010)
                .unwrap()
                .used,
            1
        );
    }

    #[test]
    fn lowered_limit_reports_exact_retry_after_when_used_exceeds_limit() {
        let store = StateStore::open("").unwrap();

        for ts in [1_000i64, 1_600, 2_000] {
            assert!(matches!(
                store
                    .try_reserve_indexer_api_call("idx-lower", Some(3), 1, "search", ts)
                    .unwrap(),
                IndexerApiQuotaReservation::Allowed { .. }
            ));
        }

        // At t=2400 with limit lowered from 3 to 2: expiring t=1000 at t=4600 still leaves 2 >= 2.
        // A slot only opens when the 2nd oldest call (t=1600) expires at t=5200 (retry_after = 2800s).
        let st = store
            .indexer_api_quota_status("idx-lower", Some(2), 1, 2_400)
            .unwrap();
        assert_eq!(st.used, 3);
        assert_eq!(st.limit, Some(2));
        assert_eq!(st.remaining, Some(0));
        assert!(st.exceeded);
        assert_eq!(st.retry_after_secs, Some(2_800));

        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-lower", Some(2), 1, "search", 2_400)
                .unwrap(),
            IndexerApiQuotaReservation::Exceeded {
                used: 3,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 2_800,
            }
        ));

        // At t=4600 (after 1st call expires): 2 calls remain >= 2; retry_after = 600s until t=5200.
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-lower", Some(2), 1, "search", 4_600)
                .unwrap(),
            IndexerApiQuotaReservation::Exceeded {
                used: 2,
                limit: 2,
                window_hours: 1,
                retry_after_secs: 600,
            }
        ));

        // At t=5200 (exact retry_after from t=2400): slot opens immediately.
        assert!(matches!(
            store
                .try_reserve_indexer_api_call("idx-lower", Some(2), 1, "search", 5_200)
                .unwrap(),
            IndexerApiQuotaReservation::Allowed {
                used: 2,
                limit: Some(2),
                window_hours: 1,
                ..
            }
        ));
    }
}
