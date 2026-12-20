//! Deterministic SQLite workload. Timings are observations, never test thresholds.
use super::test_helpers::{nzb_doc, nzb_file};
use super::*;

const JOBS: usize = 65;
const FILES: usize = 16;
const PARTS: u32 = 420;
const BYTES: u64 = 768 * 1024;

fn fixture(i: usize) -> (JobRecord, NzbDocument) {
    let id = format!("NZBrush_nzo_{i:032x}");
    let files = (0..FILES)
        .map(|f| {
            let mut file = nzb_file(&format!("part{f}.rar"), "part", PARTS, BYTES, 1_700_000_000);
            for seg in &mut file.segments {
                let key = format!("{i}/{f}/{}", seg.number);
                let hash = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
                seg.message_id = format!("{}@example.invalid", hex::encode(&hash.as_ref()[..16]));
            }
            file
        })
        .collect();
    let doc = nzb_doc(&id, files);
    let job = JobRecord {
        bytes_total: FILES as u64 * PARTS as u64 * BYTES,
        content_hash: id.clone(),
        ..JobRecord::test_new(&id, &id)
    };
    (job, doc)
}

fn measure(store: &StateStore, phase: &str) {
    let db = store.conn.lock();
    let pragma = |name| {
        db.pragma_query_value(None, name, |r| r.get::<_, u64>(0))
            .unwrap()
    };
    let pages = pragma("page_count");
    let free = pragma("freelist_count");
    let size = pragma("page_size");
    let segments: u64 = db
        .query_row("SELECT count(*) FROM job_segments", [], |r| r.get(0))
        .unwrap();
    let payload: u64 = db
        .query_row(
            "SELECT sum(length(CAST(nzb_xml AS BLOB))) FROM job_payloads",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let path = std::path::Path::new(db.path().unwrap());
    let wal = path
        .with_extension("db-wal")
        .metadata()
        .map_or(0, |m| m.len());
    let main = path.metadata().unwrap().len();
    println!(
        "{phase} main_bytes={main} wal_bytes={wal} segments={segments} live_bytes={} allocated_bytes={} payload_bytes={payload}",
        (pages - free) * size,
        pages * size
    );
}

#[test]
#[ignore = "manual SQLite storage and latency comparison"]
fn storage_lifecycle_benchmark() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.db");
    let store = StateStore::open(&path).unwrap();
    let jobs: Vec<_> = (0..JOBS).map(fixture).collect();
    let updates: Vec<_> = (1..=PARTS)
        .map(|n| (n, (n - 1) as u64 * BYTES, BYTES, 0xaabbccdd))
        .collect();
    let start = nzbrush_test_support::Stopwatch::start();

    for (job, doc) in &jobs {
        store.insert_job(job, doc).unwrap();
    }
    let insert = start.elapsed();
    let start = nzbrush_test_support::Stopwatch::start();

    for (job, _) in &jobs {
        for f in 0..FILES {
            for batch in updates.chunks(64) {
                store
                    .mark_segments_verified_batch(&job.nzo_id, f, batch, BYTES * batch.len() as u64)
                    .unwrap();
            }
        }
    }
    let verify = start.elapsed();
    measure(&store, "active");
    let start = nzbrush_test_support::Stopwatch::start();

    for (job, _) in &jobs {
        for f in 0..FILES {
            assert_eq!(
                store
                    .get_verified_segments_for_file(&job.nzo_id, f)
                    .unwrap()
                    .len(),
                PARTS as usize
            );
        }
    }
    let read = start.elapsed();
    let start = nzbrush_test_support::Stopwatch::start();

    for (job, _) in &jobs {
        let mut done = job.clone();
        done.status = JobStatus::Completed;
        done.published = true;
        done.bytes_downloaded = done.bytes_total;
        store.update_job_progress(&done).unwrap();
        store
            .upsert_history(&HistoryRecord::test_new(
                &done.nzo_id,
                &done.name,
                "Completed",
            ))
            .unwrap();
    }
    let finish = start.elapsed();
    measure(&store, "completed");
    store.passive_wal_checkpoint().unwrap();
    measure(&store, "checkpoint");
    store
        .conn
        .lock()
        .execute(
            "INSERT INTO state_meta(key,value) VALUES('bench_recycle',1)",
            [],
        )
        .unwrap();
    measure(&store, "recycled");
    drop(store);
    let start = nzbrush_test_support::Stopwatch::start();

    let store = StateStore::open(&path).unwrap();
    let reopen = start.elapsed();
    for (job, doc) in &jobs {
        assert_eq!(
            store.get_job_nzb_xml(&job.nzo_id).unwrap().unwrap(),
            doc.to_xml()
        );
        assert_eq!(store.get_job_files(&job.nzo_id).unwrap().len(), FILES);
    }
    println!(
        "insert={insert:?} verify={verify:?} read={read:?} finish={finish:?} reopen={reopen:?}"
    );
}

#[test]
#[ignore = "manual mixed legacy database migration"]
fn storage_lifecycle_benchmark_upgrade() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let store = StateStore::open(&path).unwrap();
    let jobs: Vec<_> = (0..JOBS).map(fixture).collect();
    let active = 2;
    {
        let db = store.conn.lock();
        db.execute_batch("DROP TRIGGER temp.reclaim_published_segments; DROP TABLE job_segments;
            DELETE FROM state_meta WHERE key IN ('job_payload_zstd_v1','published_segments_reclaimed_v1','storage_upgrade_vacuum_v1');").unwrap();
        db.execute_batch(&crate::state::segments::CREATE_TABLE.replace(" WITHOUT ROWID", ""))
            .unwrap();
    }
    for (idx, (job, doc)) in jobs.iter().enumerate() {
        store.insert_job(job, doc).unwrap();
        let db = store.conn.lock();
        db.execute(
            "UPDATE job_payloads SET nzb_xml=? WHERE nzo_id=?",
            rusqlite::params![doc.to_xml(), job.nzo_id],
        )
        .unwrap();
        if idx >= active {
            db.execute(
                "UPDATE jobs SET status='Completed',published=1 WHERE nzo_id=?",
                [&job.nzo_id],
            )
            .unwrap();
        } else {
            drop(db);
            store
                .mark_segment_verified(&job.nzo_id, 0, 1, 0, BYTES, 123)
                .unwrap();
        }
    }
    store.passive_wal_checkpoint().unwrap();
    measure(&store, "legacy");
    drop(store);
    let before = path.metadata().unwrap().len();
    let start = nzbrush_test_support::Stopwatch::start();

    let store = StateStore::open(&path).unwrap();
    println!(
        "migration={:?} closed_legacy_main_bytes={before}",
        start.elapsed()
    );
    measure(&store, "upgraded");
    for (idx, (job, doc)) in jobs.iter().enumerate() {
        assert_eq!(
            store.get_job_nzb_xml(&job.nzo_id).unwrap().unwrap(),
            doc.to_xml()
        );
        assert_eq!(store.get_job_files(&job.nzo_id).unwrap().len(), FILES);
        for f in 0..FILES {
            assert_eq!(
                store.get_file_segments(&job.nzo_id, f).unwrap().len(),
                if idx < active { PARTS as usize } else { 0 }
            );
        }
        if idx < active {
            assert_eq!(
                store
                    .get_verified_segments_for_file(&job.nzo_id, 0)
                    .unwrap()
                    .len(),
                1
            );
        }
    }
    assert!(path.metadata().unwrap().len() < before / 2);
}
