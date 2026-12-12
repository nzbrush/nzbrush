use super::*;
use tempfile::tempdir;

#[test]
fn test_range_set_out_of_order_and_duplicates() {
    let mut rs = RangeSet::new();
    assert_eq!(rs.insert(700, 1500), 800);
    assert_eq!(rs.insert(1500, 2048), 548);
    assert!(!rs.is_complete(2048));
    assert_eq!(
        rs.missing_ranges(2048),
        vec![ByteRange { start: 0, end: 700 }]
    );
    // Duplicate insert is idempotent
    assert_eq!(rs.insert(700, 1500), 0);
    assert_eq!(rs.insert(0, 700), 700);
    assert!(rs.is_complete(2048));
    assert!(rs.missing_ranges(2048).is_empty());
}

#[test]
fn test_direct_write_and_crash_reconcile() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("payload.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let mut payload = Vec::with_capacity(2048);
    for _ in 0..8 {
        payload.extend(0u8..=255u8);
    }

    // Write part 3 and part 2 first (out of order)
    let mut asm = FileAssembler::new(path.clone(), true, 1024, metrics.clone());
    let p2 = payload[700..1500].to_vec();
    let p3 = payload[1500..2048].to_vec();
    assert!(asm
        .write_segment(
            3,
            1500,
            p3.clone(),
            crc32fast::hash(&p3),
            2048,
            Some(crc32fast::hash(&payload))
        )
        .unwrap());
    assert!(asm
        .write_segment(2, 700, p2.clone(), crc32fast::hash(&p2), 2048, None)
        .unwrap());
    asm.flush_available().unwrap();

    // Simulate crash before part 1 arrives; even though file length is 2048 (sparse), it is NOT complete
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 2048);
    assert!(asm.finalize().is_err());

    let persisted: Vec<VerifiedSegmentRecord> = asm.verified_segments().values().cloned().collect();
    drop(asm);

    // Restart and reconcile
    let mut asm2 = FileAssembler::new(path.clone(), true, 1024, metrics.clone());
    let rep = asm2
        .reconcile_from_disk(Some(2048), Some(crc32fast::hash(&payload)), persisted)
        .unwrap();
    assert_eq!(rep.kept_segments, vec![2, 3]);
    assert!(rep.invalidated_segments.is_empty());

    // Write part 1 and finalize
    let p1 = payload[0..700].to_vec();
    assert!(asm2
        .write_segment(1, 0, p1.clone(), crc32fast::hash(&p1), 2048, None)
        .unwrap());
    // Duplicate part 2 should be no-op
    assert!(!asm2
        .write_segment(2, 700, p2.clone(), crc32fast::hash(&p2), 2048, None)
        .unwrap());

    let fin = asm2.finalize().unwrap();
    assert_eq!(fin.total_size, 2048);
    assert_eq!(std::fs::read(&path).unwrap(), payload);
}

#[test]
fn test_sequential_mode_out_of_order_spill_and_finalize() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("ooo_seq.bin");
    let metrics = Arc::new(StorageMetrics::default());

    // 120 segments of 1024 bytes = 120 KiB total, with a 16 KiB cache limit so multiple spills occur.
    let seg_size = 1024usize;
    let num_segs = 120usize;
    let total = (seg_size * num_segs) as u64;
    let payload: Vec<u8> = (0..(seg_size * num_segs))
        .map(|i| ((i * 73 + 19) % 256) as u8)
        .collect();
    let whole_crc = crc32fast::hash(&payload);

    let mut asm = FileAssembler::new(path.clone(), false, 16 * 1024, metrics.clone());

    // Deliver segments 1..119 first while holding back segment 0, forcing multiple cache spills,
    // then deliver segment 0, then deliver segments 100..120 out of order.
    for idx in 1..100 {
        let off = (idx * seg_size) as u64;
        let chunk = payload[idx * seg_size..(idx + 1) * seg_size].to_vec();
        let crc = crc32fast::hash(&chunk);
        assert!(asm
            .write_segment((idx + 1) as u32, off, chunk, crc, total, None)
            .unwrap());
    }

    // Now deliver segment 0 (bridging the spilled range 1..100)
    let seg0 = payload[0..seg_size].to_vec();
    assert!(asm
        .write_segment(1, 0, seg0.clone(), crc32fast::hash(&seg0), total, None)
        .unwrap());

    // Deliver remaining segments 100..120 in reverse order so tail sits in cache until finalize
    for idx in (100..num_segs).rev() {
        let off = (idx * seg_size) as u64;
        let chunk = payload[idx * seg_size..(idx + 1) * seg_size].to_vec();
        let crc = crc32fast::hash(&chunk);
        let fcrc = if idx + 1 == num_segs {
            Some(whole_crc)
        } else {
            None
        };
        assert!(asm
            .write_segment((idx + 1) as u32, off, chunk, crc, total, fcrc)
            .unwrap());
    }

    let fin = asm.finalize().unwrap();
    assert_eq!(fin.total_size, total);
    assert_eq!(fin.computed_crc32, Some(whole_crc));
    assert_eq!(asm.cached_bytes(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), payload);
}

#[test]
fn test_vectored_flush_over_64_contiguous_segments() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vectored.bin");
    let metrics = Arc::new(StorageMetrics::default());

    // 80 contiguous 1 KiB segments (exceeds MAX_IOV = 64) buffered in a 128 KiB cache
    let seg_size = 1024usize;
    let num_segs = 80usize;
    let total = (seg_size * num_segs) as u64;
    let payload: Vec<u8> = (0..(seg_size * num_segs))
        .map(|i| ((i * 29 + 7) % 256) as u8)
        .collect();
    let whole_crc = crc32fast::hash(&payload);

    let mut asm = FileAssembler::new(path.clone(), true, 128 * 1024, metrics.clone());
    for idx in 0..num_segs {
        let off = (idx * seg_size) as u64;
        let chunk = payload[idx * seg_size..(idx + 1) * seg_size].to_vec();
        let crc = crc32fast::hash(&chunk);
        let fcrc = if idx + 1 == num_segs {
            Some(whole_crc)
        } else {
            None
        };
        assert!(asm
            .write_segment((idx + 1) as u32, off, chunk, crc, total, fcrc)
            .unwrap());
    }
    assert_eq!(asm.cached_bytes(), seg_size * num_segs);

    let fin = asm.finalize().unwrap();
    assert_eq!(fin.total_size, total);
    assert_eq!(fin.computed_crc32, Some(whole_crc));
    assert_eq!(asm.cached_bytes(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), payload);
}

#[test]
fn test_preexisting_partial_file_preserved_and_resumed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("partial.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let payload: Vec<u8> = (0..4096).map(|i| ((i * 41 + 3) % 256) as u8).collect();
    let whole_crc = crc32fast::hash(&payload);

    // Pre-populate first 2048 bytes on disk as if from an earlier partial download
    std::fs::write(&path, &payload[..2048]).unwrap();

    let mut asm = FileAssembler::open_or_create(path.clone(), false, 4096, metrics.clone());
    asm.set_expected_meta(Some(4096), Some(whole_crc));
    asm.mark_preexisting_ranges(&[(0, 2048)]);

    // Write the remaining second half
    let tail = payload[2048..4096].to_vec();
    assert!(asm
        .write_segment(
            2,
            2048,
            tail.clone(),
            crc32fast::hash(&tail),
            4096,
            Some(whole_crc)
        )
        .unwrap());

    let fin = asm.finalize().unwrap();
    assert_eq!(fin.total_size, 4096);
    assert_eq!(fin.computed_crc32, Some(whole_crc));
    assert_eq!(std::fs::read(&path).unwrap(), payload);
}

#[test]
fn test_article_buf_pool_reuse_and_bounds() {
    // Clear any pre-existing pooled buffers from concurrent tests in this process,
    // using a test-only mutex so parallel pool tests cannot interleave.
    static POOL_TEST_LOCK: Mutex<()> = Mutex::new(());
    let _guard = POOL_TEST_LOCK.lock();
    ARTICLE_BUF_POOL.lock().clear();

    // Out-of-range buffers (< 64 KiB or > 2 MiB) are never pooled.
    release_article_buf(Vec::with_capacity(16 * 1024));
    release_article_buf(Vec::with_capacity(3 * 1024 * 1024));
    assert_eq!(ARTICLE_BUF_POOL.lock().len(), 0);

    // Exact reuse returns the same backing allocation, cleared.
    let mut buf = Vec::with_capacity(256 * 1024);
    buf.extend_from_slice(&[0xAB; 1024]);
    let ptr_before = buf.as_ptr();
    release_article_buf(buf);
    assert_eq!(ARTICLE_BUF_POOL.lock().len(), 1);

    let reused = acquire_article_buf(256 * 1024);
    assert!(reused.is_empty());
    assert!(reused.capacity() >= 256 * 1024);
    assert_eq!(reused.as_ptr(), ptr_before);
    assert_eq!(ARTICLE_BUF_POOL.lock().len(), 0);

    // Within-2x reuse grows and pops the largest qualifying buffer.
    release_article_buf(reused);
    let grown = acquire_article_buf(384 * 1024);
    assert!(grown.is_empty());
    assert!(grown.capacity() >= 384 * 1024);
    assert_eq!(ARTICLE_BUF_POOL.lock().len(), 0);
    drop(grown);

    // Pool capacity is strictly capped at ARTICLE_BUF_POOL_MAX_COUNT (24).
    for _ in 0..40 {
        release_article_buf(Vec::with_capacity(128 * 1024));
    }
    assert_eq!(ARTICLE_BUF_POOL.lock().len(), ARTICLE_BUF_POOL_MAX_COUNT);

    // Requests outside [64 KiB, 2 MiB] bypass the pool without draining it.
    let tiny = acquire_article_buf(1024);
    assert!(tiny.capacity() >= 1024 && tiny.capacity() < ARTICLE_BUF_MIN_CAP);
    assert_eq!(ARTICLE_BUF_POOL.lock().len(), ARTICLE_BUF_POOL_MAX_COUNT);

    // Clean up after test
    ARTICLE_BUF_POOL.lock().clear();
}

#[test]
fn test_reconcile_with_par2_fragments_and_zero_reread_restore() {
    use crate::par2::{create_par2_set, load_par2_files, verify_par2_set, StreamingPar2Verifier};
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let file_path = dir.path().join("payload.bin");
    let total = 7500usize;
    let data: Vec<u8> = (0..total).map(|i| ((i * 29 + 11) % 256) as u8).collect();
    std::fs::write(&file_path, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&file_path),
        dir.path(),
        "reconcile_par2",
        3000,
        &[(0, 1)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("payload.bin").unwrap();

    let persisted = vec![
        VerifiedSegmentRecord {
            seg_number: 1,
            offset: 0,
            len: 2000,
            crc32: crc32fast::hash(&data[0..2000]),
        },
        VerifiedSegmentRecord {
            seg_number: 2,
            offset: 2000,
            len: 2500,
            crc32: crc32fast::hash(&data[2000..4500]),
        },
    ];

    // 1. Reconcile reads persisted segments once and emits PAR2 slice fragments.
    let metrics = Arc::new(StorageMetrics::default());
    let mut asm = FileAssembler::new(file_path.clone(), true, 1024 * 1024, metrics.clone());
    let rep = asm
        .reconcile_from_disk_with_par2(
            Some(total as u64),
            Some(crc32fast::hash(&data)),
            persisted.clone(),
            Some(&spec),
        )
        .unwrap();
    assert_eq!(rep.kept_segments, vec![1, 2]);
    assert!(rep.invalidated_segments.is_empty());
    assert_eq!(metrics.total_bytes_read.load(Ordering::Relaxed), 4500);

    sv.record_slice_crc_fragments("payload.bin", &rep.par2_fragments);
    // Feed remaining tail segment as if downloaded post-restart
    let tail_frags = crate::par2::compute_par2_range_crc_fragments(
        &spec,
        4500,
        &data[4500..],
        total as u64,
        Some(crc32fast::hash(&data[4500..])),
    );
    sv.record_slice_crc_fragments("payload.bin", &tail_frags);

    let vrep = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(!vrep.needs_repair);
    assert_eq!(vrep.valid_slices, 3);
    assert_eq!(vrep.disk_reread_bytes, 0);

    // 2. Restoring persisted segments cleanly lets finalize() verify whole-file CRC with 0 reads.
    let metrics2 = Arc::new(StorageMetrics::default());
    let mut asm2 = FileAssembler::new(file_path.clone(), true, 1024 * 1024, metrics2.clone());
    asm2.restore_verified_segments(persisted);
    asm2.set_expected_meta(Some(total as u64), Some(crc32fast::hash(&data)));
    asm2.write_segment(
        3,
        4500,
        data[4500..].to_vec(),
        crc32fast::hash(&data[4500..]),
        total as u64,
        Some(crc32fast::hash(&data)),
    )
    .unwrap();
    let fin = asm2.finalize().unwrap();
    assert_eq!(fin.computed_crc32, Some(crc32fast::hash(&data)));
    assert_eq!(metrics2.total_bytes_read.load(Ordering::Relaxed), 0);
}

#[test]
fn test_rangeset_matches_byte_oracle_across_overlaps_bridges_and_removals() {
    const CAP: usize = 512;
    let mut rs = RangeSet::new();
    let mut oracle = [false; CAP];

    // Seed 24 disjoint 4-byte islands so a single large insert exercises >16-interval overflow bridging
    for i in 0..24 {
        let s = i * 10 + 2;
        let e = s + 4;
        let added = rs.insert(s as u64, e as u64);
        let mut exp_added = 0u64;
        for slot in &mut oracle[s..e] {
            if !*slot {
                *slot = true;
                exp_added += 1;
            }
        }
        assert_eq!(added, exp_added);
    }

    let ops: &[(bool, usize, usize)] = &[
        (true, 6, 12),   // bridge two adjacent/overlapping islands
        (true, 0, 2),    // left-touching prepend
        (true, 7, 11),   // completely duplicate subset -> 0
        (true, 20, 225), // bridge >16 disjoint islands at once
        (false, 45, 90), // split middle of merged interval
        (false, 0, 15),  // trim left prefix across boundary
        (true, 40, 100), // re-bridge removed hole
        (true, 0, CAP),  // cover full range
    ];

    for &(is_insert, s, e) in ops {
        if is_insert {
            let added = rs.insert(s as u64, e as u64);
            let mut exp_added = 0u64;
            for slot in &mut oracle[s..e] {
                if !*slot {
                    *slot = true;
                    exp_added += 1;
                }
            }
            assert_eq!(added, exp_added, "mismatch on insert({s}, {e})");
        } else {
            rs.remove_range(s as u64, e as u64);
            for slot in &mut oracle[s..e] {
                *slot = false;
            }
        }
        let exp_cov = oracle.iter().filter(|&&b| b).count() as u64;
        assert_eq!(rs.covered_bytes(), exp_cov);
        for probe_s in (0..CAP).step_by(17) {
            let probe_e = (probe_s + 13).min(CAP);
            let exp_contains = oracle[probe_s..probe_e].iter().all(|&b| b);
            assert_eq!(
                rs.contains_range(probe_s as u64, probe_e as u64),
                exp_contains
            );
        }
    }
    assert!(rs.is_complete(CAP as u64));
}

#[test]
fn test_authoritative_size_late_revalidation_and_overlap_conflicts() {
    let dir = tempdir().unwrap();
    let metrics = Arc::new(StorageMetrics::default());

    let true_len = 3000usize;
    let payload: Vec<u8> = (0..true_len)
        .map(|i| ((i * 43 + 17) & 0xFF) as u8)
        .collect();

    // 1. Conflicting tentative yEnc sizes WITHOUT authoritative PAR2 must fail `finalize()`.
    {
        let p_no_par2 = dir.path().join("no_par2_conflict.bin");
        let mut asm = FileAssembler::new(p_no_par2, true, 64 * 1024, metrics.clone());
        let s1 = payload[0..1000].to_vec();
        let s2 = payload[1000..2000].to_vec();
        let s3 = payload[2000..3000].to_vec();
        assert!(asm
            .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 1500, None)
            .unwrap());
        assert!(asm
            .write_segment(2, 1000, s2.clone(), crc32fast::hash(&s2), 900, None)
            .unwrap());
        assert!(asm
            .write_segment(3, 2000, s3.clone(), crc32fast::hash(&s3), 750, None)
            .unwrap());
        assert!(asm.has_tentative_size_conflict());
        let err = asm.finalize().unwrap_err();
        assert!(
            err.to_string().contains("Conflicting total file size"),
            "got {err}"
        );
    }

    // 2. Late `apply_authoritative_size` supersedes tentative conflicts, evicts out-of-bounds
    //    segments (both flushed and cached), truncates disk tail, and finalizes once valid data arrives.
    {
        let p_late = dir.path().join("late_par2.bin");
        let mut asm = FileAssembler::new(p_late.clone(), true, 4096, metrics.clone());
        let s2 = payload[1000..2000].to_vec();
        let bad_oob = vec![0xEEu8; 1200]; // [2000..3200) exceeds true_len=3000!
        assert!(asm
            .write_segment(2, 1000, s2.clone(), crc32fast::hash(&s2), 800, None)
            .unwrap());
        assert!(asm
            .write_segment(
                99,
                2000,
                bad_oob.clone(),
                crc32fast::hash(&bad_oob),
                900,
                None
            )
            .unwrap());
        asm.flush_all().unwrap();
        assert_eq!(std::fs::metadata(&p_late).unwrap().len(), 3200);

        let rep = asm.apply_authoritative_size(true_len as u64).unwrap();
        assert_eq!(rep.evicted_segments, vec![99]);
        assert_eq!(rep.evicted_bytes, 1200);
        assert_eq!(std::fs::metadata(&p_late).unwrap().len(), 3000);
        assert!(!asm.has_tentative_size_conflict());

        // Subsequent out-of-bounds segment is rejected immediately
        let bad2 = vec![0xAAu8; 500];
        assert!(asm
            .write_segment(100, 2700, bad2.clone(), crc32fast::hash(&bad2), 5000, None)
            .is_err());

        // Remaining valid segments with conflicting `=ybegin size` hints and bogus whole-file CRC succeed
        let s1 = payload[0..1000].to_vec();
        let s3 = payload[2000..3000].to_vec();
        assert!(asm
            .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 1234, None)
            .unwrap());
        assert!(asm
            .write_segment(
                3,
                2000,
                s3.clone(),
                crc32fast::hash(&s3),
                567,
                Some(0xDEAD_BEEF),
            )
            .unwrap());
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 3000);
        assert_eq!(std::fs::read(&p_late).unwrap(), payload);
    }

    // 3. Conflicting overlapping segments are rejected and prevent `finalize()` from claiming clean completion.
    {
        let p_ov = dir.path().join("overlap.bin");
        let mut asm = FileAssembler::new(p_ov, true, 64 * 1024, metrics);
        asm.apply_authoritative_size(2000).unwrap();
        let a = vec![0x11u8; 1000];
        let b_partial = vec![0x22u8; 1000]; // [500..1500) conflicts with [0..1000)
        let c_tail = vec![0x33u8; 1000];
        assert!(asm
            .write_segment(1, 0, a.clone(), crc32fast::hash(&a), 2000, None)
            .unwrap());
        // Exact duplicate is idempotent (`Ok(false)`)
        assert!(!asm
            .write_segment(1, 0, a.clone(), crc32fast::hash(&a), 2000, None)
            .unwrap());
        // Partial conflicting overlap is rejected
        let ov_err = asm
            .write_segment(
                2,
                500,
                b_partial.clone(),
                crc32fast::hash(&b_partial),
                2000,
                None,
            )
            .unwrap_err();
        assert!(ov_err.to_string().contains("overlapping"), "got {ov_err}");
        // Even if `[1000..2000)` arrives so `[0..2000)` is covered on disk, `finalize()` still flags the conflict
        assert!(asm
            .write_segment(
                3,
                1000,
                c_tail.clone(),
                crc32fast::hash(&c_tail),
                2000,
                None
            )
            .unwrap());
        assert!(asm.finalize().is_err());
    }
}

#[test]
fn test_multipart_conflicting_per_part_file_crc_without_par2_succeeds() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("z_pc1.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let payload: Vec<u8> = (0..3072)
        .map(|i| (((i * 53) ^ (((i >> 8) * 17) + 11)) & 0xFF) as u8)
        .collect();
    let whole_crc = crc32fast::hash(&payload);
    let s1 = payload[0..1024].to_vec();
    let s2 = payload[1024..2048].to_vec();
    let s3 = payload[2048..3072].to_vec();
    let c1 = crc32fast::hash(&s1);
    let c2 = crc32fast::hash(&s2);
    let c3 = crc32fast::hash(&s3);
    assert_ne!(c1, c2);
    assert_ne!(c2, c3);
    assert_ne!(c1, c3);
    assert_ne!(c3, whole_crc);

    // Buggy poster writes `crc32=<part_crc>` on every part without PAR2 (`z_pc1_*`).
    let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
    assert!(asm.write_segment(1, 0, s1, c1, 3072, Some(c1)).unwrap());
    assert!(asm.write_segment(2, 1024, s2, c2, 3072, Some(c2)).unwrap());
    assert!(asm.write_segment(3, 2048, s3, c3, 3072, Some(c3)).unwrap());

    let fin = asm.finalize().unwrap();
    assert_eq!(fin.total_size, 3072);
    assert_eq!(fin.computed_crc32, Some(whole_crc));
    assert_eq!(metrics.total_bytes_read.load(Ordering::Relaxed), 0);
    assert_eq!(std::fs::read(&path).unwrap(), payload);
}

#[test]
fn test_multipart_non_final_bad_file_crc_order_independent() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..3072).map(|i| ((i * 37 + 23) & 0xFF) as u8).collect();
    let whole_crc = crc32fast::hash(&payload);
    let parts = [
        (
            1u32,
            0u64,
            payload[0..1024].to_vec(),
            Some(whole_crc ^ 0xBAD1_0001),
        ),
        (2u32, 1024u64, payload[1024..2048].to_vec(), None),
        (3u32, 2048u64, payload[2048..3072].to_vec(), Some(whole_crc)),
    ];

    // Forward (1, 2, 3) and reversed (3, 2, 1) arrival orders must both succeed deterministically (`z_pc2_x`).
    for (label, order) in [("forward", [0usize, 1, 2]), ("reversed", [2usize, 1, 0])] {
        let path = dir.path().join(format!("z_pc2_{label}.bin"));
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        for idx in order {
            let (seg_no, off, ref bytes, fcrc) = parts[idx];
            assert!(asm
                .write_segment(
                    seg_no,
                    off,
                    bytes.clone(),
                    crc32fast::hash(bytes),
                    3072,
                    fcrc
                )
                .unwrap());
        }
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 3072, "order={label}");
        assert_eq!(fin.computed_crc32, Some(whole_crc), "order={label}");
        assert_eq!(
            metrics.total_bytes_read.load(Ordering::Relaxed),
            0,
            "order={label}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), payload, "order={label}");
    }
}

#[test]
fn test_multipart_bad_final_whole_file_crc_with_valid_parts_succeeds() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("y_bcrc.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let payload: Vec<u8> = (0..3072).map(|i| ((i * 61 + 5) & 0xFF) as u8).collect();
    let whole_crc = crc32fast::hash(&payload);
    let bogus_whole_crc = whole_crc ^ 0xDEAD_BEEF;

    // Only the final part declares a wrong whole-file `crc32=`, while every part verified `pcrc32=`.
    let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
    let s1 = payload[0..1024].to_vec();
    let s2 = payload[1024..2048].to_vec();
    let s3 = payload[2048..3072].to_vec();
    assert!(asm
        .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 3072, None)
        .unwrap());
    assert!(asm
        .write_segment(2, 1024, s2.clone(), crc32fast::hash(&s2), 3072, None)
        .unwrap());
    assert!(asm
        .write_segment(
            3,
            2048,
            s3.clone(),
            crc32fast::hash(&s3),
            3072,
            Some(bogus_whole_crc)
        )
        .unwrap());

    let fin = asm.finalize().unwrap();
    assert_eq!(fin.total_size, 3072);
    assert_eq!(fin.computed_crc32, Some(whole_crc));
    assert_eq!(fin.declared_crc32, Some(bogus_whole_crc));
    assert_eq!(metrics.total_bytes_read.load(Ordering::Relaxed), 0);
    assert_eq!(std::fs::read(&path).unwrap(), payload);
}

#[test]
fn test_multipart_missing_part_crc_still_enforces_whole_file_crc() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..3072).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
    let whole_crc = crc32fast::hash(&payload);
    let bogus_whole_crc = whole_crc ^ 0x1234_5678;

    // Negative control 1: if any multi-part segment lacked `pcrc32=`, a mismatched non-conflicting
    // whole-file `crc32=` must still fail `finalize()`.
    {
        let path = dir.path().join("missing_pcrc_bad.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path, true, 64 * 1024, metrics);
        let s1 = payload[0..1024].to_vec();
        let s2 = payload[1024..2048].to_vec();
        let s3 = payload[2048..3072].to_vec();
        assert!(asm
            .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 3072, None)
            .unwrap());
        assert!(asm
            .write_segment(2, 1024, s2.clone(), crc32fast::hash(&s2), 3072, None)
            .unwrap());
        asm.mark_missing_part_crc();
        assert!(asm
            .write_segment(
                3,
                2048,
                s3.clone(),
                crc32fast::hash(&s3),
                3072,
                Some(bogus_whole_crc)
            )
            .unwrap());

        let err = asm.finalize().unwrap_err();
        assert!(
            err.to_string().contains("Whole-file CRC32 mismatch"),
            "got {err}"
        );
    }

    // Matching whole-file `crc32=` still succeeds even when a part lacked `pcrc32=`.
    {
        let path = dir.path().join("missing_pcrc_ok.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics);
        let s1 = payload[0..1024].to_vec();
        let s2 = payload[1024..2048].to_vec();
        let s3 = payload[2048..3072].to_vec();
        assert!(asm
            .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 3072, None)
            .unwrap());
        assert!(asm
            .write_segment(2, 1024, s2.clone(), crc32fast::hash(&s2), 3072, None)
            .unwrap());
        asm.mark_missing_part_crc();
        assert!(asm
            .write_segment(
                3,
                2048,
                s3.clone(),
                crc32fast::hash(&s3),
                3072,
                Some(whole_crc)
            )
            .unwrap());

        let fin = asm.finalize().unwrap();
        assert_eq!(fin.computed_crc32, Some(whole_crc));
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }
}

#[test]
fn test_single_part_wrong_declared_file_crc_still_fails() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("single_part_bad_crc.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let payload: Vec<u8> = (0..1024).map(|i| ((i * 29 + 3) & 0xFF) as u8).collect();
    let whole_crc = crc32fast::hash(&payload);
    let bogus_crc = whole_crc ^ 0xCAFE_BABE;

    // Negative control 2: single-part file with wrong whole-file `crc32=` must still fail `finalize()`.
    let mut asm = FileAssembler::new(path, true, 64 * 1024, metrics);
    assert!(asm
        .write_segment(1, 0, payload, whole_crc, 1024, Some(bogus_crc))
        .unwrap());

    let err = asm.finalize().unwrap_err();
    assert!(
        err.to_string().contains("Whole-file CRC32 mismatch"),
        "got {err}"
    );
}

#[test]
fn test_crc_flags_preserved_across_clean_checkpoint_and_reconcile_and_cleared_on_empty_reconcile() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..3072)
        .map(|i| (((i * 43) ^ (((i >> 8) * 19) + 17)) & 0xFF) as u8)
        .collect();
    let whole_crc = crc32fast::hash(&payload);

    // Corrupt 1 bit in segment 1 (which lacked `pcrc32=`, so its decoder-computed CRC matches the
    // corrupt wire bytes rather than the original payload).
    let mut s1_corrupt = payload[0..1024].to_vec();
    s1_corrupt[42] ^= 0x01;
    let c1_corrupt = crc32fast::hash(&s1_corrupt);
    let s2 = payload[1024..2048].to_vec();
    let c2 = crc32fast::hash(&s2);
    let s3 = payload[2048..3072].to_vec();
    let c3 = crc32fast::hash(&s3);

    // 1. Clean checkpoint restore preserves `has_unverified_part_crc` and still catches corruption.
    {
        let path = dir.path().join("clean_resume_unverified.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        assert!(asm
            .write_segment(1, 0, s1_corrupt.clone(), c1_corrupt, 3072, None)
            .unwrap());
        asm.mark_missing_part_crc();
        assert!(asm.has_unverified_part_crc());
        assert!(!asm.declared_file_crc_conflicted());
        asm.flush_all().unwrap();
        let cp = asm.resume_checkpoint().unwrap();
        assert!(cp.has_unverified_part_crc);
        assert!(!cp.declared_file_crc_conflicted);
        let persisted: Vec<VerifiedSegmentRecord> =
            asm.verified_segments().values().cloned().collect();
        drop(asm);

        let mut asm2 = FileAssembler::new(path, false, 16 * 1024, metrics);
        assert!(asm2.restore_verified_segments(persisted).is_empty());
        asm2.mark_preexisting_ranges(&cp.ranges);
        asm2.set_expected_meta(cp.total_size, cp.declared_crc32);
        asm2.restore_crc_flags(cp.has_unverified_part_crc, cp.declared_file_crc_conflicted);
        assert!(asm2.has_unverified_part_crc());
        assert!(asm2
            .write_segment(2, 1024, s2.clone(), c2, 3072, None)
            .unwrap());
        assert!(asm2
            .write_segment(3, 2048, s3.clone(), c3, 3072, Some(whole_crc))
            .unwrap());

        let err = asm2.finalize().unwrap_err();
        assert!(
            err.to_string().contains("Whole-file CRC32 mismatch"),
            "clean restore must still catch 1-bit corruption: {err}"
        );
    }

    // 2. Crash recovery (`reconcile_from_disk`) preserves `has_unverified_part_crc` when segments
    //    survive reconciliation, and catches the 1-bit corruption on finalize.
    {
        let path = dir.path().join("crash_reconcile_unverified.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        assert!(asm
            .write_segment(1, 0, s1_corrupt.clone(), c1_corrupt, 3072, None)
            .unwrap());
        asm.mark_missing_part_crc();
        asm.flush_all().unwrap();
        let persisted: Vec<VerifiedSegmentRecord> =
            asm.verified_segments().values().cloned().collect();
        drop(asm);

        let mut asm2 = FileAssembler::new(path, true, 64 * 1024, metrics);
        asm2.restore_crc_flags(true, false);
        let rep = asm2
            .reconcile_from_disk(Some(3072), None, persisted)
            .unwrap();
        assert_eq!(rep.kept_segments, vec![1]);
        assert!(asm2.has_unverified_part_crc());
        assert!(asm2
            .write_segment(2, 1024, s2.clone(), c2, 3072, None)
            .unwrap());
        assert!(asm2
            .write_segment(3, 2048, s3.clone(), c3, 3072, Some(whole_crc))
            .unwrap());

        let err = asm2.finalize().unwrap_err();
        assert!(
            err.to_string().contains("Whole-file CRC32 mismatch"),
            "crash reconcile must still catch 1-bit corruption: {err}"
        );
    }

    // 3. Invalidated-on-disk reconcile (`kept.is_empty()`) clears stale flags cleanly.
    {
        let path = dir.path().join("invalidated_reconcile.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        assert!(asm
            .write_segment(1, 0, s1_corrupt.clone(), c1_corrupt, 3072, None)
            .unwrap());
        asm.mark_missing_part_crc();
        asm.mark_declared_file_crc_conflicted();
        asm.flush_all().unwrap();
        let persisted: Vec<VerifiedSegmentRecord> =
            asm.verified_segments().values().cloned().collect();
        drop(asm);

        // Corrupt the on-disk file so every persisted segment fails reconcile CRC check.
        std::fs::write(&path, vec![0xFFu8; 1024]).unwrap();
        let mut asm2 = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        asm2.restore_crc_flags(true, true);
        let rep = asm2
            .reconcile_from_disk(Some(3072), None, persisted.clone())
            .unwrap();
        assert!(rep.kept_segments.is_empty());
        assert!(!asm2.has_unverified_part_crc());
        assert!(!asm2.declared_file_crc_conflicted());

        // Missing file on disk also clears stale flags cleanly.
        std::fs::remove_file(&path).unwrap();
        let mut asm3 = FileAssembler::new(path, true, 64 * 1024, metrics);
        asm3.restore_crc_flags(true, true);
        let rep3 = asm3
            .reconcile_from_disk(Some(3072), None, persisted)
            .unwrap();
        assert!(rep3.kept_segments.is_empty());
        assert!(!asm3.has_unverified_part_crc());
        assert!(!asm3.declared_file_crc_conflicted());
    }

    // 4. `declared_file_crc_conflicted` is exported by checkpoint and preserved across restore/reconcile.
    {
        let path = dir.path().join("conflicted_crc_resume.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let s1 = payload[0..1024].to_vec();
        let c1 = crc32fast::hash(&s1);
        assert_ne!(c1, c2);
        assert_ne!(c2, whole_crc);
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        assert!(asm
            .write_segment(1, 0, s1.clone(), c1, 3072, Some(c1))
            .unwrap());
        assert!(asm
            .write_segment(2, 1024, s2.clone(), c2, 3072, Some(c2))
            .unwrap());
        assert!(asm.declared_file_crc_conflicted());
        asm.flush_all().unwrap();
        let cp = asm.resume_checkpoint().unwrap();
        assert!(!cp.has_unverified_part_crc);
        assert!(cp.declared_file_crc_conflicted);
        let persisted: Vec<VerifiedSegmentRecord> =
            asm.verified_segments().values().cloned().collect();
        drop(asm);

        // Clean restore with conflicting flag preserved even when seg 3 repeats `Some(c2)`.
        let mut asm_clean = FileAssembler::new(path.clone(), false, 16 * 1024, metrics.clone());
        assert!(asm_clean
            .restore_verified_segments(persisted.clone())
            .is_empty());
        asm_clean.mark_preexisting_ranges(&cp.ranges);
        asm_clean.set_expected_meta(cp.total_size, cp.declared_crc32);
        asm_clean.restore_crc_flags(cp.has_unverified_part_crc, cp.declared_file_crc_conflicted);
        assert!(asm_clean.declared_file_crc_conflicted());
        assert!(asm_clean
            .write_segment(3, 2048, s3.clone(), c3, 3072, Some(c2))
            .unwrap());
        let fin = asm_clean.finalize().unwrap();
        assert_eq!(fin.computed_crc32, Some(whole_crc));

        // Crash reconcile also preserves `declared_file_crc_conflicted`.
        let mut asm_reconcile = FileAssembler::new(path, true, 64 * 1024, metrics);
        asm_reconcile.restore_crc_flags(false, true);
        let rep = asm_reconcile
            .reconcile_from_disk(Some(3072), Some(c2), persisted)
            .unwrap();
        assert_eq!(rep.kept_segments, vec![1, 2]);
        assert!(asm_reconcile.declared_file_crc_conflicted());
        assert!(asm_reconcile
            .write_segment(3, 2048, s3, c3, 3072, Some(c2))
            .unwrap());
        let fin2 = asm_reconcile.finalize().unwrap();
        assert_eq!(fin2.computed_crc32, Some(whole_crc));
    }
}

#[test]
fn test_early_par2_yenc_headers_conflicted_checkpoint_persistence_and_0byte_cache_guard() {
    use crate::par2::{create_par2_set, load_par2_files, StreamingPar2Verifier};

    let dir = tempdir().unwrap();

    // 1. Early `apply_authoritative_size` BEFORE any segments arrive must still mark
    //    `yenc_headers_conflicted` when segments arrive with obfuscated `total_size != auth_len`,
    //    allowing `finalize()` to succeed despite missing `pcrc32=` + bogus `crc32=`.
    {
        let path = dir.path().join("early_par2_bogus_crc.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let payload: Vec<u8> = (0..2048).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics);
        asm.apply_authoritative_size(2048).unwrap();
        let s1 = payload[0..1024].to_vec();
        let s2 = payload[1024..2048].to_vec();
        assert!(asm
            .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 9_999_999, None)
            .unwrap());
        asm.mark_missing_part_crc();
        assert!(asm
            .write_segment(
                2,
                1024,
                s2.clone(),
                crc32fast::hash(&s2),
                9_999_999,
                Some(0xDEAD_BEEF),
            )
            .unwrap());
        assert!(asm.yenc_headers_conflicted());
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 2048);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    // 2. 0-byte single-part segment must NOT overwrite an unflushed chunk at `pending_cache[0]`
    //    or corrupt `cached_bytes`.
    {
        let path = dir.path().join("no_0byte_overwrite.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 1024 * 1024, metrics.clone());
        let chunk0 = vec![0x5Au8; 64 * 1024];
        assert!(asm
            .write_segment(
                1,
                0,
                chunk0.clone(),
                crc32fast::hash(&chunk0),
                64 * 1024,
                None
            )
            .unwrap());
        assert_eq!(asm.cached_bytes(), 64 * 1024);

        // Conflicting 0-byte segment #2 at offset 0 must fail with Integrity error and leave cache intact!
        let err = asm
            .write_segment(2, 0, Vec::new(), 0, 0, Some(0))
            .unwrap_err();
        assert!(matches!(err, NzbError::Integrity(_)), "got {err:?}");
        assert_eq!(asm.cached_bytes(), 64 * 1024);
        assert_eq!(
            metrics.current_cache_bytes.load(Ordering::Relaxed),
            64 * 1024
        );
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 64 * 1024);
        assert_eq!(std::fs::read(&path).unwrap(), chunk0);
    }

    // 3. `FileResumeCheckpoint` serde + `export_resume_checkpoint` / `restore_from_checkpoint`
    //    preserve `tentative_size_conflict`, `overlap_conflict`, and `yenc_headers_conflicted`.
    {
        let path = dir.path().join("checkpoint_conflicts.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics.clone());
        let s1 = vec![0x11u8; 1024];
        let s2 = vec![0x22u8; 1024];
        assert!(asm
            .write_segment(1, 0, s1.clone(), crc32fast::hash(&s1), 3072, None)
            .unwrap());
        assert!(asm
            .write_segment(2, 1024, s2.clone(), crc32fast::hash(&s2), 4096, None)
            .unwrap());
        // Trigger overlap_conflict
        assert!(asm
            .write_segment(99, 512, vec![0x33u8; 1024], 0x1234_5678, 3072, None)
            .is_err());
        asm.flush_all().unwrap();

        let cp = asm.export_resume_checkpoint().unwrap();
        assert!(cp.tentative_size_conflict.is_some());
        assert!(cp.overlap_conflict.is_some());
        assert!(cp.yenc_headers_conflicted);

        // Serde JSON roundtrip + backwards-compat deserialization without new fields
        let json = serde_json::to_string(&cp).unwrap();
        let decoded: FileResumeCheckpoint = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cp);

        let mut restored = FileAssembler::new(path, true, 64 * 1024, metrics);
        restored.restore_from_checkpoint(&decoded);
        assert!(restored.has_tentative_size_conflict());
        assert!(restored.overlap_conflict().is_some());
        assert!(restored.yenc_headers_conflicted());
    }

    // 4. `reconcile_from_disk_with_par2` marks `yenc_headers_conflicted = true` when PAR2 verifies
    //    every slice covering `[0, spec.length)` on disk while persisted `declared_crc32` is bogus.
    {
        let path = dir.path().join("par2_reconcile_bogus_crc.bin");
        let payload: Vec<u8> = (0..4096).map(|i| ((i * 37 + 5) & 0xFF) as u8).collect();
        std::fs::write(&path, &payload).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&path),
            dir.path(),
            "rec_bogus_crc",
            2048,
            &[(0, 1)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_paths).unwrap();
        let set = sets.values().next().unwrap();
        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(set);
        let spec = sv.file_spec("par2_reconcile_bogus_crc.bin").unwrap();

        let persisted = vec![
            VerifiedSegmentRecord {
                seg_number: 1,
                offset: 0,
                len: 2048,
                crc32: crc32fast::hash(&payload[0..2048]),
            },
            VerifiedSegmentRecord {
                seg_number: 2,
                offset: 2048,
                len: 2048,
                crc32: crc32fast::hash(&payload[2048..4096]),
            },
        ];

        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 64 * 1024, metrics);
        asm.restore_crc_flags(true, false);
        let rep = asm
            .reconcile_from_disk_with_par2(Some(4096), Some(0xBAD0_C0DE), persisted, Some(&spec))
            .unwrap();
        assert_eq!(rep.kept_segments, vec![1, 2]);
        assert!(asm.yenc_headers_conflicted());
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, 4096);
    }
}

#[test]
fn test_try_preallocate_file_preserves_zero_logical_len_and_bounds() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("prealloc_empty.bin");
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();

    // Below 64 KiB lower bound -> skipped.
    assert!(!try_preallocate_file(&file, 0));
    assert!(!try_preallocate_file(&file, 64 * 1024 - 1));
    assert_eq!(file.metadata().unwrap().len(), 0);

    // Above 64 GiB upper bound -> skipped.
    assert!(!try_preallocate_file(&file, 64 * 1024 * 1024 * 1024 + 1));
    assert!(!try_preallocate_file(&file, u64::MAX));
    assert_eq!(file.metadata().unwrap().len(), 0);

    // Within [64 KiB, 64 GiB] -> whether the underlying filesystem supports preallocation or not,
    // logical EOF (`st_size` / `metadata().len()`) MUST remain 0.
    let _ = try_preallocate_file(&file, 256 * 1024);
    assert_eq!(file.metadata().unwrap().len(), 0);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
}

#[test]
fn test_file_assembler_preallocation_write_and_finalize() {
    let dir = tempdir().unwrap();
    // Use 32 KiB segment chunks (< ARTICLE_BUF_MIN_CAP = 64 KiB so concurrent `ARTICLE_BUF_POOL`
    // unit tests never see stray pooled buffers) totaling 192 KiB (>= 64 KiB prealloc threshold).
    let seg_len = 32 * 1024usize;
    let num_segs = 6usize;
    let total_len = (seg_len * num_segs) as u64; // 192 KiB
    let payload: Vec<u8> = (0..(seg_len * num_segs))
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect();
    let whole_crc = crc32fast::hash(&payload);

    // 1. Direct-write mode: flushing segment 1 ([0, 32 KiB)) triggers preallocation for 192 KiB
    //    while keeping logical on-disk length at 32 KiB until remaining segments are written.
    {
        let path = dir.path().join("prealloc_direct.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 16 * 1024, metrics);

        let s1 = payload[0..seg_len].to_vec();
        assert!(asm
            .write_segment(
                1,
                0,
                s1.clone(),
                crc32fast::hash(&s1),
                total_len,
                Some(whole_crc),
            )
            .unwrap());
        assert_eq!(asm.preallocated_size, total_len);
        // Logical EOF reflects only written bytes (32 KiB), NOT preallocated 192 KiB!
        assert_eq!(std::fs::metadata(&path).unwrap().len(), seg_len as u64);

        for idx in (1..num_segs).rev() {
            let chunk = payload[idx * seg_len..(idx + 1) * seg_len].to_vec();
            assert!(asm
                .write_segment(
                    (idx + 1) as u32,
                    (idx * seg_len) as u64,
                    chunk.clone(),
                    crc32fast::hash(&chunk),
                    total_len,
                    None,
                )
                .unwrap());
        }

        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, total_len);
        assert_eq!(fin.computed_crc32, Some(whole_crc));
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    // 2. Authoritative PAR2 size applied after initial open grows preallocation cleanly without
    //    altering logical length or interfering with finalize.
    {
        let path = dir.path().join("prealloc_auth_grow.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), false, 16 * 1024, metrics);
        let s1 = payload[0..seg_len].to_vec();
        // Initial tentative yEnc size is bogusly smaller (128 KiB), then PAR2 confirms 192 KiB.
        assert!(asm
            .write_segment(
                1,
                0,
                s1.clone(),
                crc32fast::hash(&s1),
                (seg_len * 4) as u64,
                None,
            )
            .unwrap());
        assert_eq!(asm.preallocated_size, (seg_len * 4) as u64);
        asm.apply_authoritative_size(total_len).unwrap();
        assert_eq!(asm.preallocated_size, total_len);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), seg_len as u64);

        for idx in 1..num_segs {
            let chunk = payload[idx * seg_len..(idx + 1) * seg_len].to_vec();
            assert!(asm
                .write_segment(
                    (idx + 1) as u32,
                    (idx * seg_len) as u64,
                    chunk.clone(),
                    crc32fast::hash(&chunk),
                    total_len,
                    None,
                )
                .unwrap());
        }
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, total_len);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }
}

#[test]
fn test_tentative_yenc_preallocation_bounded_by_declared_wire_bytes() {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let dir = tempdir().unwrap();
    // Use 32 KiB chunks (< ARTICLE_BUF_MIN_CAP = 64 KiB) to avoid touching global ARTICLE_BUF_POOL.
    let chunk_len = 32 * 1024usize;
    let chunk: Vec<u8> = (0..chunk_len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let chunk_crc = crc32fast::hash(&chunk);

    // 1. Bogus 32 GiB `=ybegin size=` on a 128 KiB NZB entry must NOT preallocate physical blocks.
    {
        let path = dir.path().join("bogus_32gib_yenc.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 16 * 1024, metrics)
            .with_declared_wire_bytes(128 * 1024);

        let bogus_total = 32 * 1024 * 1024 * 1024u64; // 32 GiB
        assert!(asm
            .write_segment(1, 0, chunk.clone(), chunk_crc, bogus_total, None)
            .unwrap());
        assert!(asm
            .write_segment(
                2,
                chunk_len as u64,
                chunk.clone(),
                chunk_crc,
                bogus_total,
                None,
            )
            .unwrap());
        asm.flush_all().unwrap();

        assert_eq!(asm.preallocated_size, 0);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            (chunk_len * 2) as u64
        );
        #[cfg(unix)]
        {
            let allocated_bytes = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated_bytes <= 512 * 1024,
                "bogus 32 GiB yEnc size must not reserve physical blocks; got {allocated_bytes} bytes"
            );
        }
    }

    // 2. Zero declared wire bytes disables tentative preallocation until authoritative PAR2 size binds.
    {
        let path = dir.path().join("zero_declared_wire.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm =
            FileAssembler::new(path.clone(), true, 16 * 1024, metrics).with_declared_wire_bytes(0);

        assert!(asm
            .write_segment(1, 0, chunk.clone(), chunk_crc, 256 * 1024, None)
            .unwrap());
        asm.flush_all().unwrap();
        assert_eq!(asm.preallocated_size, 0);

        // Once PAR2 confirms authoritative size, preallocation proceeds normally.
        asm.apply_authoritative_size(256 * 1024).unwrap();
        assert_eq!(asm.preallocated_size, 256 * 1024);
    }

    // 3. Conflicted yEnc size headers buffered before first flush skip tentative preallocation.
    {
        let path = dir.path().join("conflicted_before_flush.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 128 * 1024, metrics)
            .with_declared_wire_bytes(2 * 1024 * 1024);

        assert!(asm
            .write_segment(1, 0, chunk.clone(), chunk_crc, 1024 * 1024, None)
            .unwrap());
        assert!(asm
            .write_segment(
                2,
                chunk_len as u64,
                chunk.clone(),
                chunk_crc,
                512 * 1024,
                None,
            )
            .unwrap());
        asm.flush_all().unwrap();
        assert_eq!(asm.preallocated_size, 0);
    }

    // 4. Legitimate yEnc `size=` within `with_declared_wire_bytes` cap still preallocates cleanly.
    {
        let path = dir.path().join("legit_2mib_yenc.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 16 * 1024, metrics)
            .with_declared_wire_bytes(2 * 1024 * 1024);

        let legit_total = 2 * 1024 * 1024u64;
        assert!(asm
            .write_segment(1, 0, chunk.clone(), chunk_crc, legit_total, None)
            .unwrap());
        assert!(asm
            .write_segment(
                2,
                chunk_len as u64,
                chunk.clone(),
                chunk_crc,
                legit_total,
                None,
            )
            .unwrap());
        asm.flush_all().unwrap();

        assert_eq!(asm.preallocated_size, legit_total);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            (chunk_len * 2) as u64
        );
    }
}

#[test]
fn test_excess_keep_size_extents_reclaimed_on_authoritative_shrink_and_finalize() {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let dir = tempdir().unwrap();
    // Use 32 KiB chunks (< ARTICLE_BUF_MIN_CAP = 64 KiB) to avoid touching global ARTICLE_BUF_POOL.
    let seg_len = 32 * 1024usize;
    let payload: Vec<u8> = (0..(seg_len * 6))
        .map(|i| ((i.wrapping_mul(41).wrapping_add(19)) & 0xFF) as u8)
        .collect();

    // 1. Exact EOF shrink: preallocate 8 MiB on first 128 KiB flush, then PAR2 shrinks
    //    `authoritative_size` to 128 KiB (`actual_len == total_size < preallocated_size`).
    {
        let path = dir.path().join("shrink_exact_eof.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 16 * 1024, metrics)
            .with_declared_wire_bytes(8 * 1024 * 1024);

        let inflated_hint = 8 * 1024 * 1024u64;
        let auth_len = (seg_len * 4) as u64; // 128 KiB
        for idx in 0..4 {
            let s = payload[idx * seg_len..(idx + 1) * seg_len].to_vec();
            assert!(asm
                .write_segment(
                    (idx + 1) as u32,
                    (idx * seg_len) as u64,
                    s.clone(),
                    crc32fast::hash(&s),
                    inflated_hint,
                    None,
                )
                .unwrap());
        }
        asm.flush_all().unwrap();
        assert_eq!(asm.preallocated_size, inflated_hint);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), auth_len);

        asm.apply_authoritative_size(auth_len).unwrap();
        assert_eq!(asm.preallocated_size, auth_len);
        #[cfg(unix)]
        {
            let allocated_after_auth = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated_after_auth <= 512 * 1024,
                "apply_authoritative_size must reclaim excess post-EOF KEEP_SIZE blocks; got {allocated_after_auth} bytes"
            );
        }

        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, auth_len);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), auth_len);
        assert_eq!(std::fs::read(&path).unwrap(), &payload[..auth_len as usize]);
        #[cfg(unix)]
        {
            let allocated_after_fin = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated_after_fin <= 512 * 1024,
                "finalize must leave no excess post-EOF KEEP_SIZE blocks; got {allocated_after_fin} bytes"
            );
        }
    }

    // 2. Mid-download shrink: preallocate 8 MiB after writing 64 KiB, then PAR2 shrinks
    //    `authoritative_size` to 192 KiB (`actual_len < authoritative_size < preallocated_size`).
    {
        let path = dir.path().join("shrink_mid_download.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 16 * 1024, metrics)
            .with_declared_wire_bytes(8 * 1024 * 1024);

        let inflated_hint = 8 * 1024 * 1024u64;
        let auth_len = (seg_len * 6) as u64; // 192 KiB
        for idx in 0..2 {
            let s = payload[idx * seg_len..(idx + 1) * seg_len].to_vec();
            assert!(asm
                .write_segment(
                    (idx + 1) as u32,
                    (idx * seg_len) as u64,
                    s.clone(),
                    crc32fast::hash(&s),
                    inflated_hint,
                    None,
                )
                .unwrap());
        }
        asm.flush_all().unwrap();
        assert_eq!(asm.preallocated_size, inflated_hint);

        asm.apply_authoritative_size(auth_len).unwrap();
        assert_eq!(asm.preallocated_size, auth_len);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            (seg_len * 2) as u64
        );
        #[cfg(unix)]
        {
            let allocated_mid = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated_mid <= 512 * 1024,
                "mid-download authoritative shrink must replace 8 MiB extent with 192 KiB; got {allocated_mid} bytes"
            );
        }

        for idx in 2..6 {
            let s = payload[idx * seg_len..(idx + 1) * seg_len].to_vec();
            assert!(asm
                .write_segment(
                    (idx + 1) as u32,
                    (idx * seg_len) as u64,
                    s.clone(),
                    crc32fast::hash(&s),
                    auth_len,
                    None,
                )
                .unwrap());
        }
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, auth_len);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), auth_len);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
        #[cfg(unix)]
        {
            let allocated_fin = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated_fin <= 512 * 1024,
                "finalized file must have no excess post-EOF blocks; got {allocated_fin} bytes"
            );
        }
    }

    // 3. Direct `finalize()` extent trim when `actual_len == total_size < preallocated_size`
    //    without a prior `apply_authoritative_size` trim (e.g. `set_expected_meta` override).
    {
        let path = dir.path().join("shrink_on_finalize_only.bin");
        let metrics = Arc::new(StorageMetrics::default());
        let mut asm = FileAssembler::new(path.clone(), true, 16 * 1024, metrics)
            .with_declared_wire_bytes(8 * 1024 * 1024);

        let inflated_hint = 8 * 1024 * 1024u64;
        let final_len = (seg_len * 4) as u64; // 128 KiB
        for idx in 0..4 {
            let s = payload[idx * seg_len..(idx + 1) * seg_len].to_vec();
            assert!(asm
                .write_segment(
                    (idx + 1) as u32,
                    (idx * seg_len) as u64,
                    s.clone(),
                    crc32fast::hash(&s),
                    inflated_hint,
                    None,
                )
                .unwrap());
        }
        asm.flush_all().unwrap();
        assert_eq!(asm.preallocated_size, inflated_hint);

        asm.set_expected_meta(Some(final_len), None);
        let fin = asm.finalize().unwrap();
        assert_eq!(fin.total_size, final_len);
        assert_eq!(asm.preallocated_size, final_len);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), final_len);
        #[cfg(unix)]
        {
            let allocated_fin = std::fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated_fin <= 512 * 1024,
                "finalize alone must reclaim excess post-EOF KEEP_SIZE extents; got {allocated_fin} bytes"
            );
        }
    }
}

#[test]
fn storage_io_profile_and_server_adaptive_pipeline_config_serde_compat() {
    use crate::config::{Config, ServerConfig, StorageIoProfile};

    // Defaults on fresh Config and ServerConfig.
    let dir = tempdir().unwrap();
    let cfg = Config::with_base_dir(dir.path().join("base"));
    assert_eq!(cfg.storage_io_profile, StorageIoProfile::Auto);
    let srv_def = ServerConfig::default();
    assert!(srv_def.adaptive_pipeline);
    assert_eq!(srv_def.max_pipeline_depth, 0);

    // Legacy TOML omitting `storage_io_profile`, `adaptive_pipeline`, and `max_pipeline_depth`
    // must deserialize cleanly with backwards-compatible defaults.
    let legacy_toml = r#"
download_dir = "/tmp/inc"
complete_dir = "/tmp/comp"
admin_dir = "/tmp/adm"

[[servers]]
name = "backbone"
host = "news.example.com"
"#;
    let parsed_legacy: Config = toml::from_str(legacy_toml).unwrap();
    assert_eq!(parsed_legacy.storage_io_profile, StorageIoProfile::Auto);
    assert_eq!(parsed_legacy.servers.len(), 1);
    assert!(parsed_legacy.servers[0].adaptive_pipeline);
    assert_eq!(parsed_legacy.servers[0].max_pipeline_depth, 0);

    // Explicit lowercase TOML and JSON roundtrips for `auto`, `ssd`, `hdd` and server pipeline opts.
    for (prof, expected_str) in [
        (StorageIoProfile::Auto, "auto"),
        (StorageIoProfile::Ssd, "ssd"),
        (StorageIoProfile::Hdd, "hdd"),
    ] {
        assert_eq!(prof.as_str(), expected_str);
        assert_eq!(StorageIoProfile::parse_str(expected_str), Some(prof));
        let json = serde_json::to_string(&prof).unwrap();
        assert_eq!(json, format!("\"{expected_str}\""));
        let back: StorageIoProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(back, prof);
    }

    let mut custom = cfg.clone();
    custom.storage_io_profile = StorageIoProfile::Hdd;
    custom.servers.push(ServerConfig {
        name: "fixed".into(),
        host: "127.0.0.1".into(),
        adaptive_pipeline: false,
        max_pipeline_depth: 16,
        ..Default::default()
    });
    let toml_path = dir.path().join("nzbrush.toml");
    custom.save_toml(&toml_path).unwrap();
    let reloaded = Config::load_toml(&toml_path).unwrap();
    assert_eq!(reloaded.storage_io_profile, StorageIoProfile::Hdd);
    assert!(!reloaded.servers[0].adaptive_pipeline);
    assert_eq!(reloaded.servers[0].max_pipeline_depth, 16);
}

#[test]
fn storage_profile_params_and_effective_spill_bytes_memory_invariant() {
    let mib = 1024 * 1024;
    let ssd = StorageProfileParams::ssd();
    assert_eq!(ssd.profile, ResolvedStorageProfile::Ssd);
    assert_eq!(ssd.direct_write_flush_bytes, 4 * mib);
    assert_eq!(ssd.direct_write_spill_bytes, 24 * mib);
    assert_eq!(ssd.max_active_files, 32);
    assert_eq!(ssd.parallel_unpack_limit, 4);

    let hdd = StorageProfileParams::hdd();
    assert_eq!(hdd.profile, ResolvedStorageProfile::Hdd);
    assert_eq!(hdd.direct_write_flush_bytes, 12 * mib);
    assert_eq!(hdd.direct_write_spill_bytes, 48 * mib);
    assert_eq!(hdd.max_active_files, 6);
    assert_eq!(hdd.parallel_unpack_limit, 2);

    for params in [ssd, hdd] {
        for budget in [0, 8 * mib, 64 * mib, 128 * mib, 256 * mib, 1024 * mib] {
            let effective_budget = budget.max(params.direct_write_flush_bytes);
            for active in 0..=64 {
                let spill = params.effective_spill_bytes(active, budget);
                let files = active.max(1);
                assert!(
                    files * spill <= effective_budget,
                    "budget invariant violated for {:?} active={active} budget={budget}: {files}*{spill} > {effective_budget}",
                    params.profile
                );
                assert!(spill <= params.direct_write_spill_bytes);
                if effective_budget / files >= params.direct_write_flush_bytes {
                    assert!(
                        spill >= params.direct_write_flush_bytes,
                        "spill dropped below flush threshold when budget permitted: spill={spill} flush={}",
                        params.direct_write_flush_bytes
                    );
                }
            }
        }
    }
}

#[test]
fn linux_sysfs_rotational_md_dm_slave_and_btrfs_mountinfo_parsers() {
    use super::io_profile::{
        linux_dev_major, linux_dev_minor, nearest_existing_ancestor,
        resolve_btrfs_or_mount_rotational, resolve_sysfs_dev_rotational,
    };
    use crate::config::StorageIoProfile;

    // Verify Linux 64-bit dev_t major/minor decoding (including minor > 255).
    let dev_8_1: u64 = (8 << 8) | 1;
    assert_eq!((linux_dev_major(dev_8_1), linux_dev_minor(dev_8_1)), (8, 1));
    let dev_259_257: u64 = (259 << 8) | (257 & 0xff) | ((257 & !0xff) << 12);
    assert_eq!(
        (linux_dev_major(dev_259_257), linux_dev_minor(dev_259_257)),
        (259, 257)
    );

    let tmp = tempdir().unwrap();
    let missing_leaf = tmp.path().join("nonexistent/a/b/c");
    assert_eq!(
        nearest_existing_ancestor(&missing_leaf).unwrap(),
        tmp.path()
    );

    // Explicit `Ssd` / `Hdd` overrides always win regardless of OS.
    assert_eq!(
        detect_storage_io_profile(&missing_leaf, StorageIoProfile::Hdd),
        StorageProfileParams::hdd()
    );
    assert_eq!(
        detect_storage_io_profile(&missing_leaf, StorageIoProfile::Ssd),
        StorageProfileParams::ssd()
    );

    let sys = tmp.path().join("sys");

    // 1. Direct rotational HDD (`8:0`) and non-rotational NVMe SSD (`259:0`), plus partition `8:1` -> `sda`.
    std::fs::create_dir_all(sys.join("block/sda/sda1")).unwrap();
    std::fs::write(sys.join("block/sda/queue_placeholder"), "").ok();
    std::fs::create_dir_all(sys.join("block/sda/queue")).unwrap();
    std::fs::write(sys.join("block/sda/queue/rotational"), "1\n").unwrap();
    std::fs::write(sys.join("block/sda/sda1/partition"), "1\n").unwrap();
    std::fs::create_dir_all(sys.join("dev/block/8:0/queue")).unwrap();
    std::fs::write(sys.join("dev/block/8:0/queue/rotational"), "1\n").unwrap();
    std::fs::create_dir_all(sys.join("dev/block/8:1")).unwrap();
    std::fs::write(sys.join("dev/block/8:1/partition"), "1\n").unwrap();
    // Copy partition layout under `block/sdb/sdb1` for direct parent-directory resolution too.
    std::fs::create_dir_all(sys.join("block/nvme0n1/queue")).unwrap();
    std::fs::write(sys.join("block/nvme0n1/queue/rotational"), "0\n").unwrap();
    std::fs::create_dir_all(sys.join("dev/block/259:0/queue")).unwrap();
    std::fs::write(sys.join("dev/block/259:0/queue/rotational"), "0\n").unwrap();

    assert_eq!(resolve_sysfs_dev_rotational(&sys, 8, 0), Some(true));
    assert_eq!(resolve_sysfs_dev_rotational(&sys, 259, 0), Some(false));
    assert_eq!(resolve_sysfs_dev_rotational(&sys, 99, 99), None);

    // 2. Virtual `dm-1` (`253:1`) reporting `queue/rotational = 0` but backed by `slaves/md2` ->
    //    `slaves/sda1` -> parent disk `block/sda` (`rotational = 1`), matching Synology/Linux LVM-on-MDRAID.
    std::fs::create_dir_all(sys.join("dev/block/253:1/queue")).unwrap();
    std::fs::write(sys.join("dev/block/253:1/queue/rotational"), "0\n").unwrap();
    std::fs::create_dir_all(sys.join("dev/block/253:1/slaves/md2")).unwrap();
    std::fs::create_dir_all(sys.join("block/md2/queue")).unwrap();
    std::fs::write(sys.join("block/md2/queue/rotational"), "0\n").unwrap();
    std::fs::create_dir_all(sys.join("block/md2/slaves/sda1")).unwrap();
    assert_eq!(
        resolve_sysfs_dev_rotational(&sys, 253, 1),
        Some(true),
        "DM -> MD -> partition slave -> rotational parent disk must resolve to rotational=true"
    );

    // Pure NVMe MD array (`253:2` -> `slaves/nvme0n1p1` -> `block/nvme0n1` `rotational = 0`).
    std::fs::create_dir_all(sys.join("dev/block/253:2/slaves/nvme0n1p1")).unwrap();
    assert_eq!(resolve_sysfs_dev_rotational(&sys, 253, 2), Some(false));

    // 3. Btrfs multi-device HDD RAID5 (`/volume2`, anonymous `0:42` and subvolume `0:43`) alongside
    //    a separate Btrfs NVMe rootfs (`/`, anonymous `0:25`).
    std::fs::create_dir_all(sys.join("class/block/dm-1")).unwrap();
    std::fs::create_dir_all(sys.join("fs/btrfs/uuid-ssd/devices/nvme0n1")).unwrap();
    std::fs::create_dir_all(sys.join("fs/btrfs/uuid-hdd/devices/dm-1")).unwrap();
    std::fs::create_dir_all(sys.join("fs/btrfs/uuid-hdd/devices/sda1")).unwrap();

    let mountinfo_path = tmp.path().join("mountinfo");
    let mountinfo_content = "\
29 1 0:25 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p1 rw,ssd,space_cache=v2
48 29 0:42 / /volume2 rw,relatime shared:24 - btrfs /dev/dm-1 rw,ssd,space_cache=v2
";
    std::fs::write(&mountinfo_path, mountinfo_content).unwrap();

    // Direct match on `0:42` (`/volume2/downloads`) and subvolume `0:43` (`/volume2/subvol/job`) -> HDD (`true`).
    let hdd_btrfs = resolve_btrfs_or_mount_rotational(
        &sys,
        &mountinfo_path,
        Path::new("/volume2/downloads"),
        0,
        42,
        |dev| (dev == Path::new("/dev/dm-1")).then_some((253, 1)),
    );
    assert_eq!(hdd_btrfs, Some(true));

    let hdd_subvol = resolve_btrfs_or_mount_rotational(
        &sys,
        &mountinfo_path,
        Path::new("/volume2/subvol/job"),
        0,
        43,
        |_| None,
    );
    assert_eq!(hdd_subvol, Some(true));

    // Separate SSD Btrfs mount (`/var/tmp`, `0:25`) on the same host must stay `Some(false)` (SSD).
    let ssd_btrfs = resolve_btrfs_or_mount_rotational(
        &sys,
        &mountinfo_path,
        Path::new("/var/tmp"),
        0,
        25,
        |dev| (dev == Path::new("/dev/nvme0n1p1")).then_some((259, 0)),
    );
    assert_eq!(ssd_btrfs, Some(false));
}

#[test]
fn adaptive_write_latency_monitor_promotes_auto_ssd_to_hdd_and_recovers() {
    use crate::config::StorageIoProfile;
    use std::time::Duration;

    let mon = AdaptiveWriteLatencyMonitor::new(StorageIoProfile::Auto, ResolvedStorageProfile::Ssd);
    assert_eq!(mon.current_profile(), ResolvedStorageProfile::Ssd);
    assert_eq!(mon.p95_latency(), None);

    // 15 fast flushes + 1 single outlier (40ms) at sample 16 must NOT false-promote.
    for _ in 0..15 {
        mon.record_flush_latency(Duration::from_millis(2));
    }
    let after_one_spike = mon.record_flush_latency(Duration::from_millis(40));
    assert_eq!(mon.sample_count(), 16);
    assert_eq!(after_one_spike.profile, ResolvedStorageProfile::Ssd);

    // Sustained slow flushes (>= 25ms) push p95 >= 25ms and promote `Auto` to `Hdd`.
    for _ in 0..4 {
        mon.record_flush_latency(Duration::from_millis(30));
    }
    assert_eq!(mon.current_profile(), ResolvedStorageProfile::Hdd);
    assert_eq!(mon.current_params(), StorageProfileParams::hdd());
    assert!(mon.p95_latency().unwrap() >= Duration::from_millis(25));

    // Moderate 8ms latency keeps `Hdd` (hysteresis: requires sustained p95 < 5ms across full 32 window).
    for _ in 0..32 {
        mon.record_flush_latency(Duration::from_millis(8));
    }
    assert_eq!(mon.current_profile(), ResolvedStorageProfile::Hdd);

    // Sustained fast flushes (< 5ms) across the 32-sample window recover back to `Ssd`.
    for _ in 0..32 {
        mon.record_flush_latency(Duration::from_millis(2));
    }
    assert_eq!(mon.current_profile(), ResolvedStorageProfile::Ssd);
    assert_eq!(mon.current_params(), StorageProfileParams::ssd());

    // Explicit `StorageIoProfile::Ssd` never promotes, and physical `Hdd` under `Auto` never demotes.
    let pinned_ssd =
        AdaptiveWriteLatencyMonitor::new(StorageIoProfile::Ssd, ResolvedStorageProfile::Ssd);
    let physical_hdd =
        AdaptiveWriteLatencyMonitor::new(StorageIoProfile::Auto, ResolvedStorageProfile::Hdd);
    for _ in 0..32 {
        pinned_ssd.record_flush_latency(Duration::from_millis(50));
        physical_hdd.record_flush_latency(Duration::from_millis(1));
    }
    assert_eq!(pinned_ssd.current_profile(), ResolvedStorageProfile::Ssd);
    assert_eq!(physical_hdd.current_profile(), ResolvedStorageProfile::Hdd);
}

#[test]
fn fadvise_wrappers_succeed_and_preserve_file_contents() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fadvise_target.bin");
    let data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    advise_sequential(&file).unwrap();
    advise_willneed(&file, 0, 64 * 1024).unwrap();
    advise_willneed(&file, 16 * 1024, 0).unwrap(); // explicit 0-len no-op
    advise_dontneed_safe(&file, 0, 64 * 1024).unwrap();
    advise_dontneed_safe(&file, 64 * 1024, 0).unwrap(); // explicit 0-len no-op
    advise_dontneed_safe(&file, u64::MAX - 16, 1024).unwrap(); // overflow-safe clamp

    assert_eq!(std::fs::read(&path).unwrap(), data);
}
