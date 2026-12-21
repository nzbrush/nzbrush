use super::*;
use crate::error::NzbError;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn make_deterministic_bytes(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(i >> 5).wrapping_add(seed)) & 0xFF) as u8)
        .collect()
}

#[test]
fn prefix_16k_cache_never_touches_disk_while_batch_is_inflight() {
    let dir = tempfile::tempdir().unwrap();
    let fpath = dir.path().join("obfuscated.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let payload = make_deterministic_bytes(64 * 1024, 7);
    let file_crc = crc32fast::hash(&payload);
    let mut asm = FileAssembler::new(fpath.clone(), true, 4 * 1024 * 1024, Arc::clone(&metrics));

    // Feed out-of-order segments covering [0..64 KiB): second 8 KiB first, then first 8 KiB, then tail.
    let s2 = payload[8192..16384].to_vec();
    let s1 = payload[0..8192].to_vec();
    let s3 = payload[16384..65536].to_vec();

    assert!(asm
        .accept_segment_staged(
            2,
            8192,
            s2.clone(),
            crc32fast::hash(&s2),
            65536,
            Some(file_crc)
        )
        .unwrap());
    assert!(asm.read_verified_prefix(16384).unwrap().is_none());

    assert!(asm
        .accept_segment_staged(
            1,
            0,
            s1.clone(),
            crc32fast::hash(&s1),
            65536,
            Some(file_crc)
        )
        .unwrap());
    assert!(asm
        .accept_segment_staged(
            3,
            16384,
            s3.clone(),
            crc32fast::hash(&s3),
            65536,
            Some(file_crc)
        )
        .unwrap());

    // Pop all segments out of `pending_cache` into an un-executed `DiskWriteBatch`.
    // At this moment, `pending_cache` is EMPTY AND `fpath` does NOT exist on disk yet!
    let batch = asm
        .take_flush_batch(0, "obfuscated.bin", 32 * 1024, 64 * 1024)
        .expect("expected 64 KiB sequential batch");
    assert_eq!(asm.cached_bytes(), 0);
    assert!(
        !fpath.exists(),
        "file must not exist on disk before DiskWriter runs"
    );

    // `read_verified_prefix(16384)` must still return the exact verified 16 KiB prefix from RAM
    // with ZERO disk reads!
    let prefix = asm
        .read_verified_prefix(16384)
        .unwrap()
        .expect("16 KiB prefix must be served from RAM cache");
    assert_eq!(prefix, &payload[..16384]);
    assert_eq!(metrics.total_read_ops.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.total_bytes_read.load(Ordering::Relaxed), 0);

    // Dropping the unexecuted batch returns its cache accounting cleanly to zero.
    assert_eq!(
        metrics.current_cache_bytes.load(Ordering::SeqCst),
        64 * 1024
    );
    drop(batch);
    assert_eq!(metrics.current_cache_bytes.load(Ordering::SeqCst), 0);
}

#[test]
fn disk_writer_staged_flush_fifo_metrics_pool_and_zero_reread_finalize() {
    let pool_guard = POOL_TEST_LOCK.lock();
    clear_article_buf_pool();
    let dir = tempfile::tempdir().unwrap();
    let fpath = dir.path().join("staged_movie.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let seg_len = 512 * 1024;
    let num_segs = 8usize;
    let total_len = seg_len * num_segs; // 4 MiB
    let payload = make_deterministic_bytes(total_len, 19);
    let file_crc = crc32fast::hash(&payload);

    let mut asm = FileAssembler::new(fpath.clone(), true, 16 * 1024 * 1024, Arc::clone(&metrics));
    for idx in 0..num_segs {
        let start = idx * seg_len;
        let end = start + seg_len;
        let mut buf = acquire_article_buf(seg_len);
        buf.extend_from_slice(&payload[start..end]);
        let seg_crc = crc32fast::hash(&buf);
        assert!(asm
            .accept_segment_staged(
                (idx + 1) as u32,
                start as u64,
                buf,
                seg_crc,
                total_len as u64,
                Some(file_crc),
            )
            .unwrap());
    }

    // While buffered in RAM: `written_ranges` / `resume_checkpoint()` MUST be empty!
    assert_eq!(asm.cached_bytes(), total_len);
    assert_eq!(
        metrics.current_cache_bytes.load(Ordering::SeqCst),
        total_len
    );
    assert!(
        asm.resume_checkpoint().is_none(),
        "unflushed RAM segments must never appear in resume_checkpoint"
    );
    assert!(!asm.is_range_written(0, seg_len as u64));

    let (mut writer, rx) = DiskWriter::spawn_channel(Arc::clone(&metrics), None).unwrap();

    // Pop 4 MiB batch -> `asm.cached_bytes()` becomes 0, while `metrics.current_cache_bytes`
    // stays `4 MiB` until `DiskWriter` physically writes and recycles the pooled buffers!
    let batch = asm
        .take_flush_batch(0, "staged_movie.bin", 4 * 1024 * 1024, 24 * 1024 * 1024)
        .expect("expected 4 MiB flush batch");
    assert_eq!(asm.cached_bytes(), 0);
    assert_eq!(
        metrics.current_cache_bytes.load(Ordering::SeqCst),
        total_len
    );
    assert_eq!(
        batch.runs.len(),
        1,
        "8 adjacent segments must coalesce into 1 vectored run"
    );
    assert_eq!(batch.verified_segs.len(), num_segs);

    writer.send(DiskWriteCommand::WriteBatch(batch)).unwrap();
    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::BatchFlushed {
            file_index,
            queued_bytes,
            written_runs,
            verified_segs,
            write_ops,
            ..
        } => {
            assert_eq!(file_index, 0);
            assert_eq!(queued_bytes, total_len);
            assert_eq!(written_runs, vec![(0, total_len as u64)]);
            assert_eq!(verified_segs.len(), num_segs);
            assert_eq!(write_ops, 1);
            asm.confirm_batch_written(&written_runs);
        }
        other => panic!("expected BatchFlushed, got {other:?}"),
    }

    // Pooled buffers were returned and live cache bytes dropped to 0.
    assert_eq!(metrics.current_cache_bytes.load(Ordering::SeqCst), 0);
    assert!(
        global_pool_buffered_count() >= num_segs,
        "written buffers must be recycled into the sharded article buffer pool"
    );
    drop(pool_guard);
    assert!(asm.is_range_written(0, total_len as u64));
    assert_eq!(
        asm.resume_checkpoint().unwrap().ranges,
        vec![(0, total_len as u64)]
    );

    // Staged finalize trims/closes handle on DiskWriter and combines CRC32 with 0 disk reads.
    let plan = asm.prepare_staged_finalize().unwrap();
    assert!(!plan.need_disk_crc32);
    assert_eq!(plan.in_memory_crc32, Some(file_crc));

    writer
        .send(DiskWriteCommand::FinalizeFile {
            op_id: 42,
            file_index: 0,
            filename: "staged_movie.bin".into(),
            path: fpath.clone(),
            total_size: plan.total_size,
            prealloc_target: plan.prealloc_target,
            need_disk_crc32: plan.need_disk_crc32,
        })
        .unwrap();

    let disk_res = match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::OpCompleted {
            op_id: 42,
            outcome: DiskOpOutcome::Finalized(Ok(res)),
            ..
        } => res,
        other => panic!("expected Finalized(Ok), got {other:?}"),
    };
    assert_eq!(
        writer.open_handle_count(),
        0,
        "FinalizeFile must close open handle"
    );

    let fin = asm
        .complete_staged_finalize(plan, disk_res.disk_crc32)
        .unwrap();
    assert_eq!(fin.total_size, total_len as u64);
    assert_eq!(fin.computed_crc32, Some(file_crc));
    assert_eq!(metrics.total_read_ops.load(Ordering::Relaxed), 0);
    assert_eq!(std::fs::read(&fpath).unwrap(), payload);

    writer.shutdown_and_join_blocking();
}

#[test]
fn disk_writer_fifo_truncate_after_inflight_write_and_abort_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let fpath = dir.path().join("oversized.bin");
    let metrics = Arc::new(StorageMetrics::default());

    let seg_len = 256 * 1024;
    let payload = make_deterministic_bytes(seg_len * 3, 91); // 768 KiB tentative
    let auth_len = (seg_len * 2) as u64; // 512 KiB authoritative PAR2 length

    let mut asm = FileAssembler::new(fpath.clone(), true, 8 * 1024 * 1024, Arc::clone(&metrics));
    for idx in 0..3 {
        let s = idx * seg_len;
        let chunk = payload[s..s + seg_len].to_vec();
        let crc = crc32fast::hash(&chunk);
        asm.accept_segment_staged(
            (idx + 1) as u32,
            s as u64,
            chunk,
            crc,
            (seg_len * 3) as u64,
            None,
        )
        .unwrap();
    }

    let (mut writer, rx) = DiskWriter::spawn_channel(Arc::clone(&metrics), None).unwrap();
    writer.set_write_delay_ms(20);

    // Pop first 2+1 segments (all 3 segments) into an in-flight batch, and IMMEDIATELY enqueue
    // `TruncateFile` to `auth_len` while the write batch is still delayed in the FIFO queue!
    let batch = asm.take_all_flush_batch(7, "oversized.bin").unwrap();
    writer.send(DiskWriteCommand::WriteBatch(batch)).unwrap();
    writer
        .send(DiskWriteCommand::TruncateFile {
            op_id: 99,
            file_index: 7,
            path: fpath.clone(),
            authoritative_len: auth_len,
            prealloc_target: Some(auth_len),
        })
        .unwrap();

    // Event 1 MUST be BatchFlushed, followed strictly by Event 2 Truncated(Ok(())).
    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::BatchFlushed { written_runs, .. } => {
            asm.confirm_batch_written(&written_runs);
        }
        other => panic!("expected BatchFlushed first in FIFO order, got {other:?}"),
    }
    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::OpCompleted {
            op_id: 99,
            outcome: DiskOpOutcome::Truncated(Ok(())),
            ..
        } => {}
        other => panic!("expected Truncated(Ok), got {other:?}"),
    }

    let rep = asm.apply_authoritative_size_in_memory(auth_len);
    assert_eq!(rep.evicted_segments, vec![3]);
    assert_eq!(rep.evicted_bytes, seg_len as u64);
    assert_eq!(rep.evicted_unflushed_bytes, 0);

    let plan = asm.prepare_staged_finalize().unwrap();
    writer
        .send(DiskWriteCommand::FinalizeFile {
            op_id: 100,
            file_index: 7,
            filename: "oversized.bin".into(),
            path: fpath.clone(),
            total_size: plan.total_size,
            prealloc_target: plan.prealloc_target,
            need_disk_crc32: plan.need_disk_crc32,
        })
        .unwrap();
    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::OpCompleted {
            op_id: 100,
            outcome: DiskOpOutcome::Finalized(Ok(res)),
            ..
        } => {
            asm.complete_staged_finalize(plan, res.disk_crc32).unwrap();
        }
        other => panic!("expected Finalized(Ok), got {other:?}"),
    }
    assert_eq!(
        std::fs::read(&fpath).unwrap(),
        &payload[..auth_len as usize]
    );

    // Now verify fault injection (`DiskFullTemp`) and rapid `abort_and_join_blocking` cleanup!
    let fault_mode = Arc::new(AtomicU8::new(1));
    let fault_mode_probe = Arc::clone(&fault_mode);
    let probe: StorageFaultProbe =
        Arc::new(move || match fault_mode_probe.load(Ordering::SeqCst) {
            1 => Some(StorageFault::DiskFullTemp),
            2 => Some(StorageFault::FailBeforeWrite),
            _ => None,
        });
    let (mut fault_writer, fault_rx) =
        DiskWriter::spawn_channel(Arc::clone(&metrics), Some(probe)).unwrap();

    let mut asm2 = FileAssembler::new(
        dir.path().join("diskfull.bin"),
        true,
        4 * 1024 * 1024,
        Arc::clone(&metrics),
    );
    let chunk = make_deterministic_bytes(128 * 1024, 3);
    asm2.accept_segment_staged(
        1,
        0,
        chunk.clone(),
        crc32fast::hash(&chunk),
        128 * 1024,
        None,
    )
    .unwrap();
    let b_full = asm2.take_all_flush_batch(1, "diskfull.bin").unwrap();
    fault_writer
        .send(DiskWriteCommand::WriteBatch(b_full))
        .unwrap();
    match fault_rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::BatchError {
            err: NzbError::DiskFull(_),
            ..
        } => {}
        other => panic!("expected DiskFull BatchError, got {other:?}"),
    }
    assert_eq!(metrics.current_cache_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(fault_writer.open_handle_count(), 0);

    // Queue 5 slow batches (5 x 400ms = 2.0s if un-aborted) and verify abort returns quickly and drops buffers.
    fault_mode.store(0, Ordering::SeqCst);
    fault_writer.set_write_delay_ms(400);
    for i in 0..5u32 {
        let mut a = FileAssembler::new(
            dir.path().join(format!("cancel_{i}.bin")),
            true,
            4 * 1024 * 1024,
            Arc::clone(&metrics),
        );
        let c = make_deterministic_bytes(128 * 1024, i as usize);
        a.accept_segment_staged(1, 0, c.clone(), crc32fast::hash(&c), 128 * 1024, None)
            .unwrap();
        let b = a
            .take_all_flush_batch(10 + i as usize, "cancel.bin")
            .unwrap();
        fault_writer.send(DiskWriteCommand::WriteBatch(b)).unwrap();
    }
    let abort_started = nzbrush_test_support::Stopwatch::start();

    fault_writer.abort_and_join_blocking();
    assert!(
        abort_started.elapsed() < Duration::from_millis(500),
        "abort_and_join_blocking must interrupt sleep and drop unstarted batches rapidly"
    );
    assert_eq!(metrics.current_cache_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(fault_writer.open_handle_count(), 0);
    writer.shutdown_and_join_blocking();
}

#[test]
fn take_flush_batch_respects_direct_write_false_sequential_policy_and_emergency_cap() {
    let dir = tempfile::tempdir().unwrap();
    let metrics = Arc::new(StorageMetrics::default());

    // 1. `direct_write = false` with 128 MiB cache limit: 6 MiB of out-of-order segments (exceeding
    //    both 1 MiB `min_seq_bytes` and 2 MiB `spill_bytes`) MUST remain in RAM while segment 1
    //    (offset 0) is missing, and flush as one contiguous sequential run once segment 1 arrives.
    {
        let fpath = dir.path().join("seq_no_spill.bin");
        let seg_len = 512 * 1024;
        let num_segs = 13usize; // 6.5 MiB total
        let total_len = seg_len * num_segs;
        let payload = make_deterministic_bytes(total_len, 53);
        let file_crc = crc32fast::hash(&payload);

        let mut asm = FileAssembler::new(
            fpath.clone(),
            false,
            128 * 1024 * 1024,
            Arc::clone(&metrics),
        );
        for idx in 1..num_segs {
            let start = idx * seg_len;
            let chunk = payload[start..start + seg_len].to_vec();
            let seg_crc = crc32fast::hash(&chunk);
            assert!(asm
                .accept_segment_staged(
                    (idx + 1) as u32,
                    start as u64,
                    chunk,
                    seg_crc,
                    total_len as u64,
                    Some(file_crc),
                )
                .unwrap());
            assert!(
                asm.take_flush_batch(0, "seq_no_spill.bin", 1024 * 1024, 2 * 1024 * 1024)
                    .is_none(),
                "direct_write=false must NOT spill out-of-order segments below cache_limit_bytes"
            );
        }
        assert!(!fpath.exists());
        assert_eq!(asm.cached_bytes(), (num_segs - 1) * seg_len);

        // Deliver segment 1 (offset 0) -> entire 6.5 MiB contiguous prefix flushes in 1 run.
        let seg0 = payload[0..seg_len].to_vec();
        assert!(asm
            .accept_segment_staged(
                1,
                0,
                seg0.clone(),
                crc32fast::hash(&seg0),
                total_len as u64,
                Some(file_crc),
            )
            .unwrap());
        let batch = asm
            .take_flush_batch(0, "seq_no_spill.bin", 1024 * 1024, 2 * 1024 * 1024)
            .expect("contiguous prefix from offset 0 must flush once segment 1 arrives");
        assert_eq!(batch.total_bytes, total_len);
        assert_eq!(batch.runs.len(), 1);
        assert_eq!(
            (batch.runs[0].start, batch.runs[0].end),
            (0, total_len as u64)
        );
        assert_eq!(batch.prealloc_target, Some(total_len as u64));
        drop(batch);
    }

    // 2. Emergency spill when out-of-order bytes reach `cache_limit_bytes`: spills with
    //    `prealloc_target = None` while offset 0 is still absent, then bridges cleanly once offset 0 arrives.
    {
        let fpath = dir.path().join("seq_emergency_spill.bin");
        let seg_len = 256 * 1024;
        let payload = make_deterministic_bytes(seg_len * 4, 71);
        let mut asm = FileAssembler::new(fpath, false, seg_len * 2, Arc::clone(&metrics));

        for idx in [1usize, 2] {
            let s = idx * seg_len;
            let c = payload[s..s + seg_len].to_vec();
            asm.accept_segment_staged(
                (idx + 1) as u32,
                s as u64,
                c.clone(),
                crc32fast::hash(&c),
                (seg_len * 4) as u64,
                None,
            )
            .unwrap();
        }
        let emergency = asm
            .take_flush_batch(0, "seq_emergency_spill.bin", seg_len, seg_len)
            .expect("reaching cache_limit_bytes must trigger emergency spill");
        assert_eq!(emergency.prealloc_target, None);
        assert_eq!(
            (emergency.runs[0].start, emergency.runs[0].end),
            (seg_len as u64, (seg_len * 3) as u64)
        );
        drop(emergency);

        // Segment 4 (offset 768 KiB) stays buffered while offset 0 is still missing; then segment 1
        // bridges `[0..256 KiB)` + `[256..768 KiB)` + `[768..1024 KiB)`!
        let c3 = payload[seg_len * 3..seg_len * 4].to_vec();
        asm.accept_segment_staged(
            4,
            (seg_len * 3) as u64,
            c3.clone(),
            crc32fast::hash(&c3),
            (seg_len * 4) as u64,
            None,
        )
        .unwrap();
        assert!(asm
            .take_flush_batch(0, "seq_emergency_spill.bin", seg_len, seg_len)
            .is_none());

        let c0 = payload[0..seg_len].to_vec();
        asm.accept_segment_staged(
            1,
            0,
            c0.clone(),
            crc32fast::hash(&c0),
            (seg_len * 4) as u64,
            None,
        )
        .unwrap();
        let bridged = asm
            .take_flush_batch(0, "seq_emergency_spill.bin", seg_len, seg_len)
            .expect("segment 1 must bridge across previously spilled range");
        assert_eq!(bridged.total_bytes, seg_len * 2);
        assert_eq!(bridged.prealloc_target, Some((seg_len * 4) as u64));
        drop(bridged);
    }
    assert_eq!(metrics.current_cache_bytes.load(Ordering::SeqCst), 0);
}

#[test]
fn disk_writer_offloads_fallback_crc32_without_blocking_concurrent_writes_and_waits_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let metrics = Arc::new(StorageMetrics::default());

    // Prepare File 0 on disk requiring fallback full-file disk CRC32 (`need_disk_crc32 = true`).
    let f0_path = dir.path().join("fallback_crc0.bin");
    let f0_payload = make_deterministic_bytes(1024 * 1024, 17);
    let f0_crc = crc32fast::hash(&f0_payload);
    std::fs::write(&f0_path, &f0_payload).unwrap();

    let (mut writer, rx) = DiskWriter::spawn_channel(Arc::clone(&metrics), None).unwrap();
    // Deterministic 140ms background CRC duration so concurrent WriteBatches prove non-blocking execution.
    writer.set_crc_delay_ms(140);

    writer
        .send(DiskWriteCommand::FinalizeFile {
            op_id: 1,
            file_index: 0,
            filename: "fallback_crc0.bin".into(),
            path: f0_path.clone(),
            total_size: f0_payload.len() as u64,
            prealloc_target: None,
            need_disk_crc32: true,
        })
        .unwrap();

    // Immediately enqueue concurrent WriteBatch commands for File 1 and File 2 (including
    // non-contiguous multi-run segments to exercise linear run draining + batch pool release).
    let f1_path = dir.path().join("concurrent_1.bin");
    let f2_path = dir.path().join("concurrent_2.bin");
    let seg_len = 128 * 1024;
    let f1_payload = make_deterministic_bytes(seg_len * 3, 29);
    let f2_payload = make_deterministic_bytes(seg_len * 2, 41);

    let mut asm1 = FileAssembler::new(f1_path.clone(), true, 4 * 1024 * 1024, Arc::clone(&metrics));
    // Non-contiguous runs `[0..128K)` and `[256K..384K)` (2 runs in 1 batch)
    for &idx in &[0usize, 2usize] {
        let s = idx * seg_len;
        let mut buf = acquire_article_buf(seg_len);
        buf.extend_from_slice(&f1_payload[s..s + seg_len]);
        let crc = crc32fast::hash(&buf);
        asm1.accept_segment_staged(
            (idx + 1) as u32,
            s as u64,
            buf,
            crc,
            (seg_len * 3) as u64,
            None,
        )
        .unwrap();
    }
    let batch1 = asm1.take_all_flush_batch(1, "concurrent_1.bin").unwrap();
    assert_eq!(batch1.runs.len(), 2);

    let mut asm2 = FileAssembler::new(f2_path.clone(), true, 4 * 1024 * 1024, Arc::clone(&metrics));
    for idx in 0..2usize {
        let s = idx * seg_len;
        let mut buf = acquire_article_buf(seg_len);
        buf.extend_from_slice(&f2_payload[s..s + seg_len]);
        let crc = crc32fast::hash(&buf);
        asm2.accept_segment_staged(
            (idx + 1) as u32,
            s as u64,
            buf,
            crc,
            (seg_len * 2) as u64,
            None,
        )
        .unwrap();
    }
    let batch2 = asm2.take_all_flush_batch(2, "concurrent_2.bin").unwrap();

    writer.send(DiskWriteCommand::WriteBatch(batch1)).unwrap();
    writer.send(DiskWriteCommand::WriteBatch(batch2)).unwrap();

    writer
        .send(DiskWriteCommand::FlushFile {
            op_id: 9,
            file_index: 1,
            close_handle: false,
        })
        .unwrap();
    // Both WriteBatch events MUST complete BEFORE File 0's 140ms background CRC32 finishes!
    let ev1 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let ev2 = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        DiskWriteEvent::OpCompleted {
            op_id: 9,
            file_index: 1,
            outcome: DiskOpOutcome::Flushed { .. }
        }
    ));
    match (&ev1, &ev2) {
        (
            DiskWriteEvent::BatchFlushed {
                file_index: 1,
                written_runs: r1,
                ..
            },
            DiskWriteEvent::BatchFlushed {
                file_index: 2,
                written_runs: r2,
                ..
            },
        ) => {
            assert_eq!(r1.len(), 2);
            assert_eq!(r2.len(), 1);
        }
        other => panic!(
            "expected concurrent WriteBatches for files 1 & 2 to complete before background FinalizeFile CRC32, got {other:?}"
        ),
    }

    // Next, File 0's offloaded FinalizeFile completes with the exact full-file CRC32.
    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::OpCompleted {
            op_id: 1,
            file_index: 0,
            outcome: DiskOpOutcome::Finalized(Ok(res)),
        } => {
            assert_eq!(res.disk_crc32, Some(f0_crc));
        }
        other => panic!("expected Finalized(Ok) for op_id 1, got {other:?}"),
    }
    assert_eq!(metrics.current_cache_bytes.load(Ordering::Relaxed), 0);

    // Verify `FlushBarrier` ordering: a barrier sent after `FinalizeFile(need_disk_crc32 = true)`
    // MUST NOT complete while the prior `FinalizeFile` is still pending.
    writer.set_crc_delay_ms(80);
    let f2_crc = crc32fast::hash(&f2_payload);
    writer
        .send(DiskWriteCommand::FinalizeFile {
            op_id: 10,
            file_index: 2,
            filename: "concurrent_2.bin".into(),
            path: f2_path.clone(),
            total_size: f2_payload.len() as u64,
            prealloc_target: None,
            need_disk_crc32: true,
        })
        .unwrap();
    writer
        .send(DiskWriteCommand::FlushBarrier {
            op_id: 11,
            file_index: 1,
            close_handle: false,
        })
        .unwrap();

    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::OpCompleted {
            op_id: 10,
            file_index: 2,
            outcome: DiskOpOutcome::Finalized(Ok(res)),
        } => assert_eq!(res.disk_crc32, Some(f2_crc)),
        other => panic!("FlushBarrier must wait for prior FinalizeFile(op_id=10), got {other:?}"),
    }
    match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        DiskWriteEvent::OpCompleted {
            op_id: 11,
            file_index: 1,
            outcome: DiskOpOutcome::Flushed { .. },
        } => {}
        other => panic!("expected Flushed for op_id=11 after op_id=10, got {other:?}"),
    }

    // Verify graceful `Shutdown` drains and joins in-flight background CRC workers before returning!
    let f3_path = dir.path().join("shutdown_crc.bin");
    let f3_payload = make_deterministic_bytes(512 * 1024, 73);
    let f3_crc = crc32fast::hash(&f3_payload);
    std::fs::write(&f3_path, &f3_payload).unwrap();

    writer.set_crc_delay_ms(80);
    writer
        .send(DiskWriteCommand::FinalizeFile {
            op_id: 20,
            file_index: 3,
            filename: "shutdown_crc.bin".into(),
            path: f3_path,
            total_size: f3_payload.len() as u64,
            prealloc_target: None,
            need_disk_crc32: true,
        })
        .unwrap();

    writer.shutdown_and_join_blocking();

    // Because `shutdown_and_join_blocking` joined all CRC workers, op_id=20 MUST already be in `rx`
    // and the event channel must be closed immediately afterward.
    match rx
        .try_recv()
        .expect("FinalizeFile op_id=20 must complete before shutdown returns")
    {
        DiskWriteEvent::OpCompleted {
            op_id: 20,
            file_index: 3,
            outcome: DiskOpOutcome::Finalized(Ok(res)),
        } => assert_eq!(res.disk_crc32, Some(f3_crc)),
        other => panic!("expected Finalized(Ok) for op_id=20, got {other:?}"),
    }
    assert!(
        rx.try_recv().is_err(),
        "all event_sink clones must be dropped once shutdown_and_join_blocking returns"
    );
    assert_eq!(writer.open_handle_count(), 0);
}

// Replay the identical backlog through the real writer. Gate the initial event so
// writer/producer scheduling cannot change the available lookahead between arms.
fn replay_write_backlog(rotational: bool, bytes: usize) -> usize {
    const FILES: usize = 6;
    const BATCHES: usize = 48;
    let dir = tempfile::tempdir().unwrap();
    let path = |i: usize| dir.path().join(i.to_string());
    let metrics = Arc::new(StorageMetrics::default());
    let (tx, rx) = std::sync::mpsc::channel();
    let (start, wait) = std::sync::mpsc::channel();
    let mut writer = DiskWriter::spawn_with_sink(metrics.clone(), None, move |event| {
        if matches!(event, DiskWriteEvent::OpCompleted { op_id: 0, .. }) {
            wait.recv().unwrap();
        } else {
            tx.send(event).unwrap();
        }
    })
    .unwrap();
    let barrier = |op_id| DiskWriteCommand::FlushBarrier {
        op_id,
        file_index: 0,
        close_handle: true,
    };
    writer.send(barrier(0)).unwrap();
    for i in 0..BATCHES {
        let file = i % FILES;
        let offset = (i / FILES * bytes) as u64;
        metrics.record_cache_add(bytes);
        let mut batch = DiskWriteBatch::new(
            file,
            file.to_string(),
            path(file),
            None,
            vec![DiskWriteRun {
                start: offset,
                end: offset + bytes as u64,
                segs: vec![(offset, vec![i as u8; bytes])],
                permits: vec![],
            }],
            vec![],
            bytes,
            metrics.clone(),
        );
        batch.rotational = rotational;
        writer.send(DiskWriteCommand::WriteBatch(batch)).unwrap();
        if [21, BATCHES].contains(&(i + 1)) {
            writer.send(barrier((i + 1) as u64)).unwrap();
        }
    }
    let began = nzbrush_test_support::Stopwatch::start();

    start.send(()).unwrap();
    writer.begin_graceful_shutdown().unwrap().join().unwrap();
    for file in 0..FILES {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path(file))
            .unwrap()
            .sync_data()
            .unwrap();
    }
    let elapsed = began.elapsed();
    let mut completed = 0usize;
    let mut fences = Vec::new();
    let mut per_file = [0usize; FILES];
    let mut last = None;
    let mut switches = 0;
    let mut max_lag = 0;
    for event in rx {
        match event {
            DiskWriteEvent::BatchFlushed {
                file_index,
                written_runs,
                ..
            } => {
                let offset = per_file[file_index] * bytes;
                assert_eq!(written_runs, [(offset as u64, (offset + bytes) as u64)]);
                let submitted = per_file[file_index] * FILES + file_index;
                assert_eq!(submitted < 21, completed < 21, "crossed flush barrier");
                max_lag = max_lag.max(completed.saturating_sub(submitted));
                if last
                    .replace(file_index)
                    .is_some_and(|prev| prev != file_index)
                {
                    switches += 1;
                }
                per_file[file_index] += 1;
                completed += 1;
            }
            DiskWriteEvent::OpCompleted {
                op_id,
                outcome: DiskOpOutcome::Flushed { file_len, .. },
                ..
            } => {
                assert_eq!(op_id as usize, completed);
                assert_eq!(file_len, Some((per_file[0] * bytes) as u64));
                fences.push(completed);
            }
            other => panic!("unexpected writer event: {other:?}"),
        }
    }
    assert_eq!(fences, [21, BATCHES]);
    assert_eq!(per_file, [BATCHES / FILES; FILES]);
    assert!(max_lag <= if rotational { 15 } else { 0 });
    assert_eq!(metrics.current_cache_bytes.load(Ordering::Relaxed), 0);
    for file in 0..FILES {
        let data = std::fs::read(path(file)).unwrap();
        assert_eq!(data.len(), bytes * BATCHES / FILES);
        for (i, buf) in data.chunks_exact(bytes).enumerate() {
            assert!(buf.iter().all(|&b| b as usize == i * FILES + file));
        }
    }
    eprintln!("rotational={rotational} batch_bytes={bytes} switches={switches} max_lag_batches={max_lag} buffered_write_and_sync={elapsed:?}");
    switches
}

#[test]
fn hdd_backlog_has_bounded_reordering_and_preserves_flush_barriers() {
    let _guard = POOL_TEST_LOCK.lock();
    let fifo = replay_write_backlog(false, 4096);
    assert!(replay_write_backlog(true, 4096) < fifo);
}

#[test]
#[ignore = "manual disk locality A/B, set TMPDIR to the target filesystem"]
fn hdd_locality_ab() {
    let _guard = POOL_TEST_LOCK.lock();
    // A 96 MiB burst can be coalesced by page cache before sync. Elapsed time
    // is not a seek-time measurement. Compare switches and bounded lag.
    // Reverse the order on alternating rounds. Only assert deterministic metrics.
    for grouped_first in [false, true, false, true] {
        let first = replay_write_backlog(grouped_first, 2 << 20);
        let second = replay_write_backlog(!grouped_first, 2 << 20);
        assert_eq!(first < second, grouped_first);
    }
}
