use super::super::async_gc::{
    available_disk_bytes, is_gc_trash_tombstone_name, is_live_async_gc_tombstone,
    pause_async_gc_in_dir_for_test, retire_dir_with_min_free_bytes, retire_work_dir_after_publish,
};
use super::super::snapshot::JobFileSnapshot;
use super::super::{
    flush_async_gc, pending_async_gc_count, sweep_orphaned_target_fs_staging_dirs, PostProcResult,
};
use super::*;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[test]
fn job_file_snapshot_caches_across_reads_and_refreshes_on_invalidate() {
    let tmp = tempfile::tempdir().unwrap();
    let h = PostProcTestHarness::with_file_segments(
        tmp.path(),
        "snap_cache_job",
        PostProcessLevel::Repair,
        &[("vol1.rar", &[1, 2, 3]), ("vol2.rar", &[1, 2, 3])],
    );
    let b1 = vec![0x41u8; 3072];
    let b2 = vec![0x42u8; 3072];
    h.write_work_file("vol1.rar", &b1);
    h.write_work_file("vol2.rar", &b2);

    h.mark_verified_segments_completed(
        0,
        &[(1, 0, 1024, 1), (2, 1024, 1024, 2), (3, 2048, 1024, 3)],
        3072,
    );
    // File 1 starts incomplete: segments 1..=2 verified, segment 3 missing.
    h.mark_partial_file(1, &[(1, 0, 1024, 1), (2, 1024, 1024, 2)], &[3], 3072);

    let mut snap = JobFileSnapshot::new(&h.store, h.nzo_id());
    assert_eq!(snap.generation(), 0);
    assert_eq!(snap.files_load_count(), 0);
    assert_eq!(snap.summaries_load_count(), 0);

    // First queries populate the lazy cache once.
    let files_a = snap.files().unwrap();
    let sums_a = snap.segment_summaries().unwrap();
    assert_eq!(snap.files_load_count(), 1);
    assert_eq!(snap.summaries_load_count(), 1);
    assert_eq!(files_a.len(), 2);
    assert!(files_a[0].completed);
    assert!(!files_a[1].completed);
    assert_eq!(sums_a[&0].incomplete_segment_count(), 0);
    assert_eq!(sums_a[&1].incomplete_segment_count(), 1);

    // Repeated reads across subsequent stages reuse the exact same `Arc` allocations without
    // re-scanning `job_segments` or `job_files` in SQLite.
    let files_b = snap.files().unwrap();
    let sums_b = snap.segment_summaries().unwrap();
    let intact = snap.collect_intact_prefix_paths(h.work_dir(), true);
    assert!(Arc::ptr_eq(&files_a, &files_b));
    assert!(Arc::ptr_eq(&sums_a, &sums_b));
    assert_eq!(snap.files_load_count(), 1);
    assert_eq!(snap.summaries_load_count(), 1);
    assert!(intact.contains(&h.work_dir().join("vol1.rar")));
    // `vol2.rar` has verified segment 1 covering `[0..8)`, so `allow_partial_verified_prefix=true`
    // recognizes its intact prefix while `allow_partial_verified_prefix=false` rejects it.
    assert!(intact.contains(&h.work_dir().join("vol2.rar")));
    let full_intact = snap.collect_intact_prefix_paths(h.work_dir(), false);
    assert!(full_intact.contains(&h.work_dir().join("vol1.rar")));
    assert!(!full_intact.contains(&h.work_dir().join("vol2.rar")));
    assert_eq!(snap.files_load_count(), 1);
    assert_eq!(snap.summaries_load_count(), 1);

    // Mutate segment & file state in SQLite (simulating supplemental fetch / post-repair update).
    h.mark_verified_segments_completed(1, &[(3, 2048, 1024, 3)], 3072);
    h.store
        .rename_job_file(h.nzo_id(), "vol2.rar", "vol2_repaired.rar")
        .unwrap();
    std::fs::rename(
        h.work_dir().join("vol2.rar"),
        h.work_dir().join("vol2_repaired.rar"),
    )
    .unwrap();

    // Immediately invalidate after mutation and verify fresh post-mutation state is loaded.
    snap.invalidate();
    assert_eq!(snap.generation(), 1);

    let files_c = snap.files().unwrap();
    let sums_c = snap.segment_summaries().unwrap();
    assert_eq!(snap.files_load_count(), 2);
    assert_eq!(snap.summaries_load_count(), 2);
    assert!(!Arc::ptr_eq(&files_a, &files_c));
    assert!(!Arc::ptr_eq(&sums_a, &sums_c));
    assert!(files_c[1].completed);
    assert_eq!(files_c[1].filename, "vol2_repaired.rar");
    assert_eq!(sums_c[&1].incomplete_segment_count(), 0);

    let full_intact_after = snap.collect_intact_prefix_paths(h.work_dir(), false);
    assert!(full_intact_after.contains(&h.work_dir().join("vol1.rar")));
    assert!(full_intact_after.contains(&h.work_dir().join("vol2_repaired.rar")));
    assert_eq!(snap.files_load_count(), 2);
    assert_eq!(snap.summaries_load_count(), 2);
}

#[tokio::test]
async fn async_work_dir_gc_publishes_atomically_flushes_and_protects_live_pid_during_crash_sweep() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let tag = "async_gc_atomic_publish";
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 37 + 13) & 0xff) as u8)
        .collect();
    let nfo_bytes = b"Async GC verification release notes\n";

    let nzb_files = ["show.part1.rar", "show.part2.rar", "show.nfo"];
    let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
    h.no_deobfuscate();

    create_rar5_volumes(
        &[("episode.mkv", payload.as_slice())],
        h.work_dir(),
        &["show.part1.rar".into(), "show.part2.rar".into()],
        false,
        None,
    )
    .unwrap();
    h.write_work_file("show.nfo", nfo_bytes);
    h.mark_all_completed(&nzb_files);

    // Hold async GC deletions strictly inside this test's `download_dir` so we can deterministically
    // inspect the renamed tombstone on disk and exercise concurrent startup sweep before flushing.
    let pause_guard = pause_async_gc_in_dir_for_test(&h.cfg.download_dir);

    let res = h.bytes_tried(payload.len() as u64).run_ok().await;
    let (final_dir, perf) = match res {
        PostProcResult::Completed {
            final_dir, perf, ..
        } => (final_dir, perf),
        other => panic!("expected Completed, got {other:?}"),
    };

    // 1. Output is published and `work_dir` vanished immediately on publish return.
    assert_eq!(
        std::fs::read(final_dir.join("episode.mkv")).unwrap(),
        payload
    );
    assert_eq!(
        std::fs::read(final_dir.join("show.nfo")).unwrap(),
        nfo_bytes
    );
    assert!(
        !h.work_dir().exists(),
        "work_dir must vanish immediately upon publish via O(1) trash rename"
    );

    // 2. ZERO `.nzbrush_*` directories of any kind exist in `complete_dir` (`target_base`).
    let target_hidden: Vec<String> = std::fs::read_dir(&h.cfg.complete_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".nzbrush_") || name.starts_with("._nzbrush_"))
        .collect();
    assert!(
        target_hidden.is_empty(),
        "expected ZERO .nzbrush_* entries in complete_dir, found: {target_hidden:?}"
    );
    assert!(perf.publish_ms >= 1);

    // 3. Exactly one live `.nzbrush_trash_gc_<uuid>.__<pid>_<nonce>` tombstone is queued in `download_dir`.
    let live_tombstones: Vec<PathBuf> = std::fs::read_dir(&h.cfg.download_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_gc_trash_tombstone_name)
        })
        .collect();
    assert_eq!(
        live_tombstones.len(),
        1,
        "expected 1 queued .nzbrush_trash_gc_* tombstone in download_dir, got {live_tombstones:?}"
    );
    let live_tombstone = &live_tombstones[0];
    assert!(is_live_async_gc_tombstone(live_tombstone));
    assert!(pending_async_gc_count() >= 1);

    // `StateStore::find_orphan_dirs` must also ignore `.nzbrush_trash_gc_*` tombstones.
    assert!(
        h.store
            .find_orphan_dirs(&h.cfg.download_dir)
            .unwrap()
            .is_empty(),
        "find_orphan_dirs must ignore hidden .nzbrush_trash_gc_* tombstones"
    );

    // 4. Simulate crash-leftover `.nzbrush_trash_gc_*` tombstones in `download_dir`:
    //    - one from a dead prior PID (`999999`),
    //    - one with the *same* PID as `std::process::id()` (e.g. Docker container PID 1 restart)
    //      that is NOT registered in the live process's async GC queue,
    //    - plus a regular file and a symlink (which must never be followed or deleted).
    let dead_pid_crash_tombstone = h
        .cfg
        .download_dir
        .join(".nzbrush_trash_gc_11111111-2222-3333-4444-555555555555.__999999_1");
    std::fs::create_dir_all(&dead_pid_crash_tombstone).unwrap();
    std::fs::write(dead_pid_crash_tombstone.join("leftover.rar"), b"dead-crash").unwrap();

    let recycled_pid_crash_tombstone = h.cfg.download_dir.join(format!(
        ".nzbrush_trash_gc_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.__{}_999999",
        std::process::id()
    ));
    std::fs::create_dir_all(&recycled_pid_crash_tombstone).unwrap();
    std::fs::write(
        recycled_pid_crash_tombstone.join("leftover2.rar"),
        b"recycled-pid-crash",
    )
    .unwrap();

    let disguised_regular_file = h
        .cfg
        .download_dir
        .join(".nzbrush_trash_gc_fileonly.__999999_2");
    std::fs::write(&disguised_regular_file, b"keep-regular-file").unwrap();

    #[cfg(unix)]
    let symlink_external = {
        let ext = tmp.path().join("external_protected_dir");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("important.bin"), b"do-not-unlink").unwrap();
        let sym_path = h
            .cfg
            .download_dir
            .join(".nzbrush_trash_gc_symlink.__999999_3");
        std::os::unix::fs::symlink(&ext, &sym_path).unwrap();
        (ext, sym_path)
    };

    // Sweep with an EMPTY `known_job_ids` map (completed job is no longer active):
    // must clean both crash leftovers while leaving our live queued tombstone 100% untouched!
    let swept =
        sweep_orphaned_target_fs_staging_dirs(&h.cfg, &HashMap::new(), |_id, _src, _trash| {
            panic!("committed .nzbrush_trash_gc_* sweep must not invoke target staging claim")
        });
    assert_eq!(swept, 2);
    assert!(!dead_pid_crash_tombstone.exists());
    assert!(!recycled_pid_crash_tombstone.exists());
    assert!(
        live_tombstone.is_dir(),
        "sweep must NEVER race with live queued/in-progress async GC items of current PID"
    );
    assert_eq!(
        std::fs::read(&disguised_regular_file).unwrap(),
        b"keep-regular-file"
    );
    #[cfg(unix)]
    {
        let (ref ext, ref sym_path) = symlink_external;
        assert!(sym_path.is_symlink());
        assert_eq!(
            std::fs::read(ext.join("important.bin")).unwrap(),
            b"do-not-unlink"
        );
    }

    // 5. Release the test pause guard and call `flush_async_gc()` — the live tombstone must be
    //    completely removed before `flush_async_gc()` returns.
    drop(pause_guard);
    flush_async_gc();
    assert!(
        !live_tombstone.exists(),
        "flush_async_gc() must block until queued tombstone directory is completely deleted"
    );
    assert!(!is_live_async_gc_tombstone(live_tombstone));
}

#[test]
fn async_work_dir_gc_low_space_and_same_target_parent_fallbacks_clean_synchronously() {
    let tmp = tempfile::tempdir().unwrap();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let free = available_disk_bytes(tmp.path());
        assert!(
            free.is_some_and(|b| b > 0),
            "expected positive statvfs free bytes on Unix temp dir, got {free:?}"
        );
    }

    let download_dir = tmp.path().join("download");
    let target_dir = tmp.path().join("complete");
    std::fs::create_dir_all(&download_dir).unwrap();
    std::fs::create_dir_all(&target_dir).unwrap();

    // Hold async GC in both dirs: if synchronous fallback triggers, deletion still completes
    // inline without creating any `.nzbrush_trash_gc_*` tombstone!
    let _pause_dl = pause_async_gc_in_dir_for_test(&download_dir);
    let _pause_target = pause_async_gc_in_dir_for_test(&target_dir);

    // Fallback A: Simulated low disk space (`min_free_bytes = u64::MAX`) forces immediate sync delete.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let low_space_work = download_dir.join("job_low_space");
        std::fs::create_dir_all(&low_space_work).unwrap();
        std::fs::write(low_space_work.join("vol.rar"), vec![0x55u8; 4096]).unwrap();
        retire_dir_with_min_free_bytes(&low_space_work, Some(&target_dir), u64::MAX);
        assert!(
            !low_space_work.exists(),
            "low-disk-space fallback must delete work_dir synchronously"
        );
        let dl_entries: Vec<_> = std::fs::read_dir(&download_dir)
            .unwrap()
            .flatten()
            .collect();
        assert!(
            dl_entries.is_empty(),
            "synchronous low-space fallback must not leave a queued tombstone: {dl_entries:?}"
        );
    }

    // Fallback B: When `work_dir` shares its parent directory with `target_base` (`complete_dir`),
    // deletion runs synchronously so zero `.nzbrush_trash_gc_*` tombstones ever appear in `target_dir`.
    let shared_parent_work = target_dir.join("job_in_target_dir");
    std::fs::create_dir_all(&shared_parent_work).unwrap();
    std::fs::write(shared_parent_work.join("part.rar"), b"archive-bytes").unwrap();
    retire_work_dir_after_publish(&shared_parent_work, Some(&target_dir));
    assert!(!shared_parent_work.exists());
    let target_entries: Vec<_> = std::fs::read_dir(&target_dir).unwrap().flatten().collect();
    assert!(
        target_entries.is_empty(),
        "target_base must never receive .nzbrush_trash_gc_* tombstones: {target_entries:?}"
    );
}

#[derive(Clone, Default)]
struct FieldCaptureSubscriber {
    published_events: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

struct MapFieldVisitor(BTreeMap<String, String>);

impl tracing::field::Visit for MapFieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
}

impl tracing::Subscriber for FieldCaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = MapFieldVisitor(BTreeMap::new());
        event.record(&mut visitor);
        if visitor
            .0
            .get("message")
            .is_some_and(|m| m.contains("Published job output"))
        {
            self.published_events.lock().unwrap().push(visitor.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test]
async fn postproc_subphase_telemetry_records_fields_and_structured_log_keys() {
    use tracing::instrument::WithSubscriber;

    let tmp = tempfile::tempdir().unwrap();
    let tag = "subphase_telemetry_sfv";
    let payload = b"subphase-telemetry-verified-payload";
    let crc = crc32fast::hash(payload);
    let sfv_text = format!("track.flac {crc:08x}\n");

    let nzb_files = ["track.flac", "release.sfv"];
    let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
    h.no_deobfuscate();
    h.cfg.sfv_check = true;
    h.write_work_file("track.flac", payload);
    h.write_work_file("release.sfv", sfv_text.as_bytes());
    h.mark_all_completed(&nzb_files);

    let capture = FieldCaptureSubscriber::default();
    let dispatch = tracing::Dispatch::new(capture.clone());
    let res = h
        .bytes_tried(payload.len() as u64)
        .run_ok()
        .with_subscriber(dispatch)
        .await;
    flush_async_gc();

    let perf = match res {
        PostProcResult::Completed { perf, .. } => perf,
        other => panic!("expected Completed, got {other:?}"),
    };
    assert!(perf.publish_ms >= 1);
    assert!(
        perf.publish_rename_ms.saturating_add(perf.cleanup_ms) <= perf.publish_ms.saturating_add(1),
        "publish sub-phases ({} + {}) should stay bounded by publish_ms ({})",
        perf.publish_rename_ms,
        perf.cleanup_ms,
        perf.publish_ms
    );

    let events = capture.published_events.lock().unwrap();
    assert_eq!(events.len(), 1, "expected 1 Published job output event");
    let ev = &events[0];
    for key in [
        "component",
        "nzo_id",
        "storage",
        "publish_method",
        "elapsed_ms",
        "par2_verify_ms",
        "par2_repair_ms",
        "sfv_rar_verify_ms",
        "unpack_ms",
        "completeness_ms",
        "publish_ms",
        "publish_rename_ms",
        "cleanup_ms",
    ] {
        assert!(
            ev.contains_key(key),
            "missing expected structured field `{key}` in Published job output log: {ev:?}"
        );
    }
}

#[tokio::test]
async fn async_work_dir_gc_retires_direct_work_dir_rename_pubstash_and_post_repair_snapshot_refreshes(
) {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();

    // Part A: `direct_work_dir_rename` renames `work_dir` straight to `final_dir` and retires
    // `.nzbrush_pubstash_<id>` via O(1) `.nzbrush_trash_gc_*` rename + background GC.
    {
        let tag = "async_gc_pubstash";
        let nzb_files = ["track01.flac", "track02.flac", "notes.nfo"];
        let mut h = PostProcTestHarness::new(&tmp.path().join(tag), tag, &nzb_files);
        h.no_deobfuscate();
        h.cfg.cleanup_list = vec![".nfo".into()];
        h.write_work_file("track01.flac", &[0x11u8; 2048]);
        h.write_work_file("track02.flac", &[0x22u8; 2048]);
        h.write_work_file("notes.nfo", b"drop-nfo-into-stash");
        h.mark_all_completed(&nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(h.nzo_id());
        let stash_dir = h
            .cfg
            .download_dir
            .join(format!(".nzbrush_pubstash_{safe_id}"));
        let pause_guard = pause_async_gc_in_dir_for_test(&h.cfg.download_dir);

        let res = h.bytes_tried(4096).run_ok().await;
        match res {
            PostProcResult::Completed { perf, .. } => {
                assert_eq!(
                    perf.publish_method.as_deref(),
                    Some("direct_work_dir_rename")
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        assert!(!h.work_dir().exists());
        assert!(
            !stash_dir.exists(),
            "pubstash must vanish immediately via atomic .nzbrush_trash_gc_* rename"
        );
        let tombstones: Vec<PathBuf> = std::fs::read_dir(&h.cfg.download_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_gc_trash_tombstone_name)
            })
            .collect();
        assert_eq!(tombstones.len(), 1);
        drop(pause_guard);
        flush_async_gc();
        assert!(!tombstones[0].exists());
    }

    // Part B: Obfuscated PAR2 repair renames a damaged data file in `StateStore` (`sync_par2_renamed_job_files`),
    // invalidating `JobFileSnapshot` so the post-repair completeness gate observes the repaired rename.
    {
        let tag = "snapshot_invalidate_after_par2_repair";
        let build_dir = tmp.path().join("par2_src");
        std::fs::create_dir_all(&build_dir).unwrap();
        let data_bytes: Vec<u8> = (0..4096).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        let src_file = build_dir.join("canonical_track.flac");
        std::fs::write(&src_file, &data_bytes).unwrap();
        let par2_built =
            create_par2_set(&[src_file], &build_dir, "album", 1024, &[(0, 4)]).unwrap();
        let par2_names: Vec<String> = par2_built
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();

        let mut all_names = vec!["obf_damaged_payload.bin".to_string()];
        all_names.extend(par2_names.iter().cloned());
        let seg_specs: Vec<(&str, &[u32])> =
            std::iter::once(("obf_damaged_payload.bin", &[1u32, 2, 3, 4][..]))
                .chain(par2_names.iter().map(|n| (n.as_str(), &[1u32][..])))
                .collect();
        let mut h = PostProcTestHarness::with_file_segments(
            &tmp.path().join(tag),
            tag,
            PostProcessLevel::Delete,
            &seg_specs,
        );
        h.no_deobfuscate();

        // Corrupt last 1024-byte segment of obfuscated file and mark segment 4 missing in StateStore.
        let mut damaged = data_bytes.clone();
        damaged[3072..4096].fill(0);
        h.write_work_file("obf_damaged_payload.bin", &damaged);
        h.mark_partial_file(
            0,
            &[(1, 0, 1024, 1), (2, 1024, 1024, 2), (3, 2048, 1024, 3)],
            &[4],
            4096,
        );
        for (idx, (built, pname)) in par2_built.iter().zip(par2_names.iter()).enumerate() {
            let bytes = std::fs::read(built).unwrap();
            h.write_work_file(pname, &bytes);
            h.mark_file_completed(idx + 1, bytes.len() as u64);
        }

        let res = h.bytes_tried(4096).run_ok().await;
        flush_async_gc();
        match res {
            PostProcResult::Completed {
                final_dir, perf, ..
            } => {
                assert_eq!(
                    std::fs::read(final_dir.join("canonical_track.flac")).unwrap(),
                    data_bytes
                );
                assert!(perf.par2_verify_ms >= 1);
                assert!(perf.par2_repair_ms >= 1);
            }
            other => panic!(
                "expected Completed after PAR2 repair + snapshot invalidation, got {other:?}"
            ),
        }
    }
}
