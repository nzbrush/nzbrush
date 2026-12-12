use super::*;
use tempfile::tempdir;

#[test]
fn watch_scanner_caches_rejected_files_until_modified() {
    let dir = tempdir().unwrap();
    let watch = dir.path();
    let bad_nzb = watch.join("rejected.nzb");
    std::fs::write(&bad_nzb, b"<nzb>bad1</nzb>").unwrap();

    let scanner = WatchScanner::new();
    // Pass 1 records initial size/mtime as in-progress
    let (ready1, skipped1) = scanner.discover_candidates(watch, true).unwrap();
    assert!(ready1.is_empty());
    assert_eq!(skipped1, vec![bad_nzb.clone()]);

    // Pass 2 yields the stabilized candidate
    let (ready2, _) = scanner.discover_candidates(watch, true).unwrap();
    assert_eq!(ready2.len(), 1);
    scanner.record_rejected(&bad_nzb);

    // Subsequent passes must NOT re-emit the rejected file while its size & mtime stay identical
    for _ in 0..4 {
        let (ready, skipped) = scanner.discover_candidates(watch, true).unwrap();
        assert!(ready.is_empty());
        assert!(skipped.is_empty());
    }

    // Modifying the file on disk invalidates the rejection cache so it is scanned again
    std::fs::write(&bad_nzb, b"<nzb>updated_longer_payload</nzb>").unwrap();
    let (ready_mod1, skipped_mod1) = scanner.discover_candidates(watch, true).unwrap();
    assert!(ready_mod1.is_empty());
    assert_eq!(skipped_mod1, vec![bad_nzb.clone()]);
    let (ready_mod2, _) = scanner.discover_candidates(watch, true).unwrap();
    assert_eq!(ready_mod2.len(), 1);
}

#[cfg(unix)]
#[test]
fn watch_scanner_continues_past_unreadable_subdirectory() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let watch = dir.path();
    let blocked_dir = watch.join("aa_blocked");
    let movies_dir = watch.join("zz_movies");
    std::fs::create_dir_all(&blocked_dir).unwrap();
    std::fs::create_dir_all(&movies_dir).unwrap();
    std::fs::write(movies_dir.join("good.nzb"), b"<nzb/>").unwrap();

    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let scanner = WatchScanner::new();
    let res = scanner.discover_candidates(watch, false);
    // Restore permissions before asserting so tempdir cleanup always succeeds
    let _ = std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o755));

    let (ready, _) = res.unwrap();
    // If running as non-root, aa_blocked failed read_dir and zz_movies still succeeded.
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].filename, "good.nzb");
    assert_eq!(ready[0].subdir_category.as_deref(), Some("zz_movies"));
}

#[test]
fn watch_scanner_orphan_claim_parsing_active_skip_and_keep_partial() {
    assert_eq!(
        parse_orphaned_watch_claim_filename(
            ".nzbrush_claim_0123456789abcdef0123456789abcdef_show.nzb.gz"
        ),
        Some("show.nzb.gz".into())
    );
    assert_eq!(
        parse_orphaned_watch_claim_filename(".nzbrush_claim_short_show.nzb"),
        None
    );
    assert_eq!(
        parse_orphaned_watch_claim_filename(
            ".nzbrush_claim_0123456789abcdef0123456789abcdef_notes.txt"
        ),
        None
    );

    let dir = tempdir().unwrap();
    let watch = dir.path();
    let active_claim =
        watch.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_in_flight.nzb");
    std::fs::write(&active_claim, b"<nzb/>").unwrap();

    let scanner = WatchScanner::new();
    scanner.mark_claim_active(&active_claim);
    let (ready, _) = scanner.discover_candidates(watch, true).unwrap();
    assert!(ready.is_empty());
    assert!(scanner.take_claimed_retries().is_empty());
    assert!(active_claim.exists());
    scanner.unmark_claim_active(&active_claim);

    // Once unmarked, discover_candidates recovers it back to original path immediately.
    let (ready2, _) = scanner.discover_candidates(watch, true).unwrap();
    assert_eq!(ready2.len(), 1);
    assert_eq!(ready2[0].filename, "in_flight.nzb");
    assert!(!active_claim.exists());
    assert!(watch.join("in_flight.nzb").exists());

    // clear_candidate_keep_partial preserves partial_containers across transient in-place errors.
    let zip = watch.join("batch.zip");
    std::fs::write(&zip, b"zipdata").unwrap();
    let meta = std::fs::metadata(&zip).ok().map(|m| (m.len(), m.modified().ok()));
    scanner.record_partial_container_progress(&zip, meta, HashSet::from([0usize]), true);
    scanner.clear_candidate_keep_partial(&zip);
    let preserved = scanner.get_partial_container_progress(&zip, meta);
    assert!(preserved.completed_indices.contains(&0));
    assert!(preserved.had_enqueued);
}

#[test]
fn watch_scanner_persisted_state_hydration_pruning_and_orphan_relocation() {
    // Round-trip SystemTime <-> Unix parts across positive, epoch, negative, and None.
    let samples = [
        Some(UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789)),
        Some(UNIX_EPOCH),
        Some(UNIX_EPOCH - Duration::new(1, 200_000_000)),
        Some(UNIX_EPOCH - Duration::new(5, 0)),
        None,
    ];
    for sample in samples {
        let (sec, nsec) = WatchScanner::system_time_to_unix_parts(sample);
        assert_eq!(WatchScanner::unix_parts_to_system_time(sec, nsec), sample);
    }

    let dir = tempdir().unwrap();
    let watch = dir.path();
    let claim = watch.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_batch.zip");
    let original = watch.join("batch.zip");
    let vanished = watch.join("vanished.nzb");
    std::fs::write(&claim, b"zip-content").unwrap();
    let claim_meta = std::fs::metadata(&claim)
        .ok()
        .map(|m| (m.len(), m.modified().ok()));

    let scanner = WatchScanner::new();
    let partial_rec = scanner
        .persisted_record_for(&claim, "partial", claim_meta, &[2, 0, 2], true)
        .unwrap();
    assert_eq!(partial_rec.completed_indices, vec![0, 2]);
    let vanished_rec = WatchFileStateRecord {
        path: vanished.to_string_lossy().into_owned(),
        file_len: 10,
        mtime_sec: Some(1_700_000_000),
        mtime_nsec: Some(0),
        status: "ingested".into(),
        completed_indices: vec![],
        had_enqueued: false,
    };
    scanner.hydrate_persisted_state(vec![partial_rec, vanished_rec]);

    // discover_candidates prunes vanished.nzb and relocates partial progress from claim -> original.
    let (ready, _) = scanner.discover_candidates(watch, true).unwrap();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].path, original);
    assert!(!claim.exists());
    assert!(original.exists());

    let pruned = scanner.take_pruned_paths();
    assert!(pruned.contains(&vanished), "pruned={pruned:?}");
    assert!(pruned.contains(&claim), "pruned={pruned:?}");

    let relocated = scanner.take_relocated_records();
    assert_eq!(relocated.len(), 1);
    assert_eq!(relocated[0].path, original.to_string_lossy());
    assert_eq!(relocated[0].status, "partial");
    assert_eq!(relocated[0].completed_indices, vec![0, 2]);
    assert!(relocated[0].had_enqueued);

    let orig_meta = std::fs::metadata(&original)
        .ok()
        .map(|m| (m.len(), m.modified().ok()));
    let progress = scanner.get_partial_container_progress(&original, orig_meta);
    assert!(progress.completed_indices.contains(&0));
    assert!(progress.completed_indices.contains(&2));
    assert!(progress.had_enqueued);
}

#[cfg(unix)]
#[test]
fn watch_scanner_ingested_claim_cleanup_only_never_restores_or_reingests() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let watch = dir.path();
    let claim = watch.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_done.nzb");
    let original = watch.join("done.nzb");
    std::fs::write(&claim, b"<nzb/>").unwrap();
    let meta = WatchScanner::file_meta_sig(&claim);

    let scanner = WatchScanner::new();
    let rec = scanner.record_ingested(&claim, meta).unwrap();
    assert_eq!(rec.status, "ingested");

    // While watch dir is read-only, cleanup fails silently without restoring or emitting candidate.
    std::fs::set_permissions(watch, std::fs::Permissions::from_mode(0o555)).unwrap();
    let (ready_ro, skipped_ro) = scanner.discover_candidates(watch, true).unwrap();
    std::fs::set_permissions(watch, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ready_ro.is_empty());
    assert!(skipped_ro.is_empty());
    assert!(claim.exists());
    assert!(!original.exists());
    assert!(scanner.take_claimed_retries().is_empty());
    assert!(scanner.take_pruned_paths().is_empty());

    // Once writable again, discover_candidates deletes the claim file and prunes its DB state.
    let (ready_rw, skipped_rw) = scanner.discover_candidates(watch, true).unwrap();
    assert!(ready_rw.is_empty());
    assert!(skipped_rw.is_empty());
    assert!(!claim.exists());
    assert!(!original.exists());
    assert!(scanner.take_claimed_retries().is_empty());
    assert_eq!(scanner.take_pruned_paths(), vec![claim]);
}

#[cfg(unix)]
struct RestoreDirModeOnDrop(PathBuf);

#[cfg(unix)]
impl Drop for RestoreDirModeOnDrop {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

#[cfg(unix)]
fn make_watch_test_nzb(title: &str, seg_id: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <head><meta type=\"title\">{title}</meta></head>\n\
           <file poster=\"p@test\" date=\"1700000000\" subject='\"{title}.bin\" yEnc (1/1)'>\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"512\" number=\"1\">{seg_id}@watch.test</segment></segments>\n\
           </file>\n\
         </nzb>"
    )
    .into_bytes()
}

#[cfg(unix)]
fn build_watch_test_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip_bytes = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;
        let local_offset = zip_bytes.len() as u32;

        zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&name_len.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(name_bytes);
        zip_bytes.extend_from_slice(data);

        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = zip_bytes.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    zip_bytes.extend_from_slice(&central_dir);

    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_rehydrates_persisted_state_after_unmount_and_dir_switch() {
    use crate::engine::NzbEngine;
    use nzbrush_core::config::Config;
    use nzbrush_core::state::StateStore;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let watch_dir_a = tmp.path().join("watch_mount_a");
    let watch_dir_b = tmp.path().join("watch_mount_b");
    let unmounted_backup = tmp.path().join("watch_mount_a_unmounted");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir_a).unwrap();
    std::fs::create_dir_all(&watch_dir_b).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    let download_dir = cfg.download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());
    let _wa_guard = RestoreDirModeOnDrop(watch_dir_a.clone());
    let _wb_guard = RestoreDirModeOnDrop(unmounted_backup.clone());

    let step_file = tmp.path().join("pre_script_step");
    let script_path = script_dir.join("unmount_test_pre.sh");
    // Call 1 (done.nzb): chmod watch_dir_a 0555 so claim file cannot be removed after ingest.
    // Call 2 (batch.zip -> a.nzb): succeed.
    // Call 3 (batch.zip -> b.nzb): chmod download_dir 0555 to force transient error on entry 1.
    // Call 4+ (remounted batch.zip -> b.nzb): succeed.
    let script_body = format!(
        "#!/bin/sh\n\
         n=0\n\
         if [ -f \"{step}\" ]; then n=$(cat \"{step}\"); fi\n\
         n=$((n + 1))\n\
         echo \"$n\" > \"{step}\"\n\
         if [ \"$n\" -eq 1 ]; then\n\
           chmod 0555 \"{wa}\"\n\
         elif [ \"$n\" -eq 3 ]; then\n\
           chmod 0555 \"{dl}\"\n\
         fi\n\
         echo 1\n",
        step = step_file.display(),
        wa = watch_dir_a.display(),
        dl = download_dir.display(),
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    cfg.watch_dir = Some(watch_dir_a.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("unmount_test_pre.sh".into());

    let engine = NzbEngine::new(cfg).unwrap();
    let store = StateStore::open(engine.state_db_path()).unwrap();

    // Phase 1: ingest done.nzb with watch_dir_a turning read-only mid-ingest so a cleanup-only
    // `.nzbrush_claim_*_done.nzb` file and `"ingested"` SQLite row persist.
    let done_nzb = watch_dir_a.join("done.nzb");
    std::fs::write(&done_nzb, make_watch_test_nzb("AlreadyDone", "done-seg-1")).unwrap();
    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![done_nzb.clone()]);
    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2={scan2:?}");
    assert!(scan2.removed_files.is_empty(), "scan2={scan2:?}");

    let claim_after_done: PathBuf = std::fs::read_dir(&watch_dir_a)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".nzbrush_claim_") && n.ends_with("_done.nzb"))
        })
        .expect("cleanup-only ingested claim file must remain on disk");

    // Phase 2: place batch.zip into watch_dir_a while keeping watch_dir_a read-only during scan
    // so claim_after_done remains in cleanup-only state and batch.zip records partial progress.
    std::fs::set_permissions(&watch_dir_a, std::fs::Permissions::from_mode(0o755)).unwrap();
    let nzb_a = make_watch_test_nzb("UnmountAlpha", "unmount-seg-a");
    let nzb_b = make_watch_test_nzb("UnmountBeta", "unmount-seg-b");
    let batch_zip = watch_dir_a.join("batch.zip");
    std::fs::write(
        &batch_zip,
        build_watch_test_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
    )
    .unwrap();
    std::fs::set_permissions(&watch_dir_a, std::fs::Permissions::from_mode(0o555)).unwrap();

    let scan3 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);
    let scan4 = engine.scan_watch_dir(true).await.unwrap();
    std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&watch_dir_a, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4={scan4:?}");
    assert_eq!(scan4.failed_files.len(), 1, "scan4={scan4:?}");
    assert!(batch_zip.exists());
    assert!(claim_after_done.exists());

    let persisted_before = store.list_watch_file_states().unwrap();
    assert_eq!(
        persisted_before.len(),
        2,
        "expected partial + ingested rows before unmount: {persisted_before:?}"
    );
    assert!(persisted_before
        .iter()
        .any(|r| r.path == batch_zip.to_string_lossy()
            && r.status == "partial"
            && r.completed_indices == vec![0]
            && r.had_enqueued));
    assert!(persisted_before
        .iter()
        .any(|r| r.path == claim_after_done.to_string_lossy() && r.status == "ingested"));

    // Phase 3: simulate NAS unmount (watch_dir_a disappears) and scan while unmounted.
    std::fs::rename(&watch_dir_a, &unmounted_backup).unwrap();
    assert!(!watch_dir_a.exists());
    let scan_unmounted = engine.scan_watch_dir(true).await.unwrap();
    assert!(scan_unmounted.enqueued_jobs.is_empty());
    assert!(scan_unmounted.failed_files.is_empty());
    assert_eq!(
        store.list_watch_file_states().unwrap().len(),
        2,
        "SQLite watch_file_state rows must survive temporary watch_dir unmount"
    );

    // Phase 4: switching config watch_dir to another directory must NOT prune watch_dir_a's
    // persisted rows or leak stale entries into watch_dir_b.
    engine.update_config(|c| c.watch_dir = Some(watch_dir_b.clone()));
    let scan_other_dir = engine.scan_watch_dir(true).await.unwrap();
    assert!(scan_other_dir.enqueued_jobs.is_empty());
    assert!(scan_other_dir.failed_files.is_empty());
    assert_eq!(
        store.list_watch_file_states().unwrap().len(),
        2,
        "scanning watch_dir_b must not prune watch_dir_a's persisted rows"
    );
    engine.update_config(|c| c.watch_dir = Some(watch_dir_a.clone()));

    // Phase 5: simulate NAS remount (same container + cleanup-only claim reappear).
    std::fs::rename(&unmounted_backup, &watch_dir_a).unwrap();
    let scan_remount1 = engine.scan_watch_dir(true).await.unwrap();
    assert!(
        scan_remount1.enqueued_jobs.is_empty(),
        "cleanup-only claim must not re-import after remount: {scan_remount1:?}"
    );
    assert!(
        !claim_after_done.exists(),
        "cleanup-only ingested claim must be deleted after remount"
    );
    assert!(!done_nzb.exists(), "cleanup-only claim must not be restored");
    assert_eq!(scan_remount1.skipped_in_progress, vec![batch_zip.clone()]);

    let scan_remount2 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(
        scan_remount2.enqueued_jobs.len(),
        1,
        "remount must preserve partial progress and enqueue only b.nzb: {scan_remount2:?}"
    );
    assert!(scan_remount2.failed_files.is_empty(), "{scan_remount2:?}");
    assert_eq!(scan_remount2.removed_files, vec![batch_zip.clone()]);
    assert!(!batch_zip.exists());

    let mut names: Vec<String> = engine
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "AlreadyDone".to_string(),
            "UnmountAlpha".to_string(),
            "UnmountBeta".to_string(),
        ],
        "neither AlreadyDone nor UnmountAlpha may be duplicated after unmount/remount"
    );
    assert!(
        store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state must be empty after remount recovery completes"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_scan_serializes_concurrent_scans_preserving_partial_progress() {
    use crate::engine::NzbEngine;
    use nzbrush_core::config::Config;
    use nzbrush_core::state::StateStore;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::sync::Barrier;

    let tmp = tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_concurrent");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    let download_dir = cfg.download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());

    let step_file = tmp.path().join("conc_step");
    let script_path = script_dir.join("conc_pre.sh");
    // Call 1 (a.nzb): succeed.
    // Call 2 (b.nzb): chmod download_dir 0555 to create partial progress in SQLite.
    // Call 3 (b.nzb during concurrent scans): brief sleep while holding watch_scan_lock.
    let script_body = format!(
        "#!/bin/sh\n\
         n=0\n\
         if [ -f \"{step}\" ]; then n=$(cat \"{step}\"); fi\n\
         n=$((n + 1))\n\
         echo \"$n\" > \"{step}\"\n\
         if [ \"$n\" -eq 2 ]; then\n\
           chmod 0555 \"{dl}\"\n\
         elif [ \"$n\" -eq 3 ]; then\n\
           sleep 0.05\n\
         fi\n\
         echo 1\n",
        step = step_file.display(),
        dl = download_dir.display(),
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("conc_pre.sh".into());

    let engine = Arc::new(NzbEngine::new(cfg).unwrap());
    let store = StateStore::open(engine.state_db_path()).unwrap();

    let nzb_a = make_watch_test_nzb("ConcAlpha", "conc-seg-a");
    let nzb_b = make_watch_test_nzb("ConcBeta", "conc-seg-b");
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(
        &batch_zip,
        build_watch_test_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
    )
    .unwrap();

    // Establish partial progress (entry 0 completed, entry 1 transiently failed).
    let setup_scan = engine.scan_watch_dir(false).await.unwrap();
    std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(setup_scan.enqueued_jobs.len(), 1, "setup={setup_scan:?}");
    assert_eq!(setup_scan.failed_files.len(), 1, "setup={setup_scan:?}");
    assert!(batch_zip.exists());

    // Launch two concurrent scans against the same partially-ingested container.
    let barrier = Arc::new(Barrier::new(2));
    let e1 = Arc::clone(&engine);
    let b1 = Arc::clone(&barrier);
    let t1 = tokio::spawn(async move {
        b1.wait().await;
        e1.scan_watch_dir(false).await.unwrap()
    });
    let e2 = Arc::clone(&engine);
    let b2 = Arc::clone(&barrier);
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        e2.scan_watch_dir(false).await.unwrap()
    });
    let (r1, r2) = tokio::join!(t1, t2);
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();

    let total_enqueued = r1.enqueued_jobs.len() + r2.enqueued_jobs.len();
    assert_eq!(
        total_enqueued, 1,
        "serialized concurrent scans must enqueue only b.nzb once: r1={r1:?} r2={r2:?}"
    );
    assert!(r1.failed_files.is_empty() && r2.failed_files.is_empty());
    assert!(!batch_zip.exists());

    let mut names: Vec<String> = engine
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["ConcAlpha".to_string(), "ConcBeta".to_string()],
        "each container entry must be enqueued at most once under concurrent scans"
    );
    assert!(store.list_watch_file_states().unwrap().is_empty());
}

#[test]
fn watch_restore_claim_if_unoccupied_and_atomic_noreplace_helper() {
    let dir = tempdir().unwrap();

    // Direct test of the OS atomic non-overwriting rename helper (renamex_np / renameat2).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let src_free = dir.path().join("atomic_src_free.nzb");
        let dst_free = dir.path().join("atomic_dst_free.nzb");
        std::fs::write(&src_free, b"claimed-payload").unwrap();

        let moved = try_atomic_rename_noreplace(&src_free, &dst_free).unwrap();
        assert!(moved, "expected Ok(true) when dst does not exist");
        assert!(!src_free.exists());
        assert_eq!(std::fs::read(&dst_free).unwrap(), b"claimed-payload");

        let src_busy = dir.path().join("atomic_src_busy.nzb");
        let dst_busy = dir.path().join("atomic_dst_busy.nzb");
        std::fs::write(&src_busy, b"older-claim").unwrap();
        std::fs::write(&dst_busy, b"newer-external-file").unwrap();

        let moved_busy = try_atomic_rename_noreplace(&src_busy, &dst_busy).unwrap();
        assert!(!moved_busy, "expected Ok(false) when dst already exists");
        assert_eq!(
            std::fs::read(&dst_busy).unwrap(),
            b"newer-external-file",
            "existing dst must remain intact"
        );
        assert_eq!(
            std::fs::read(&src_busy).unwrap(),
            b"older-claim",
            "src must remain untouched when dst exists"
        );
    }

    // End-to-end test of restore_claim_if_unoccupied.
    let claim_free = dir.path().join(".nzbrush_claim_free.nzb");
    let orig_free = dir.path().join("orig_free.nzb");
    std::fs::write(&claim_free, b"restored-body").unwrap();
    assert!(WatchScanner::restore_claim_if_unoccupied(
        &claim_free,
        &orig_free
    ));
    assert!(!claim_free.exists());
    assert_eq!(std::fs::read(&orig_free).unwrap(), b"restored-body");

    let claim_busy = dir.path().join(".nzbrush_claim_busy.nzb");
    let orig_busy = dir.path().join("orig_busy.nzb");
    std::fs::write(&claim_busy, b"stale-claim-body").unwrap();
    std::fs::write(&orig_busy, b"fresh-replacement").unwrap();
    assert!(!WatchScanner::restore_claim_if_unoccupied(
        &claim_busy,
        &orig_busy
    ));
    assert_eq!(std::fs::read(&orig_busy).unwrap(), b"fresh-replacement");
    assert_eq!(std::fs::read(&claim_busy).unwrap(), b"stale-claim-body");

    // Error classification: only unsupported/invalid-arg errors allow last-resort fallback.
    assert!(is_unsupported_rename_noreplace_err(&std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "enotsup"
    )));
    assert!(is_unsupported_rename_noreplace_err(&std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "einval"
    )));
    assert!(!is_unsupported_rename_noreplace_err(&std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "eexist"
    )));
    assert!(!is_unsupported_rename_noreplace_err(&std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "eacces"
    )));
    assert!(!is_unsupported_rename_noreplace_err(&std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "enoent"
    )));
}

#[cfg(unix)]
#[tokio::test]
async fn watch_scan_preserves_persisted_state_when_mountpoint_dir_becomes_empty_and_remounts() {
    use crate::engine::NzbEngine;
    use nzbrush_core::config::Config;
    use nzbrush_core::state::StateStore;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_mountpoint");
    let unmounted_staging = tmp.path().join("unmounted_staging");
    let script_dir = tmp.path().join("scripts");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&unmounted_staging).unwrap();
    std::fs::create_dir_all(&script_dir).unwrap();

    let mut cfg = Config::with_base_dir(&data_dir);
    let download_dir = cfg.download_dir.clone();
    std::fs::create_dir_all(&download_dir).unwrap();
    let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());
    let _wd_guard = RestoreDirModeOnDrop(watch_dir.clone());

    let step_file = tmp.path().join("empty_mount_step");
    let script_path = script_dir.join("empty_mount_pre.sh");
    let script_body = format!(
        "#!/bin/sh\n\
         n=0\n\
         if [ -f \"{step}\" ]; then n=$(cat \"{step}\"); fi\n\
         n=$((n + 1))\n\
         echo \"$n\" > \"{step}\"\n\
         if [ \"$n\" -eq 1 ]; then\n\
           chmod 0555 \"{wd}\"\n\
         elif [ \"$n\" -eq 3 ]; then\n\
           chmod 0555 \"{dl}\"\n\
         fi\n\
         echo 1\n",
        step = step_file.display(),
        wd = watch_dir.display(),
        dl = download_dir.display(),
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    cfg.watch_dir = Some(watch_dir.clone());
    cfg.script_dir = Some(script_dir);
    cfg.pre_script = Some("empty_mount_pre.sh".into());

    let engine = NzbEngine::new(cfg).unwrap();
    let store = StateStore::open(engine.state_db_path()).unwrap();

    // Phase 1: ingest done.nzb while watch_dir turns 0555 -> cleanup-only claim + "ingested" row.
    let done_nzb = watch_dir.join("done.nzb");
    std::fs::write(&done_nzb, make_watch_test_nzb("AlreadyDone", "empty-done-1")).unwrap();
    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan1.skipped_in_progress, vec![done_nzb.clone()]);
    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2={scan2:?}");
    assert!(scan2.removed_files.is_empty(), "scan2={scan2:?}");

    let claim_after_done: PathBuf = std::fs::read_dir(&watch_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".nzbrush_claim_") && n.ends_with("_done.nzb"))
        })
        .expect("cleanup-only ingested claim must remain on disk");
    let claim_name = claim_after_done.file_name().unwrap().to_os_string();

    // Phase 2: add batch.zip and hit transient failure on entry 1 -> "partial" row persists.
    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let nzb_a = make_watch_test_nzb("EmptyMountAlpha", "empty-seg-a");
    let nzb_b = make_watch_test_nzb("EmptyMountBeta", "empty-seg-b");
    let batch_zip = watch_dir.join("batch.zip");
    std::fs::write(
        &batch_zip,
        build_watch_test_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
    )
    .unwrap();
    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let scan3 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);
    let scan4 = engine.scan_watch_dir(true).await.unwrap();
    std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4={scan4:?}");
    assert_eq!(scan4.failed_files.len(), 1, "scan4={scan4:?}");

    let persisted_before = store.list_watch_file_states().unwrap();
    assert_eq!(persisted_before.len(), 2, "before={persisted_before:?}");

    // Phase 3: simulate NFS/SMB/Docker unmount where watch_dir STILL EXISTS as an empty dir.
    let staged_zip = unmounted_staging.join("batch.zip");
    let staged_claim = unmounted_staging.join(&claim_name);
    std::fs::rename(&batch_zip, &staged_zip).unwrap();
    std::fs::rename(&claim_after_done, &staged_claim).unwrap();
    assert!(watch_dir.is_dir());
    assert!(std::fs::read_dir(&watch_dir).unwrap().next().is_none());

    // Direct unit verification covering empty dir, .DS_Store-only, NOT_MOUNTED cold start,
    // mount-boundary transitions, SQLite hydration error recovery, and unpersisted orphan claims.
    let direct = WatchScanner::new();
    for (label, setup_file) in [
        ("empty", None),
        (".DS_Store", Some(".DS_Store")),
        ("NOT_MOUNTED cold-start", Some("NOT_MOUNTED")),
    ] {
        if let Some(name) = setup_file {
            std::fs::write(watch_dir.join(name), b"sentinel").unwrap();
        }
        direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
        let (r, s) = direct.discover_candidates(&watch_dir, true).unwrap();
        assert!(r.is_empty() && s.is_empty(), "{label}");
        assert!(direct.take_pruned_paths().is_empty(), "{label} must not prune");
        if let Some(name) = setup_file {
            std::fs::remove_file(watch_dir.join(name)).unwrap();
        }
    }

    // Mount-boundary (mount_root) tests exercising the real `find_mount_root_with` and
    // `is_mountpoint_with` traversal across direct mountpoints, subdirectories under a mount,
    // nested mounts (including dev swaps and outer-only remounts), failed hydration recovery,
    // symlinks, and single-segment relative paths:
    let root_dev = 100u64;
    let mounted_dev = 200u64;
    let remounted_dev = 300u64;
    let canon_watch = std::fs::canonicalize(&watch_dir).unwrap();
    let set_direct_devs = |scanner: &WatchScanner, watch_d: u64, parent_d: u64| {
        let cw = canon_watch.clone();
        *scanner.path_dev_override.lock() = Some(std::sync::Arc::new(move |p: &Path| {
            if p == cw {
                Some(watch_d)
            } else {
                Some(parent_d)
            }
        }));
    };

    // 1) Direct mountpoint: hydrate while mounted (`dev=200 != parent=100` -> mount_root=canon_watch).
    set_direct_devs(&direct, mounted_dev, root_dev);
    direct.reset_and_hydrate(Vec::new());
    direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
    assert_eq!(
        direct.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
        Some(canon_watch.clone())
    );

    // Unmount back onto parent filesystem (`dev=100 == parent=100`):
    let not_mounted = watch_dir.join("NOT_MOUNTED");
    std::fs::write(&not_mounted, b"unmounted").unwrap();
    set_direct_devs(&direct, root_dev, root_dev);
    // SQLite error on unmount must defer scan without overwriting baseline, deduplicating warns.
    for _ in 0..2 {
        direct.ensure_hydrated(&watch_dir, || {
            Err(nzbrush_core::error::NzbError::Database("busy".into()))
        });
        assert!(*direct.hydrate_error_warned.lock());
        assert!(direct.discover_candidates(&watch_dir, false).unwrap().0.is_empty());
        assert_eq!(direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(mounted_dev));
    }
    for tick in 1..=2 {
        let mut loads = 0usize;
        direct.ensure_hydrated(&watch_dir, || {
            loads += 1;
            Ok(persisted_before.clone())
        });
        assert_eq!(loads, 1, "tick {tick}: must reload after failed/unmounted tick");
        assert!(!*direct.hydrate_error_warned.lock());
        let (r, s) = direct.discover_candidates(&watch_dir, true).unwrap();
        assert!(r.is_empty() && s.is_empty());
        assert!(direct.take_pruned_paths().is_empty(), "tick {tick}: NOT_MOUNTED must not prune");
        assert_eq!(
            direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
            Some(mounted_dev),
            "tick {tick}: mounted st_dev baseline must stay intact while unmounted"
        );
        assert_eq!(
            direct.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
            Some(canon_watch.clone()),
            "tick {tick}: mount_root baseline must stay intact while unmounted"
        );
    }
    // Stray .nzb AND same-named durable collision written into bare unmounted mountpoint:
    let stray_nzb = watch_dir.join("stray_local.nzb");
    let colliding_stray = batch_zip.clone();
    std::fs::write(&stray_nzb, b"<nzb/>").unwrap();
    std::fs::write(&colliding_stray, b"stray-same-name").unwrap();
    for tick in 1..=2 {
        direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
        let (r_stray, s_stray) = direct.discover_candidates(&watch_dir, false).unwrap();
        assert!(
            r_stray.is_empty() && s_stray.is_empty(),
            "tick {tick}: stray or same-named file on unmounted mountpoint must not bypass guard"
        );
        assert!(direct.take_pruned_paths().is_empty());
        assert_eq!(direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(mounted_dev));
        assert_eq!(
            direct.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
            Some(canon_watch.clone())
        );
    }
    std::fs::remove_file(&stray_nzb).unwrap();
    std::fs::remove_file(&colliding_stray).unwrap();
    std::fs::remove_file(&not_mounted).unwrap();

    // Remounted onto a NEW filesystem (`dev=300 != parent=100`) where old files were deleted and
    // fresh_after_remount.nzb appears -> ingests immediately, updates dev, and prunes stale rows!
    set_direct_devs(&direct, remounted_dev, root_dev);
    let new_nzb = watch_dir.join("fresh_after_remount.nzb");
    std::fs::write(&new_nzb, b"<nzb/>").unwrap();
    direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
    let (r_remount, _) = direct.discover_candidates(&watch_dir, false).unwrap();
    assert_eq!(r_remount.len(), 1, "remount with new.nzb must ingest immediately");
    assert_eq!(direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(remounted_dev));
    assert_eq!(direct.take_pruned_paths().len(), 2);
    std::fs::remove_file(&new_nzb).unwrap();
    *direct.path_dev_override.lock() = None;

    // 2) Subdirectory under a mount (`/nas/usenet/watch`, mount_root=`/nas`) exercising real
    //    multi-level ancestor walk: unmount to root (with stray + same-name file) -> protected;
    //    remount `/nas` onto new dev 300 -> ingests immediately!
    let nas_root = tmp.path().join("nas_mount");
    let nas_usenet = nas_root.join("usenet");
    let nas_watch = nas_usenet.join("watch");
    std::fs::create_dir_all(&nas_watch).unwrap();
    let canon_nas_root = std::fs::canonicalize(&nas_root).unwrap();
    let canon_nas_usenet = std::fs::canonicalize(&nas_usenet).unwrap();
    let canon_nas_watch = std::fs::canonicalize(&nas_watch).unwrap();
    let nas_durable_path = nas_watch.join("already_done.nzb");
    let nas_persisted = vec![WatchFileStateRecord {
        path: nas_durable_path.to_string_lossy().into_owned(),
        status: "ingested".into(),
        file_len: 10,
        mtime_sec: Some(1_700_000_000),
        mtime_nsec: Some(0),
        completed_indices: Vec::new(),
        had_enqueued: false,
    }];
    let subdir_scanner = WatchScanner::new();
    let set_nas_devs = |scanner: &WatchScanner, nas_d: u64, root_d: u64| {
        let nr = canon_nas_root.clone();
        let nu = canon_nas_usenet.clone();
        let nw = canon_nas_watch.clone();
        *scanner.path_dev_override.lock() = Some(std::sync::Arc::new(move |p: &Path| {
            if p == nw || p == nu || p == nr {
                Some(nas_d)
            } else {
                Some(root_d)
            }
        }));
    };
    set_nas_devs(&subdir_scanner, 200, 100);
    subdir_scanner.ensure_hydrated(&nas_watch, || Ok(nas_persisted.clone()));
    assert_eq!(
        subdir_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
        Some(canon_nas_root.clone()),
        "multi-level walk must find `/nas` mount root, not direct parent `/nas/usenet`"
    );
    // Unmount `/nas` to root (100) with BOTH ordinary stray and same-name colliding stray:
    std::fs::write(nas_watch.join("stray.nzb"), b"<nzb/>").unwrap();
    std::fs::write(&nas_durable_path, b"<nzb/>").unwrap();
    set_nas_devs(&subdir_scanner, 100, 100);
    subdir_scanner.ensure_hydrated(&nas_watch, || Ok(nas_persisted.clone()));
    assert!(
        subdir_scanner.discover_candidates(&nas_watch, false).unwrap().0.is_empty(),
        "unmounted subdirectory layout with ordinary + same-name stray must be protected"
    );
    assert!(subdir_scanner.take_pruned_paths().is_empty());
    assert_eq!(subdir_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(200));
    std::fs::remove_file(&nas_durable_path).unwrap();
    // Remount `/nas` to new dev 300 -> must ingest `stray.nzb` and prune old record!
    set_nas_devs(&subdir_scanner, 300, 100);
    subdir_scanner.ensure_hydrated(&nas_watch, || Ok(nas_persisted.clone()));
    let (r_subdir, _) = subdir_scanner.discover_candidates(&nas_watch, false).unwrap();
    assert_eq!(r_subdir.len(), 1, "remounted subdirectory layout must ingest new file");
    assert_eq!(subdir_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(300));
    assert_eq!(subdir_scanner.take_pruned_paths().len(), 1);

    // 3) Nested mount (`/outer/inner/watch`, outer=236, inner=238, root=100):
    //    - inner unmounted (236) -> protected
    //    - inner + outer unmounted (100) -> protected
    //    - inner stays unmounted while outer remounts with new dev 237 -> STILL protected!
    //    - both remount & SWAP dev numbers (outer 236->238, inner 238->236) -> ALLOWED!
    let outer_dir = tmp.path().join("outer_mnt");
    let inner_dir = outer_dir.join("inner_mnt");
    let nested_watch = inner_dir.join("watch");
    std::fs::create_dir_all(&nested_watch).unwrap();
    let canon_outer = std::fs::canonicalize(&outer_dir).unwrap();
    let canon_inner = std::fs::canonicalize(&inner_dir).unwrap();
    let canon_nested = std::fs::canonicalize(&nested_watch).unwrap();
    let nested_persisted = vec![WatchFileStateRecord {
        path: nested_watch.join("nested_done.nzb").to_string_lossy().into_owned(),
        status: "ingested".into(),
        file_len: 10,
        mtime_sec: Some(1_700_000_000),
        mtime_nsec: Some(0),
        completed_indices: Vec::new(),
        had_enqueued: false,
    }];
    let nested_scanner = WatchScanner::new();
    let set_nested_devs = |scanner: &WatchScanner, inner_d: u64, outer_d: u64, root_d: u64| {
        let co = canon_outer.clone();
        let ci = canon_inner.clone();
        let cn = canon_nested.clone();
        *scanner.path_dev_override.lock() = Some(std::sync::Arc::new(move |p: &Path| {
            if p == cn || p == ci {
                Some(inner_d)
            } else if p == co {
                Some(outer_d)
            } else {
                Some(root_d)
            }
        }));
    };
    set_nested_devs(&nested_scanner, 238, 236, 100);
    nested_scanner.ensure_hydrated(&nested_watch, || Ok(nested_persisted.clone()));
    assert_eq!(
        nested_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
        Some(canon_inner.clone())
    );
    std::fs::write(nested_watch.join("nested_new.nzb"), b"<nzb/>").unwrap();
    for (label, inner_d, outer_d) in [
        ("inner unmounted to outer", 236, 236),
        ("inner and outer unmounted to root", 100, 100),
        ("inner unmounted while outer remounted to new dev 237", 237, 237),
    ] {
        set_nested_devs(&nested_scanner, inner_d, outer_d, 100);
        nested_scanner.ensure_hydrated(&nested_watch, || Ok(nested_persisted.clone()));
        assert!(
            nested_scanner.discover_candidates(&nested_watch, false).unwrap().0.is_empty(),
            "{label}: must protect persisted rows"
        );
        assert!(nested_scanner.take_pruned_paths().is_empty(), "{label}");
        assert_eq!(nested_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(238));
        assert_eq!(
            nested_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
            Some(canon_inner.clone()),
            "{label}: mount_root baseline must stay intact"
        );
    }
    // Both remount AND swap dev numbers (outer 236->238, inner 238->236) -> must ingest!
    set_nested_devs(&nested_scanner, 236, 238, 100);
    nested_scanner.ensure_hydrated(&nested_watch, || Ok(nested_persisted.clone()));
    let (r_swapped, _) = nested_scanner.discover_candidates(&nested_watch, false).unwrap();
    assert_eq!(
        r_swapped.len(),
        1,
        "nested mount with swapped outer/inner st_dev must NOT stall"
    );
    assert_eq!(nested_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev), Some(236));
    assert_eq!(nested_scanner.take_pruned_paths().len(), 1);

    // 4) Deeper mount boundary (`/nas` unmounted, new volume mounted at `/nas/usenet` with dev 300)
    //    and symlink retargeting (`watch_link` changed from unmounted `nasA/watch` to mounted
    //    `nasB/watch` with dev 300) must refresh baseline and ingest immediately; retargeting to
    //    an unmounted root-FS dir must stay protected.
    let deeper_scanner = WatchScanner::new();
    set_nas_devs(&deeper_scanner, 200, 100);
    deeper_scanner.ensure_hydrated(&nas_watch, || Ok(nas_persisted.clone()));
    assert_eq!(
        deeper_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
        Some(canon_nas_root.clone())
    );
    {
        let nu = canon_nas_usenet.clone();
        let nw = canon_nas_watch.clone();
        *deeper_scanner.path_dev_override.lock() = Some(std::sync::Arc::new(move |p: &Path| {
            if p == nw || p == nu {
                Some(300)
            } else {
                Some(100)
            }
        }));
    }
    deeper_scanner.ensure_hydrated(&nas_watch, || Ok(nas_persisted.clone()));
    let (r_deeper, _) = deeper_scanner.discover_candidates(&nas_watch, false).unwrap();
    assert_eq!(
        r_deeper.len(),
        1,
        "moving mount boundary deeper (/nas -> /nas/usenet) must refresh baseline and ingest"
    );
    assert_eq!(
        deeper_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
        Some(canon_nas_usenet.clone())
    );
    assert_eq!(deeper_scanner.take_pruned_paths().len(), 1);

    #[cfg(unix)]
    {
        let nas_b_root = tmp.path().join("nas_b_mount");
        let nas_b_watch = nas_b_root.join("watch");
        std::fs::create_dir_all(&nas_b_watch).unwrap();
        std::fs::write(nas_b_watch.join("nas_b_new.nzb"), b"<nzb/>").unwrap();
        let canon_nas_b_root = std::fs::canonicalize(&nas_b_root).unwrap();
        let canon_nas_b_watch = std::fs::canonicalize(&nas_b_watch).unwrap();

        let retarget_holder = tmp.path().join("retarget_holder");
        std::fs::create_dir_all(&retarget_holder).unwrap();
        let retarget_link = retarget_holder.join("watch_link");
        std::os::unix::fs::symlink(&nas_watch, &retarget_link).unwrap();
        let link_persisted = vec![WatchFileStateRecord {
            path: retarget_link.join("old_a.nzb").to_string_lossy().into_owned(),
            status: "ingested".into(),
            file_len: 10,
            mtime_sec: Some(1_700_000_000),
            mtime_nsec: Some(0),
            completed_indices: Vec::new(),
            had_enqueued: false,
        }];
        let retarget_scanner = WatchScanner::new();
        set_nas_devs(&retarget_scanner, 200, 100);
        retarget_scanner.ensure_hydrated(&retarget_link, || Ok(link_persisted.clone()));
        assert_eq!(
            retarget_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
            Some(canon_nas_root.clone())
        );

        // Retarget symlink from unmounted nasA (dev=100) to mounted nasB (dev=300): must ingest!
        std::fs::remove_file(&retarget_link).unwrap();
        std::os::unix::fs::symlink(&nas_b_watch, &retarget_link).unwrap();
        {
            let nb_r = canon_nas_b_root.clone();
            let nb_w = canon_nas_b_watch.clone();
            *retarget_scanner.path_dev_override.lock() =
                Some(std::sync::Arc::new(move |p: &Path| {
                    if p == nb_w || p == nb_r {
                        Some(300)
                    } else {
                        Some(100)
                    }
                }));
        }
        retarget_scanner.ensure_hydrated(&retarget_link, || Ok(link_persisted.clone()));
        let (r_retarget, _) = retarget_scanner.discover_candidates(&retarget_link, false).unwrap();
        assert_eq!(
            r_retarget.len(),
            1,
            "symlink retargeted to a mounted volume must refresh baseline and ingest"
        );
        assert_eq!(
            retarget_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.mount_root.clone()),
            Some(canon_nas_b_root.clone())
        );
        assert_eq!(retarget_scanner.take_pruned_paths().len(), 1);

        // Retargeting to an unmounted root-FS directory while the previous mount is actually
        // unmounted (`!is_mountpoint_active(nasB)` && `cur_mount_root == None`) stays protected!
        let unmounted_b_dir = tmp.path().join("unmounted_b");
        std::fs::create_dir_all(&unmounted_b_dir).unwrap();
        std::fs::write(unmounted_b_dir.join("stray.nzb"), b"<nzb/>").unwrap();
        std::fs::remove_file(&retarget_link).unwrap();
        std::os::unix::fs::symlink(&unmounted_b_dir, &retarget_link).unwrap();
        *retarget_scanner.path_dev_override.lock() =
            Some(std::sync::Arc::new(|_p: &Path| Some(100)));
        retarget_scanner.ensure_hydrated(&retarget_link, || Ok(link_persisted.clone()));
        assert!(
            retarget_scanner.discover_candidates(&retarget_link, false).unwrap().0.is_empty(),
            "symlink retargeted to root-FS dir after previous mount unmounted must stay protected"
        );
        assert!(retarget_scanner.take_pruned_paths().is_empty());

        // Conversely, intentionally retargeting the symlink to a local root-FS directory while
        // the previous volume (`nasB`) is STILL actively mounted (`is_mountpoint_active(nasB)`)
        // is NOT an unmount: refreshes baseline to `mount_root=None` and ingests immediately.
        {
            let nb_r = canon_nas_b_root.clone();
            let nb_w = canon_nas_b_watch.clone();
            *retarget_scanner.path_dev_override.lock() =
                Some(std::sync::Arc::new(move |p: &Path| {
                    if p == nb_w || p == nb_r {
                        Some(300)
                    } else {
                        Some(100)
                    }
                }));
        }
        retarget_scanner.ensure_hydrated(&retarget_link, || Ok(link_persisted.clone()));
        let (r_local_retarget, _) = retarget_scanner
            .discover_candidates(&retarget_link, false)
            .unwrap();
        assert_eq!(
            r_local_retarget.len(),
            1,
            "retargeting symlink to local root-FS dir while old volume stays mounted must ingest"
        );
        assert_eq!(
            retarget_scanner
                .hydrated_dir
                .lock()
                .as_ref()
                .map(|h| (h.dev, h.mount_root.clone())),
            Some((Some(100), None))
        );
        assert_eq!(retarget_scanner.take_pruned_paths().len(), 1);
    }

    // 5) Non-vacuous symlink & single-segment relative path canonicalization checks:
    //    Removing `std::fs::canonicalize` inside `find_mount_root_with` fails BOTH checks.
    #[cfg(unix)]
    {
        let link_holder = tmp.path().join("link_holder");
        std::fs::create_dir_all(&link_holder).unwrap();
        let sym_watch = link_holder.join("watch_link");
        std::os::unix::fs::symlink(&nas_watch, &sym_watch).unwrap();
        let canon_link_holder = std::fs::canonicalize(&link_holder).unwrap();
        let (sym_dev, sym_mount_root) = WatchScanner::find_mount_root_with(&sym_watch, |p| {
            if p == canon_nas_watch || p == canon_nas_usenet || p == canon_nas_root || p == sym_watch
            {
                Some(300)
            } else if p == link_holder || p == canon_link_holder {
                Some(999)
            } else {
                Some(100)
            }
        });
        assert_eq!(sym_dev, Some(300));
        assert_eq!(
            sym_mount_root,
            Some(canon_nas_root.clone()),
            "symlinked watch_dir must resolve canonical mount_root on target tree"
        );

        let rel = Path::new("src");
        assert!(rel.is_dir(), "expected crate-local `src` directory in test cwd");
        let canon_rel = std::fs::canonicalize(rel).unwrap();
        let (rel_dev, rel_mount_root) = WatchScanner::find_mount_root_with(rel, |p| {
            if p.as_os_str().is_empty() {
                None
            } else if p == canon_rel || p == rel {
                Some(200)
            } else {
                Some(100)
            }
        });
        assert_eq!(rel_dev, Some(200));
        assert_eq!(
            rel_mount_root,
            Some(canon_rel),
            "single-segment relative watch_dir must resolve canonical mount_root"
        );
    }

    // Unpersisted crash-orphan claim alone in dir with stale durable rows -> recovers!
    let orphan_scanner = WatchScanner::new();
    let orphan_claim = watch_dir.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_orphan.nzb");
    let orphan_orig = watch_dir.join("orphan.nzb");
    std::fs::write(&orphan_claim, b"<nzb/>").unwrap();
    orphan_scanner.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
    let (r_orphan, _) = orphan_scanner.discover_candidates(&watch_dir, true).unwrap();
    assert_eq!(r_orphan.len(), 1, "unpersisted orphan claim must recover on first scan");
    assert!(orphan_orig.exists() && !orphan_claim.exists());
    std::fs::remove_file(&orphan_orig).unwrap();

    // Engine scans while unmounted (empty dir) must preserve both SQLite rows across scans.
    for _ in 0..2 {
        let scan_empty = engine.scan_watch_dir(true).await.unwrap();
        assert!(scan_empty.enqueued_jobs.is_empty(), "{scan_empty:?}");
        assert!(scan_empty.failed_files.is_empty(), "{scan_empty:?}");
        assert!(scan_empty.skipped_in_progress.is_empty(), "{scan_empty:?}");
        let persisted_empty = store.list_watch_file_states().unwrap();
        assert_eq!(
            persisted_empty.len(),
            2,
            "SQLite watch_file_state rows must survive empty-dir unmount: {persisted_empty:?}"
        );
    }

    // Phase 4: simulate remount (files reappear in watch_dir).
    std::fs::rename(&staged_zip, &batch_zip).unwrap();
    std::fs::rename(&staged_claim, &claim_after_done).unwrap();

    let scan_remount1 = engine.scan_watch_dir(true).await.unwrap();
    assert!(
        scan_remount1.enqueued_jobs.is_empty(),
        "cleanup-only claim must not re-import after remount: {scan_remount1:?}"
    );
    assert!(
        !claim_after_done.exists(),
        "cleanup-only claim must be deleted after remount"
    );
    assert!(!done_nzb.exists(), "cleanup-only claim must not be restored");
    assert_eq!(scan_remount1.skipped_in_progress, vec![batch_zip.clone()]);

    let scan_remount2 = engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(
        scan_remount2.enqueued_jobs.len(),
        1,
        "remount must preserve partial progress and enqueue only b.nzb: {scan_remount2:?}"
    );
    assert!(scan_remount2.failed_files.is_empty(), "{scan_remount2:?}");
    assert_eq!(scan_remount2.removed_files, vec![batch_zip.clone()]);
    assert!(!batch_zip.exists());

    let mut names: Vec<String> = engine
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "AlreadyDone".to_string(),
            "EmptyMountAlpha".to_string(),
            "EmptyMountBeta".to_string(),
        ],
        "neither AlreadyDone nor EmptyMountAlpha may be duplicated after empty-dir unmount/remount"
    );
    assert!(
        store.list_watch_file_states().unwrap().is_empty(),
        "watch_file_state must be empty after remount recovery completes"
    );
}

#[test]
fn watch_scanner_cold_start_stray_temp_files_preserve_persisted_state() {
    // Temp/in-progress suffixes and dotfiles must never count as watchable/claim content.
    for excluded in [
        "stray.tmp",
        "incoming.nzb.part",
        "browser.crdownload",
        "client.downloading",
        "UPPER.NZB.PART",
        "UPPER.TMP",
        ".hidden.nzb",
        ".DS_Store",
        ".nzbrush_claim_short_a.nzb",
        ".nzbrush_claim_0123456789abcdef0123456789abcdef_a.tmp",
    ] {
        assert!(
            !WatchScanner::is_watchable_or_claim_filename(excluded),
            "{excluded} must not prove an active mounted watch directory"
        );
    }
    for included in [
        "show.nzb",
        "archive.ZIP",
        "item.nzb.gz",
        ".nzbrush_claim_0123456789abcdef0123456789abcdef_show.nzb",
    ] {
        assert!(
            WatchScanner::is_watchable_or_claim_filename(included),
            "{included} must count as watchable/claim content"
        );
    }

    let tmp = tempdir().unwrap();
    let watch_dir = tmp.path().join("watch_mount");
    let staging_dir = tmp.path().join("nas_backing");
    std::fs::create_dir_all(&watch_dir).unwrap();
    std::fs::create_dir_all(&staging_dir).unwrap();

    // Create real durable files across all three persisted statuses (ingested/partial/rejected)
    // and capture their exact (len, mtime) records before simulating an unmounted mountpoint.
    let done_nzb = watch_dir.join("done.nzb");
    let batch_zip = watch_dir.join("batch.zip");
    let bad_nzb = watch_dir.join("bad.nzb");
    std::fs::write(&done_nzb, b"<nzb>ingested</nzb>").unwrap();
    std::fs::write(&batch_zip, b"partial-zip-bytes").unwrap();
    std::fs::write(&bad_nzb, b"<nzb>rejected</nzb>").unwrap();

    let helper = WatchScanner::new();
    let persisted = vec![
        helper
            .persisted_record_for(&done_nzb, "ingested", None, &[], false)
            .unwrap(),
        helper
            .persisted_record_for(&batch_zip, "partial", None, &[0], true)
            .unwrap(),
        helper
            .persisted_record_for(&bad_nzb, "rejected", None, &[], false)
            .unwrap(),
    ];

    // Move durable files off the mountpoint so watch_dir is a bare unmounted directory.
    let staged_done = staging_dir.join("done.nzb");
    let staged_batch = staging_dir.join("batch.zip");
    let staged_bad = staging_dir.join("bad.nzb");
    std::fs::rename(&done_nzb, &staged_done).unwrap();
    std::fs::rename(&batch_zip, &staged_batch).unwrap();
    std::fs::rename(&bad_nzb, &staged_bad).unwrap();

    // Cold-start scanner (no prior in-memory mount_root baseline): stray temp files directly
    // in watch_dir or inside a category subdirectory must NOT prune persisted SQLite state.
    let scanner = WatchScanner::new();
    let movies_dir = watch_dir.join("movies");
    let temp_cases = [
        ("root .tmp", watch_dir.join("stray.tmp")),
        ("root .part", watch_dir.join("incoming.nzb.part")),
        ("root .crdownload", watch_dir.join("browser.crdownload")),
        ("root .downloading", watch_dir.join("client.downloading")),
        ("root uppercase .TMP", watch_dir.join("STRAY.TMP")),
        ("subdir .tmp", movies_dir.join("stray.tmp")),
        ("subdir .part", movies_dir.join("incoming.nzb.part")),
        ("subdir .crdownload", movies_dir.join("browser.crdownload")),
        ("subdir .downloading", movies_dir.join("client.downloading")),
    ];
    for (label, stray_path) in temp_cases {
        if let Some(parent) = stray_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&stray_path, b"in-flight-temp").unwrap();
        for tick in 1..=2 {
            scanner.ensure_hydrated(&watch_dir, || Ok(persisted.clone()));
            let (ready, in_progress) = scanner.discover_candidates(&watch_dir, false).unwrap();
            assert!(
                ready.is_empty() && in_progress.is_empty(),
                "{label} tick {tick}: expected empty discovery on bare unmounted mountpoint, got ready={ready:?} in_progress={in_progress:?}"
            );
            assert!(
                scanner.take_pruned_paths().is_empty(),
                "{label} tick {tick}: stray temp file must not prune persisted SQLite watch_file_state"
            );
        }
        std::fs::remove_file(&stray_path).unwrap();
    }
    std::fs::remove_dir(&movies_dir).unwrap();

    // Mount comes up (original durable files reappear with matching len+mtime alongside a new .nzb):
    // ingested/rejected rows stay suppressed, partial progress survives, and fresh.nzb ingests.
    std::fs::rename(&staged_done, &done_nzb).unwrap();
    std::fs::rename(&staged_batch, &batch_zip).unwrap();
    std::fs::rename(&staged_bad, &bad_nzb).unwrap();
    let fresh_nzb = watch_dir.join("fresh.nzb");
    std::fs::write(&fresh_nzb, b"<nzb>fresh</nzb>").unwrap();

    scanner.ensure_hydrated(&watch_dir, || Ok(persisted.clone()));
    let (ready, in_progress) = scanner.discover_candidates(&watch_dir, false).unwrap();
    let ready_paths: HashSet<PathBuf> = ready.iter().map(|c| c.path.clone()).collect();
    assert!(
        !ready_paths.contains(&done_nzb),
        "previously ingested durable file must not be re-enqueued after mount"
    );
    assert!(
        !ready_paths.contains(&bad_nzb),
        "previously rejected durable file must not be re-enqueued after mount"
    );
    assert!(
        ready_paths.contains(&fresh_nzb),
        "new .nzb must ingest normally once mount is active"
    );
    assert!(
        ready_paths.contains(&batch_zip),
        "partial container must remain eligible for retry after mount"
    );
    assert!(in_progress.is_empty());
    assert!(
        scanner.take_pruned_paths().is_empty(),
        "restored durable files with unchanged len+mtime must not be pruned"
    );
    let progress =
        scanner.get_partial_container_progress(&batch_zip, WatchScanner::file_meta_sig(&batch_zip));
    assert!(progress.completed_indices.contains(&0));
    assert!(progress.had_enqueued);

    // Second cold-start scenario: bare unmounted dir holds only a category-subdir `.tmp`, then
    // mount comes up with old durable files deleted and a real new `.nzb` present.
    let watch_dir_fresh = tmp.path().join("watch_mount_fresh_only");
    let fresh_movies = watch_dir_fresh.join("movies");
    std::fs::create_dir_all(&fresh_movies).unwrap();
    let vanished_done = watch_dir_fresh.join("old_done.nzb");
    let vanished_persisted = vec![WatchFileStateRecord {
        path: vanished_done.to_string_lossy().into_owned(),
        file_len: 16,
        mtime_sec: Some(1_700_000_000),
        mtime_nsec: Some(0),
        status: "ingested".into(),
        completed_indices: Vec::new(),
        had_enqueued: false,
    }];
    let cold_scanner = WatchScanner::new();
    let stray_sub_tmp = fresh_movies.join("stray.tmp");
    std::fs::write(&stray_sub_tmp, b"temp").unwrap();
    cold_scanner.ensure_hydrated(&watch_dir_fresh, || Ok(vanished_persisted.clone()));
    let (r0, ip0) = cold_scanner
        .discover_candidates(&watch_dir_fresh, false)
        .unwrap();
    assert!(r0.is_empty() && ip0.is_empty());
    assert!(cold_scanner.take_pruned_paths().is_empty());

    let arrived_nzb = watch_dir_fresh.join("arrived.nzb");
    std::fs::write(&arrived_nzb, b"<nzb>arrived</nzb>").unwrap();
    cold_scanner.ensure_hydrated(&watch_dir_fresh, || Ok(vanished_persisted));
    let (r1, ip1) = cold_scanner
        .discover_candidates(&watch_dir_fresh, false)
        .unwrap();
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].path, arrived_nzb);
    assert_eq!(ip1, vec![stray_sub_tmp]);
    assert_eq!(cold_scanner.take_pruned_paths(), vec![vanished_done]);
}

#[test]
fn watch_scanner_active_dir_temp_files_in_progress_and_rename_to_ready() {
    let tmp = tempdir().unwrap();
    let watch_dir = tmp.path().join("active_watch");
    std::fs::create_dir_all(&watch_dir).unwrap();

    // Case 1: Active mounted dir where a durable file IS present alongside `incoming.nzb.part`.
    let done_nzb = watch_dir.join("done.nzb");
    std::fs::write(&done_nzb, b"<nzb>already-done</nzb>").unwrap();
    let helper = WatchScanner::new();
    let done_rec = helper
        .persisted_record_for(&done_nzb, "ingested", None, &[], false)
        .unwrap();

    let incoming_part = watch_dir.join("incoming.nzb.part");
    let incoming_nzb = watch_dir.join("incoming.nzb");
    std::fs::write(&incoming_part, b"<nzb>downloading").unwrap();

    let scanner = WatchScanner::new();
    scanner.ensure_hydrated(&watch_dir, || Ok(vec![done_rec.clone()]));
    let (ready1, in_progress1) = scanner.discover_candidates(&watch_dir, true).unwrap();
    assert!(
        ready1.is_empty(),
        "ingested done.nzb and downloading .part must not be ready"
    );
    assert_eq!(
        in_progress1,
        vec![incoming_part.clone()],
        "active dir must still report incoming.nzb.part as in_progress"
    );
    assert!(
        scanner.take_pruned_paths().is_empty(),
        "done.nzb must remain tracked while present"
    );

    // Once download completes and renames to `incoming.nzb`, two-pass stability discovers it
    // while `done.nzb` stays suppressed and tracked.
    std::fs::rename(&incoming_part, &incoming_nzb).unwrap();
    let (ready2, in_progress2) = scanner.discover_candidates(&watch_dir, true).unwrap();
    assert!(ready2.is_empty());
    assert_eq!(in_progress2, vec![incoming_nzb.clone()]);
    assert!(scanner.take_pruned_paths().is_empty());

    let (ready3, in_progress3) = scanner.discover_candidates(&watch_dir, true).unwrap();
    assert_eq!(ready3.len(), 1);
    assert_eq!(ready3[0].path, incoming_nzb);
    assert!(in_progress3.is_empty());
    assert!(scanner.take_pruned_paths().is_empty());

    // Case 2: Dir where `done.nzb` was deleted while `incoming.nzb.part` is downloading;
    // renaming `incoming.nzb.part` -> `incoming.nzb` activates scanning, prunes `done.nzb`,
    // and ingests `incoming.nzb` cleanly.
    std::fs::remove_file(&done_nzb).unwrap();
    std::fs::remove_file(&incoming_nzb).unwrap();
    std::fs::write(&incoming_part, b"<nzb>second-download</nzb>").unwrap();

    let scanner2 = WatchScanner::new();
    scanner2.ensure_hydrated(&watch_dir, || Ok(vec![done_rec.clone()]));
    let (r_part, ip_part) = scanner2.discover_candidates(&watch_dir, true).unwrap();
    assert!(
        r_part.is_empty() && ip_part.is_empty(),
        "without done.nzb or any real watchable file, .part alone must preserve persisted state"
    );
    assert!(scanner2.take_pruned_paths().is_empty());

    std::fs::rename(&incoming_part, &incoming_nzb).unwrap();
    scanner2.ensure_hydrated(&watch_dir, || Ok(vec![done_rec]));
    let (r_pass1, ip_pass1) = scanner2.discover_candidates(&watch_dir, true).unwrap();
    assert!(r_pass1.is_empty());
    assert_eq!(ip_pass1, vec![incoming_nzb.clone()]);
    assert_eq!(
        scanner2.take_pruned_paths(),
        vec![done_nzb],
        "renamed incoming.nzb must trigger pruning of vanished done.nzb"
    );

    let (r_pass2, ip_pass2) = scanner2.discover_candidates(&watch_dir, true).unwrap();
    assert_eq!(r_pass2.len(), 1);
    assert_eq!(r_pass2[0].path, incoming_nzb);
    assert!(ip_pass2.is_empty());
    assert!(scanner2.take_pruned_paths().is_empty());
}
