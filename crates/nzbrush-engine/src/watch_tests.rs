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

    // Direct unit verification covering empty dir, .DS_Store-only, NOT_MOUNTED (both cold
    // start and st_dev change), remount with new.nzb after old files deleted (P2-1), SQLite
    // hydration error recovery (P3-1), and unpersisted crash-orphan claim recovery (P3-2).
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

    // st_dev change to parent FS with NOT_MOUNTED and stray local .nzb across repeated ticks +
    // failed load recovery (P3-1) + P2-1 remount on new st_dev != parent_dev:
    let root_dev = 100u64;
    let mounted_dev = 200u64;
    let remounted_dev = 300u64;
    let nested_dev = 400u64;
    let not_mounted = watch_dir.join("NOT_MOUNTED");
    std::fs::write(&not_mounted, b"unmounted").unwrap();
    *direct.hydrated_dir.lock() = Some(HydratedWatchDir {
        dir: watch_dir.clone(),
        dev: Some(mounted_dev),
        ancestor_devs: HashSet::from([root_dev]),
        loaded: true,
        failed: false,
    });
    // Simulate unmount back onto underlying root filesystem (cur_dev = root_dev ∈ ancestor_devs).
    *direct.dev_override.lock() = Some((Some(root_dev), HashSet::new()));
    // P3-1: SQLite error on st_dev change must defer scan without overwriting dev or re-ingesting,
    // and deduplicate consecutive error warnings.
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
    }
    // Stray .nzb AND same-named durable collision written into bare unmounted mountpoint
    // (cur_dev ∈ baseline.ancestor_devs): must STILL protect all mounted-side persisted rows!
    let stray_nzb = watch_dir.join("stray_local.nzb");
    let colliding_stray = batch_zip.clone();
    std::fs::write(&stray_nzb, b"<nzb/>").unwrap();
    std::fs::write(&colliding_stray, b"stray-same-name").unwrap();
    for tick in 1..=2 {
        direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
        let (r_stray, s_stray) = direct.discover_candidates(&watch_dir, false).unwrap();
        assert!(
            r_stray.is_empty() && s_stray.is_empty(),
            "tick {tick}: stray or same-named file on unmounted ancestor FS must not bypass guard"
        );
        assert!(
            direct.take_pruned_paths().is_empty(),
            "tick {tick}: stray or same-named file on unmounted ancestor FS must not prune mounted rows"
        );
        assert_eq!(
            direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
            Some(mounted_dev),
            "tick {tick}: mounted st_dev baseline must not be overwritten by ancestor FS"
        );
    }
    std::fs::remove_file(&stray_nzb).unwrap();
    std::fs::remove_file(&colliding_stray).unwrap();
    std::fs::remove_file(&not_mounted).unwrap();

    // P2-1: Remounted onto a NEW filesystem (remounted_dev ∉ ancestor_devs {root_dev}) where old
    // files were deleted and fresh_after_remount.nzb appears -> ingests immediately, updates dev,
    // and prunes stale records!
    *direct.dev_override.lock() = Some((Some(remounted_dev), HashSet::from([root_dev])));
    let new_nzb = watch_dir.join("fresh_after_remount.nzb");
    std::fs::write(&new_nzb, b"<nzb/>").unwrap();
    direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
    let (r_remount, _) = direct.discover_candidates(&watch_dir, false).unwrap();
    assert_eq!(r_remount.len(), 1, "remount with new.nzb must ingest immediately");
    assert_eq!(
        direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
        Some(remounted_dev)
    );
    let pruned_after_remount = direct.take_pruned_paths();
    assert_eq!(
        pruned_after_remount.len(),
        2,
        "stale records from deleted files must be pruned after remount: {pruned_after_remount:?}"
    );

    // P2-A (Subdirectory under a mount & nested mounts):
    // 1) Subdirectory `/mnt/nas/watch` (dev=200, ancestors={100}) unmounted to bare host dir
    //    (dev=100, ancestors={}) with stray/same-name file -> PROTECTED (pruned=0, ready=0)!
    // 2) Same subdirectory remounted onto new volume (dev=300, ancestors={100}) with new.nzb ->
    //    ALLOWED (ready=1, pruned=2, dev=300)!
    // 3) Nested mount `/mnt/nas/nested/watch` (dev=400, ancestors={200, 100}) unmounted to outer
    //    mount (200) or root (100) with stray file -> PROTECTED in BOTH cases!
    let subdir_scanner = WatchScanner::new();
    *subdir_scanner.hydrated_dir.lock() = Some(HydratedWatchDir {
        dir: watch_dir.clone(),
        dev: Some(mounted_dev),
        ancestor_devs: HashSet::from([root_dev]),
        loaded: true,
        failed: false,
    });
    *subdir_scanner.dev_override.lock() = Some((Some(root_dev), HashSet::new()));
    subdir_scanner.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
    assert!(
        subdir_scanner.discover_candidates(&watch_dir, false).unwrap().0.is_empty(),
        "unmounted subdirectory layout with stray file must be protected"
    );
    assert!(subdir_scanner.take_pruned_paths().is_empty());
    assert_eq!(
        subdir_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
        Some(mounted_dev)
    );
    *subdir_scanner.dev_override.lock() = Some((Some(remounted_dev), HashSet::from([root_dev])));
    subdir_scanner.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
    let (r_subdir, _) = subdir_scanner.discover_candidates(&watch_dir, false).unwrap();
    assert_eq!(r_subdir.len(), 1, "remounted subdirectory layout must ingest new.nzb");
    assert_eq!(
        subdir_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
        Some(remounted_dev)
    );
    assert_eq!(subdir_scanner.take_pruned_paths().len(), 2);

    let nested_scanner = WatchScanner::new();
    *nested_scanner.hydrated_dir.lock() = Some(HydratedWatchDir {
        dir: watch_dir.clone(),
        dev: Some(nested_dev),
        ancestor_devs: HashSet::from([mounted_dev, root_dev]),
        loaded: true,
        failed: false,
    });
    for unmounted_dev in [mounted_dev, root_dev] {
        *nested_scanner.dev_override.lock() = Some((Some(unmounted_dev), HashSet::new()));
        nested_scanner.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
        assert!(
            nested_scanner.discover_candidates(&watch_dir, false).unwrap().0.is_empty(),
            "nested mount unmounted to dev {unmounted_dev} must protect persisted rows"
        );
        assert!(nested_scanner.take_pruned_paths().is_empty());
        assert_eq!(
            nested_scanner.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
            Some(nested_dev)
        );
    }

    // P3-A: Non-vacuous symlink and single-segment relative path canonicalization tests.
    // Removing `std::fs::canonicalize` inside `collect_dev_and_ancestors_with` causes BOTH
    // assertions below to fail immediately.
    #[cfg(unix)]
    {
        let link_holder = tmp.path().join("link_holder");
        std::fs::create_dir_all(&link_holder).unwrap();
        let sym_watch = link_holder.join("watch_link");
        std::os::unix::fs::symlink(&watch_dir, &sym_watch).unwrap();
        let canon_watch = std::fs::canonicalize(&watch_dir).unwrap();
        let canon_link_holder = std::fs::canonicalize(&link_holder).unwrap();
        let (sym_dev, sym_ancestors) =
            WatchScanner::collect_dev_and_ancestors_with(&sym_watch, |p| {
                if p == canon_watch || p == sym_watch {
                    Some(300)
                } else if p == link_holder || p == canon_link_holder {
                    // Distinct filesystem (e.g. /home) holding the symlink itself: must NOT be
                    // included once canonicalized to `canon_watch`!
                    Some(999)
                } else {
                    Some(100)
                }
            });
        assert_eq!(sym_dev, Some(300));
        assert!(sym_ancestors.contains(&100), "canonical ancestor dev must be recorded");
        assert!(
            !sym_ancestors.contains(&999),
            "symlink parent FS must NOT leak into canonical ancestor_devs: {sym_ancestors:?}"
        );

        // Single-segment relative directory path (`src` inside crate cwd): literal `.parent()` is
        // `""` (returns None), whereas canonicalized path resolves real ancestors.
        let rel = Path::new("src");
        assert!(rel.is_dir(), "expected crate-local `src` directory in test cwd");
        let canon_rel = std::fs::canonicalize(rel).unwrap();
        let (rel_dev, rel_ancestors) = WatchScanner::collect_dev_and_ancestors_with(rel, |p| {
            if p.as_os_str().is_empty() {
                None
            } else if p == canon_rel || p == rel {
                Some(200)
            } else {
                Some(100)
            }
        });
        assert_eq!(rel_dev, Some(200));
        assert!(
            rel_ancestors.contains(&100),
            "single-segment relative watch_dir must resolve canonical ancestors: {rel_ancestors:?}"
        );
    }

    std::fs::remove_file(&new_nzb).unwrap();
    *direct.dev_override.lock() = None;

    // P3-2: Unpersisted crash-orphan claim alone in dir with stale durable rows -> recovers!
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
