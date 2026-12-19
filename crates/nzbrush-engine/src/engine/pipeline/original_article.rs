//! Optional recovery of post-download damage. Never replay a missing article
//! that already exhausted failover, nor trust a provider without the PAR2 MD5.
use super::super::*;
use nzbrush_core::par2::{
    verify_file_md5_streaming, Par2FileDesc, Par2Set, Par2VerifyReport, VerifiedDiskFileGuard,
};
use std::io::{Seek, SeekFrom, Write};

const MIB: u64 = 1024 * 1024;

struct Estimate {
    wire_bps: f64,
    disk_bps: f64,
    compute_bps: f64,
    latency: f64,
    completion: f64,
}
impl Estimate {
    fn timeout(&self, bytes: u64) -> Duration {
        let seconds = 5. + 2. * (self.latency + bytes as f64 / self.wire_bps);
        Duration::from_secs_f64(seconds.clamp(10., 60.))
    }

    fn prefer_original(
        &self,
        source: u64,
        file: u64,
        set_bytes: u64,
        slices: usize,
        extra: u64,
    ) -> bool {
        let network = source as f64 / self.wire_bps + self.latency;
        let original = (network + 3. * file as f64 / self.disk_bps) / self.completion;
        let recovery = extra as f64 / self.wire_bps
            + if extra > 0 { self.latency } else { 0. }
            + (set_bytes as f64 / self.disk_bps)
                .max(set_bytes as f64 * slices as f64 / self.compute_bps);
        tracing::debug!(
            component = "par2",
            source,
            extra,
            original,
            recovery,
            "Estimated recovery seconds"
        );
        original * 1.30 < recovery
    }

    fn live(pool: &ProviderPool, cfg: &Config) -> Self {
        let speed = pool.current_bytes_per_sec();
        let limit = pool.speed_limit_bps();
        let mut wire = if speed > 0. { speed } else { (8 * MIB) as f64 };
        if limit > 0 {
            wire = wire.min(limit as f64);
        }
        let latency = pool
            .provider_pipeline_status()
            .values()
            .filter_map(|v| v.first_byte_rtt_ms)
            .reduce(f64::min)
            .unwrap_or(250.)
            / 1000.;
        let stats = pool.all_stats();
        let successes = stats.iter().map(|s| s.articles_success as f64).sum::<f64>();
        let failed = stats.iter().map(|s| s.articles_failed as f64).sum::<f64>();
        let hdd = pool.is_downstream_backpressured()
            || nzbrush_core::storage::detect_storage_io_profile(
                &cfg.download_dir,
                cfg.storage_io_profile,
            )
            .profile
                == nzbrush_core::storage::ResolvedStorageProfile::Hdd;
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let threads = if cfg.par2_threads == 0 {
            cores
        } else {
            cfg.par2_threads.min(cores)
        };
        Self {
            wire_bps: wire,
            disk_bps: (if hdd { 100 } else { 600 } * MIB) as f64,
            compute_bps: threads.clamp(1, 8) as f64 * 1024. * MIB as f64,
            latency,
            completion: (successes + 9.) / (successes + failed + 10.),
        }
    }
}

fn source_segment<'a>(
    segments: &'a [JobSegmentRecord],
    damaged: &[usize],
    size: u64,
    len: u64,
) -> Option<&'a JobSegmentRecord> {
    if damaged.is_empty() || size == 0 || segments.iter().any(|s| s.state != SegmentState::Verified)
    {
        return None;
    }
    let start = (*damaged.iter().min()? as u64).checked_mul(size)?;
    let end = (*damaged.iter().max()? as u64)
        .checked_add(1)?
        .checked_mul(size)?
        .min(len);
    segments.iter().find(|s| {
        matches!(
            (s.offset, s.decoded_len),
            (Some(o), Some(n)) if n > 0 && n <= 4 * MIB
                && o <= start && start < end
                && o.checked_add(n).is_some_and(|v| v >= end && v <= len)
        )
    })
}

fn install(
    path: &Path,
    desc: &Par2FileDesc,
    offset: u64,
    data: &[u8],
    cancel: &AtomicBool,
) -> Option<()> {
    let root = path.parent()?;
    if !root.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() != desc.length || cancel.load(Ordering::Acquire) {
        return None;
    }
    let guard = VerifiedDiskFileGuard::capture_from_disk(path)?;
    let mut tmp = tempfile::Builder::new()
        .prefix("__nzbrush_repair_")
        .tempfile_in(root)
        .ok()?;
    let mut file = std::fs::File::open(path).ok()?;
    if std::io::copy(&mut file, &mut tmp).ok()? != desc.length {
        return None;
    }
    drop(file);
    tmp.seek(SeekFrom::Start(offset)).ok()?;
    tmp.write_all(data).ok()?;
    tmp.as_file().sync_data().ok()?;
    if !verify_file_md5_streaming(tmp.path(), desc.length, &desc.hash_full)
        .ok()?
        .0
        || !guard.validate_on_disk(path)
    {
        return None;
    }
    tmp.as_file().set_permissions(meta.permissions()).ok()?;
    if cancel.load(Ordering::Acquire) {
        return None;
    }
    tmp.persist(path).ok()?;
    Some(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn recover(
    store: &StateStore,
    pool: &ProviderPool,
    cfg: &Config,
    id: &str,
    root: &Path,
    set: &Par2Set,
    report: &Par2VerifyReport,
    cancel: &Arc<AtomicBool>,
    on_fetch: impl FnOnce(&nzbrush_nntp::BatchFetchOutcome, bool),
) -> Option<(usize, u64)> {
    let i = report
        .files
        .iter()
        .position(|f| !f.ignored && !f.damaged_slices.is_empty())?;
    let f = &report.files[i];
    if report.files.iter().any(|r| {
        r.unsafe_path
            || !r.present
            || r.matched_source_path.is_some()
            || !r.relocated_slices.is_empty()
    }) || report.missing_or_damaged_slices != f.damaged_slices.len()
        || f.filename.contains(['/', '\\', ':'])
        || f.filename.starts_with('.')
    {
        return None;
    }
    let mut candidates = set
        .recovery_file_ids
        .iter()
        .filter_map(|id| set.files.get(id))
        .filter(|d| d.filename == f.filename);
    let desc = candidates.next()?.clone();
    if candidates.next().is_some()
        || report.files.iter().enumerate().any(|(j, r)| {
            j != i
                && (r.needs_reconstruction
                    || !r.damaged_slices.is_empty()
                    || r.filename == f.filename)
        })
    {
        return None;
    }
    if desc.length > 64 * MIB || desc.length == 0 {
        return None;
    }
    let files = store.get_job_files(id).ok()?;
    let rec = files
        .iter()
        .find(|r| r.filename == desc.filename && !r.deleted && !r.is_par2 && r.completed)?;
    let segments = store.get_file_segments(id, rec.file_index).ok()?;
    let s = source_segment(&segments, &f.damaged_slices, set.slice_size, desc.length)?;
    let shortage = report
        .missing_or_damaged_slices
        .saturating_sub(report.available_recovery_slices);
    let total = set
        .recovery_file_ids
        .iter()
        .filter_map(|id| set.files.get(id))
        .fold(0u64, |v, f| v.saturating_add(f.length));
    let last_resort = shortage > 0
        && !files
            .iter()
            .any(|r| r.is_par2_recovery && !r.deleted && !r.completed);
    let extra = if last_resort {
        u64::MAX
    } else {
        set.slice_size.saturating_mul(shortage as u64)
    };
    let bytes = s.decoded_len?;
    let offset = s.offset?;
    let estimate = Estimate::live(pool, cfg);
    if !estimate.prefer_original(
        bytes,
        desc.length,
        total,
        report.missing_or_damaged_slices,
        extra,
    ) {
        return None;
    }
    let mid = format!("<{}>", s.message_id.trim_matches(['<', '>']));
    let ids = [mid];
    let fetch = pool.fetch_batch(
        &ids,
        rec.groups.first().map(String::as_str),
        rec.article_date(),
    );
    let result = tokio::select! {
        result = tokio::time::timeout(estimate.timeout(bytes), fetch) => result.ok()?,
        _ = async {
            while !cancel.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        } => return None,
    };
    on_fetch(&result, last_resort);
    let (_, raw) = result.results.into_iter().next()?.ok()?;
    let path = root.join(&desc.filename);
    let stop = cancel.clone();
    let crc = s.crc32;
    tokio::task::spawn_blocking(move || {
        let frame = nzbrush_core::yenc::decode_yenc(&raw).ok()?;
        if frame.offset != offset
            || frame.total_size != desc.length
            || frame.data.len() as u64 != bytes
            || crc.is_some_and(|v| frame.actual_crc32 != v)
        {
            return None;
        }
        install(&path, &desc, offset, &frame.data, &stop)?;
        Some((i, bytes))
    })
    .await
    .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prefer_local_repair_for_slow_network_and_replay_when_cheaper() {
        let mut m = Estimate {
            wire_bps: 1024.,
            disk_bps: 100e6,
            compute_bps: 1e9,
            latency: 0.1,
            completion: 0.98,
        };
        assert!(!m.prefer_original(MIB, 10 * MIB, 300 * MIB, 1, 0));
        m.wire_bps = MIB as f64;
        assert!(m.timeout(4 * MIB) > Duration::from_secs(12));
        m.wire_bps = 1.;
        assert_eq!(m.timeout(4 * MIB), Duration::from_secs(60));
        m.wire_bps = 30e6;
        assert_eq!(m.timeout(MIB), Duration::from_secs(10));
        assert!(m.prefer_original(MIB, 10 * MIB, 300 * MIB, 1, 0));
        assert!(!m.prefer_original(MIB, 10 * MIB, 10 * MIB, 1, 0));
        assert!(m.prefer_original(MIB, 10 * MIB, 10 * MIB, 1, 32 * MIB));
    }
    #[tokio::test]
    async fn original_article_restores_only_the_damaged_range() {
        use crate::engine::tests::{
            build_yenc_nzb, deterministic_payload, MockNntpTestServer, TestEngine,
        };
        use nzbrush_core::par2::{create_par2_set, load_par2_files, verify_par2_set};
        let data = deterministic_payload(17, 256 * 1024);
        let (xml, bodies, _) = build_yenc_nzb("one_replay", &[("demo.bin", &data, 65536)]);
        let srv = MockNntpTestServer::spawn(bodies).await;
        let eng = TestEngine::with_nntp(&srv);
        let id = eng
            .add_nzb_simple("demo.nzb", &xml, "demo", PostProcessLevel::Repair)
            .await;
        eng.download_next_job().await.unwrap();
        let root = eng.job(&id).work_dir;
        let path = root.join("demo.bin");
        let paths =
            create_par2_set(std::slice::from_ref(&path), &root, "demo", 16384, &[(0, 1)]).unwrap();
        let sets = load_par2_files(&paths[..1]).unwrap();
        let set = sets.values().next().unwrap();
        let mut damaged = data.clone();
        damaged[90000] ^= 1;
        std::fs::write(&path, &damaged).unwrap();
        let report = verify_par2_set(set, &root, None).unwrap();
        assert!(report.needs_repair);
        let result = recover(
            &eng.store,
            &eng.pool,
            &eng.config_snapshot(),
            &id,
            &root,
            set,
            &report,
            &Arc::new(AtomicBool::new(false)),
            |_, last| assert!(last),
        )
        .await;
        assert_eq!(result, Some((0, 65536)), "{report:?}");
        assert_eq!(std::fs::read(&path).unwrap(), data);
        // Exercise the public post-processing route without any repair volume.
        std::fs::remove_file(&paths[1]).unwrap();
        std::fs::write(&path, &damaged).unwrap();
        assert!(eng.postproc_next_job().await.unwrap());
        let h = eng.assert_history_completed(&id);
        assert!(
            h.stage_log
                .iter()
                .flat_map(|s| &s.actions)
                .any(|s| s.contains("original article")),
            "{:?}",
            h.stage_log
        );
        assert_eq!(
            crate::engine::tests::read_published_file(&h.storage, "demo.bin"),
            data
        );
    }
    #[test]
    fn bad_candidate_or_cancel_never_replaces_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("demo.bin");
        std::fs::write(&path, b"abc").unwrap();
        let paths = nzbrush_core::par2::create_par2_set(
            std::slice::from_ref(&path),
            dir.path(),
            "demo",
            4,
            &[(0, 1)],
        )
        .unwrap();
        let sets = nzbrush_core::par2::load_par2_files(&paths).unwrap();
        let desc = sets.values().next().unwrap().files.values().next().unwrap();
        std::fs::write(&path, b"axc").unwrap();
        assert!(install(&path, desc, 1, b"y", &AtomicBool::new(false)).is_none());
        assert!(install(&path, desc, 1, b"b", &AtomicBool::new(true)).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"axc");
        install(&path, desc, 1, b"b", &AtomicBool::new(false)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
    }
}
