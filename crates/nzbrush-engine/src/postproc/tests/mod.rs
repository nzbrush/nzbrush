use super::fs_ops::{
    copy_file_cancellable, move_dir_contents, paths_on_different_filesystems, sanitize_error_paths,
    sanitize_error_paths_with_roots, stage_file_for_publish, stage_file_hardlink_or_copy,
    StagingDirGuard,
};
use super::*;

mod completeness_dedup;
mod completeness_gate;
mod cross_fs_staging;
mod direct_unpack_reuse;
mod fs_publish;
mod multi_set_direct_unpack;
mod nested_par2_cache;
mod orchestration_regressions;
mod par2_detection;
mod par2_verify_and_unpack;
mod sfv_advanced;
mod sfv_fallback;

fn build_test_tar_archive(entries: &[(&str, &[u8])], ustar: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"14530000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        if ustar {
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
        }
        let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    // Standard 1024-byte all-zero TAR end-of-archive blocks.
    out.resize(out.len() + 1024, 0);
    out
}

fn build_test_stored_zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let local_off = out.len() as u32;
        let crc = crc32fast::hash(data);
        let nb = name.as_bytes();
        // Local file header (`PK\x03\x04`)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 = store
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        // Central directory entry (`PK\x01\x02`)
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = out.len() as u32;
    let cd_len = cd.len() as u32;
    out.extend_from_slice(&cd);
    // End of central directory (`PK\x05\x06`)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

struct NoopPar2Fetcher;

impl Par2VolumeFetcher for NoopPar2Fetcher {
    async fn fetch_recovery_volumes(
        &self,
        _target_set_id: [u8; 16],
        _needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport> {
        Ok(Par2RecoveryFetchReport::default())
    }
}

fn make_postproc_test_env(
    base: &Path,
    name: &str,
    nzb_filenames: &[&str],
) -> (Config, Arc<StateStore>, JobRecord) {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::JobSource;

    let mut cfg = Config::with_base_dir(base);
    cfg.recursive_unpack = true;
    cfg.flat_unpack = false;
    let work_dir = cfg.download_dir.join(name);
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::create_dir_all(&cfg.admin_dir).unwrap();

    let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
    let nzo_id = format!("nzo_{name}");
    let job = JobRecord {
        nzo_id: nzo_id.clone(),
        name: name.to_string(),
        source: JobSource {
            kind: "local".into(),
            origin: "test".into(),
            original_filename: Some(format!("{name}.nzb")),
        },
        category: "Default".to_string(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status: JobStatus::Verifying,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: format!("hash_{name}"),
        failure_url: None,
        work_dir,
        final_dir: None,
        queue_order: 0,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 0,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    let files: Vec<NzbFile> = nzb_filenames
        .iter()
        .enumerate()
        .map(|(idx, fname)| NzbFile {
            poster: "test@example.com".into(),
            date: 1_700_000_000,
            subject: format!("{name} - \"{fname}\" yEnc (1/1)"),
            filename: (*fname).to_string(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![NzbSegment {
                number: 1,
                bytes: 1024,
                message_id: format!("{name}_f{idx}@postproc.test"),
            }],
        })
        .collect();
    let nzb = NzbDocument {
        meta: NzbMeta::default(),
        files,
        content_hash: format!("hash_{name}"),
    };
    store.insert_job(&job, &nzb).unwrap();
    (cfg, store, job)
}

fn build_stored_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let len = data.len() as u32;
        let local_off = out.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // stored
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // End of central directory record
    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn mark_all_nzb_files_completed(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    nzb_files: &[&str],
) {
    for (idx, name) in nzb_files.iter().enumerate() {
        let len = std::fs::metadata(work_dir.join(name))
            .map(|m| m.len())
            .unwrap_or(1024)
            .max(1);
        store
            .mark_segments_verified_batch(nzo_id, idx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, idx, Some(len), None, true)
            .unwrap();
    }
}

fn assert_no_hidden_nzbrush_staging_dirs(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let leaked: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(".nzbrush_unpack_")
                || name.starts_with(".nzbrush_publish_")
                || name.starts_with("._nzbrush_tmp_")
            {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "expected ZERO leftover hidden nzbrush staging dirs in {}, found: {:?}",
        dir.display(),
        leaked
    );
}
