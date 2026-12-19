use super::pickle::decode_pickle;
use super::*;
use crate::state::SegmentState;
use crate::state::{JobStatus, StateStore};
use crate::storage::{FileAssembler, StorageMetrics};
use std::sync::Arc;
use tempfile::tempdir;

// Minimal protocol-4/5 pickle encoder helpers for self-contained unit tests
fn p_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    if b.len() <= 255 {
        out.push(0x8c); // SHORT_BINUNICODE
        out.push(b.len() as u8);
    } else {
        out.push(0x58); // BINUNICODE
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(b);
}

fn p_int(out: &mut Vec<u8>, v: i64) {
    if (0..=255).contains(&v) {
        out.push(0x4b); // BININT1
        out.push(v as u8);
    } else if (0..=65535).contains(&v) {
        out.push(0x4d); // BININT2
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if let Ok(i32v) = i32::try_from(v) {
        out.push(0x4a); // BININT
        out.extend_from_slice(&i32v.to_le_bytes());
    } else {
        // LONG1 with 5..8 signed LE bytes
        let bytes = v.to_le_bytes();
        let mut n = 8usize;
        while n > 1
            && ((bytes[n - 1] == 0x00 && (bytes[n - 2] & 0x80) == 0)
                || (bytes[n - 1] == 0xFF && (bytes[n - 2] & 0x80) != 0))
        {
            n -= 1;
        }
        out.push(0x8a); // LONG1
        out.push(n as u8);
        out.extend_from_slice(&bytes[..n]);
    }
}

fn p_bool(out: &mut Vec<u8>, b: bool) {
    out.push(if b { 0x88 } else { 0x89 });
}

fn p_newobj(out: &mut Vec<u8>, module: &str, class: &str) {
    p_str(out, module);
    p_str(out, class);
    out.push(0x93); // STACK_GLOBAL
    out.push(0x29); // EMPTY_TUPLE
    out.push(0x81); // NEWOBJ
}

fn encode_article(
    out: &mut Vec<u8>,
    mid: &str,
    on_disk: bool,
    decoded: bool,
    data_begin: Option<u64>,
    data_size: Option<u64>,
    crc32: Option<u32>,
) {
    p_newobj(out, "legacy.article", "Article");
    out.push(0x7d); // EMPTY_DICT
    out.push(0x28); // MARK
    p_str(out, "article");
    p_str(out, mid);
    p_str(out, "on_disk");
    p_bool(out, on_disk);
    p_str(out, "decoded");
    p_bool(out, decoded);
    p_str(out, "failed");
    p_bool(out, false);
    p_str(out, "data_begin");
    if let Some(v) = data_begin {
        p_int(out, v as i64);
    } else {
        out.push(0x4e); // NONE
    }
    p_str(out, "data_size");
    if let Some(v) = data_size {
        p_int(out, v as i64);
    } else {
        out.push(0x4e);
    }
    p_str(out, "crc32");
    if let Some(c) = crc32 {
        p_int(out, c as i64);
    } else {
        out.push(0x4e);
    }
    out.push(0x75); // SETITEMS
    out.push(0x62); // BUILD
}

type ArticleSpec<'a> = (&'a str, bool, bool, Option<u64>, Option<u64>, Option<u32>);

fn encode_file_obj(
    out: &mut Vec<u8>,
    filename: &str,
    file_size: i64,
    decodetable: Option<&[ArticleSpec<'_>]>,
) {
    p_newobj(out, "legacy.queue", "FileObj");
    out.push(0x7d);
    out.push(0x28);
    p_str(out, "filename");
    p_str(out, filename);
    p_str(out, "file_size");
    p_int(out, file_size);
    if let Some(articles) = decodetable {
        p_str(out, "decodetable");
        out.push(0x5d);
        out.push(0x28);
        for &(mid, on_disk, decoded, begin, size, crc) in articles {
            encode_article(out, mid, on_disk, decoded, begin, size, crc);
        }
        out.push(0x65);
    }
    out.push(0x75);
    out.push(0x62);
}

#[test]
fn test_pickle_decoder_opcodes_and_cyclic_memo() {
    // Construct a protocol-5 pickle with FRAME, MEMOIZE, BINGET cycle, LONG1 (> i32::MAX),
    // BINFLOAT, EMPTY_SET + ADDITEMS, TUPLE2, NEWOBJ + BUILD.
    let mut body = Vec::new();
    p_newobj(&mut body, "demo.mod", "RootObj");
    body.push(0x94); // MEMOIZE slot 0 -> RootObj
    body.push(0x7d); // EMPTY_DICT
    body.push(0x28); // MARK
    p_str(&mut body, "big_crc");
    p_int(&mut body, 3_410_149_945i64); // > i32::MAX -> LONG1
    p_str(&mut body, "ratio");
    body.push(0x47); // BINFLOAT
    body.extend_from_slice(&0.5f64.to_be_bytes());
    p_str(&mut body, "tags");
    body.push(0x8f); // EMPTY_SET
    body.push(0x28); // MARK
    p_str(&mut body, "alpha");
    p_str(&mut body, "beta");
    body.push(0x90); // ADDITEMS
    p_str(&mut body, "self_ref");
    body.push(0x68); // BINGET 0 (cycle back to RootObj!)
    body.push(0);
    body.push(0x75); // SETITEMS
    body.push(0x62); // BUILD
    body.push(0x2e); // STOP

    let mut full = vec![0x80, 5, 0x95];
    full.extend_from_slice(&(body.len() as u64).to_le_bytes());
    full.extend_from_slice(&body);

    let (arena, root) = decode_pickle(&full).expect("pickle must decode");
    assert_eq!(
        arena.field(root, "big_crc").and_then(|v| arena.as_u32(v)),
        Some(3_410_149_945)
    );
    assert_eq!(arena.field(root, "self_ref"), Some(root));
    let tags = arena.collection_items(arena.field(root, "tags").unwrap());
    assert_eq!(tags.len(), 2);
}

#[test]
fn test_queue_migration_inherits_partial_and_finished_progress_and_reconciles() {
    let dir = tempdir().unwrap();
    let legacy_root = dir.path().join("legacy_incomplete");
    let job_dir = legacy_root.join("job_partial");
    let admin_dir = job_dir.join("__ADMIN__");
    std::fs::create_dir_all(&admin_dir).unwrap();

    // Build two files:
    // 1. done.bin (2 segments, 2000 B total): already completely finished on disk (not in `files`)
    // 2. partial.bin (4 segments, 4000 B total): first 2 segments (0..2000) written on disk
    // 3. unstarted.bin (2 segments, 2000 B total): in `first_articles`, not on disk
    let done_data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
    let mut partial_data = vec![0u8; 4000];
    for (i, b) in partial_data[..2000].iter_mut().enumerate() {
        *b = ((i * 7 + 13) & 0xFF) as u8;
    }
    let crc_p1 = crc32fast::hash(&partial_data[0..1000]);
    let crc_p2 = crc32fast::hash(&partial_data[1000..2000]);

    std::fs::write(job_dir.join("done.bin"), &done_data).unwrap();
    std::fs::write(job_dir.join("partial.bin"), &partial_data).unwrap();

    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject='"done.bin" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">done.1@test</segment>
  <segment bytes="1050" number="2">done.2@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"partial.bin" yEnc (1/4)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">part.1@test</segment>
  <segment bytes="1050" number="2">part.2@test</segment>
  <segment bytes="1050" number="3">part.3@test</segment>
  <segment bytes="1050" number="4">part.4@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"unstarted.bin" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">unst.1@test</segment>
  <segment bytes="1050" number="2">unst.2@test</segment>
</segments>
  </file>
</nzb>"#;
    std::fs::write(admin_dir.join("job_partial.nzb"), nzb_xml).unwrap();

    // Build synthetic `*_nzo_data` pickle (using a generic vendor-neutral prefix)
    let mut pkl = vec![0x80, 4];
    p_newobj(&mut pkl, "legacy.queue", "JobObj");
    pkl.push(0x7d); // EMPTY_DICT
    pkl.push(0x28); // MARK
    p_str(&mut pkl, "bytes_downloaded");
    p_int(&mut pkl, 4200);
    p_str(&mut pkl, "status");
    p_str(&mut pkl, "Paused");

    // first_articles: [Article("unst.1@test")]
    p_str(&mut pkl, "first_articles");
    pkl.push(0x5d); // EMPTY_LIST
    pkl.push(0x28); // MARK
    encode_article(&mut pkl, "unst.1@test", false, false, None, None, None);
    pkl.push(0x65); // APPENDS

    // finished_files: [done.bin] explicitly recorded with verified size
    p_str(&mut pkl, "finished_files");
    pkl.push(0x5d); // EMPTY_LIST
    pkl.push(0x28); // MARK
    p_newobj(&mut pkl, "legacy.queue", "FileObj");
    pkl.push(0x7d);
    pkl.push(0x28);
    p_str(&mut pkl, "filename");
    p_str(&mut pkl, "done.bin");
    p_str(&mut pkl, "file_size");
    p_int(&mut pkl, 2000);
    pkl.push(0x75);
    pkl.push(0x62);
    pkl.push(0x65); // APPENDS (finished_files)

    // files: [partial.bin, unstarted.bin] (done.bin already moved to `finished_files`)
    p_str(&mut pkl, "files");
    pkl.push(0x5d); // EMPTY_LIST
    pkl.push(0x28); // MARK

    // File 1: partial.bin
    p_newobj(&mut pkl, "legacy.queue", "FileObj");
    pkl.push(0x7d); // EMPTY_DICT
    pkl.push(0x28); // MARK
    p_str(&mut pkl, "filename");
    p_str(&mut pkl, "partial.bin");
    p_str(&mut pkl, "file_size");
    p_int(&mut pkl, 4000);
    p_str(&mut pkl, "decodetable");
    pkl.push(0x5d); // EMPTY_LIST
    pkl.push(0x28); // MARK
    encode_article(
        &mut pkl,
        "part.1@test",
        true,
        true,
        Some(0),
        Some(1000),
        Some(crc_p1),
    );
    encode_article(
        &mut pkl,
        "part.2@test",
        true,
        false,
        Some(1000),
        Some(1000),
        Some(crc_p2),
    );
    encode_article(&mut pkl, "part.3@test", false, false, None, None, None);
    encode_article(&mut pkl, "part.4@test", false, false, None, None, None);
    pkl.push(0x65); // APPENDS
    p_str(&mut pkl, "articles");
    pkl.push(0x7d); // EMPTY_DICT (matches real dict layout)
    pkl.push(0x28); // MARK
    p_str(&mut pkl, "k3");
    encode_article(&mut pkl, "part.3@test", false, false, None, None, None);
    p_str(&mut pkl, "k4");
    encode_article(&mut pkl, "part.4@test", false, false, None, None, None);
    pkl.push(0x75); // SETITEMS
    pkl.push(0x75); // SETITEMS
    pkl.push(0x62); // BUILD

    // File 2: unstarted.bin
    p_newobj(&mut pkl, "legacy.queue", "FileObj");
    pkl.push(0x7d);
    pkl.push(0x28);
    p_str(&mut pkl, "filename");
    p_str(&mut pkl, "unstarted.bin");
    p_str(&mut pkl, "articles");
    pkl.push(0x5d);
    pkl.push(0x28);
    encode_article(&mut pkl, "unst.1@test", false, false, None, None, None);
    pkl.push(0x65);
    pkl.push(0x75);
    pkl.push(0x62);

    pkl.push(0x65); // APPENDS (files)
    pkl.push(0x75); // SETITEMS (JobObj dict)
    pkl.push(0x62); // BUILD (JobObj)
    pkl.push(0x2e); // STOP
    std::fs::write(admin_dir.join("legacy_nzo_data"), &pkl).unwrap();

    let queue_json = serde_json::json!({
        "queue": {
            "slots": [
                {
                    "nzo_id": "nzo_partial_1",
                    "filename": "job_partial",
                    "cat": "*",
                    "status": "Paused",
                    "priority": "Normal",
                    "unpackopts": "3",
                    "script": "None"
                }
            ]
        }
    })
    .to_string();

    let store = StateStore::open(dir.path().join("state.sqlite")).unwrap();
    let dl_dir = dir.path().join("nzbrush_incomplete");
    let (jobs, files, warns) =
        import_legacy_queue_json_detailed(&store, &dl_dir, &queue_json, Some(&legacy_root))
            .unwrap();
    assert_eq!(jobs, 1);
    assert_eq!(files, 3);
    assert!(warns.is_empty());

    let job = store.get_job("nzo_partial_1").unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Paused);
    assert!(job.paused);
    assert_eq!(job.bytes_total, 8 * 1050);
    // done.bin (2*1050) + partial.bin verified (2*1050) = 4200
    assert_eq!(job.bytes_downloaded, 4200);

    // done.bin: both segments verified with real on-disk CRCs
    let done_segs = store.get_file_segments("nzo_partial_1", 0).unwrap();
    assert!(done_segs.iter().all(|s| s.state == SegmentState::Verified));
    let done_verified = store
        .get_verified_segments_for_file("nzo_partial_1", 0)
        .unwrap();
    assert_eq!(done_verified.len(), 2);

    // partial.bin: segments 1 & 2 verified, segments 3 & 4 pending
    let part_segs = store.get_file_segments("nzo_partial_1", 1).unwrap();
    assert_eq!(part_segs[0].state, SegmentState::Verified);
    assert_eq!(part_segs[1].state, SegmentState::Verified);
    assert_eq!(part_segs[2].state, SegmentState::Pending);
    assert_eq!(part_segs[3].state, SegmentState::Pending);

    // Verify FileAssembler::reconcile_from_disk accepts all migrated segments and completes cleanly!
    let part_verified = store
        .get_verified_segments_for_file("nzo_partial_1", 1)
        .unwrap();
    assert_eq!(part_verified.len(), 2);
    let part_meta = &store.get_job_files("nzo_partial_1").unwrap()[1];
    assert_eq!(part_meta.actual_total_size, Some(4000));
    let mut asm = FileAssembler::new(
        job.work_dir.join("partial.bin"),
        true,
        64 * 1024,
        Arc::new(StorageMetrics::default()),
    );
    let rep = asm
        .reconcile_from_disk(part_meta.actual_total_size, None, part_verified)
        .unwrap();
    assert_eq!(rep.kept_segments, vec![1, 2]);
    assert!(rep.invalidated_segments.is_empty());

    // Write only remaining segments 3 & 4 and finalize!
    let s3 = vec![0xAAu8; 1000];
    let s4 = vec![0xBBu8; 1000];
    asm.write_segment(3, 2000, s3.clone(), crc32fast::hash(&s3), 4000, None)
        .unwrap();
    asm.write_segment(4, 3000, s4.clone(), crc32fast::hash(&s4), 4000, None)
        .unwrap();
    let fin = asm.finalize().unwrap();
    assert_eq!(fin.total_size, 4000);

    // unstarted.bin: all segments remain Pending
    let unst_segs = store.get_file_segments("nzo_partial_1", 2).unwrap();
    assert!(unst_segs.iter().all(|s| s.state == SegmentState::Pending));
}

#[test]
fn test_dynamic_legacy_script_env_prefix_derivation_and_nscript_params() {
    let dir = tempdir().unwrap();

    // 1) Derive from --ini stem: `abcnzbd.ini` -> ["ABC_", "NZBRUSH_"]
    let ini_abc = dir.path().join("abcnzbd.ini");
    let (cfg_abc, rep_abc) = import_legacy_ini_with_context(
        "[misc]\nport = 8081\n[nscript]\nnscript_enable = 1\nnscript_script = hook.sh\nnscript_parameters = --verbose --tag=alpha\n",
        dir.path().join("out_abc"),
        Some(&ini_abc),
        None,
    )
    .unwrap();
    assert_eq!(cfg_abc.script_env_prefixes, vec!["ABC_", "NZBRUSH_"]);
    assert_eq!(cfg_abc.nscript_parameters, "--verbose --tag=alpha");
    assert!(rep_abc
        .imported_keys
        .iter()
        .any(|k| k == "script_env_prefixes"));
    assert!(rep_abc
        .imported_keys
        .iter()
        .any(|k| k == "nscript_parameters"));

    // 2) Longer stem: `legacynzbd.ini` -> ["LEGACY_", "NZBRUSH_"]
    let ini_leg = dir.path().join("legacynzbd.ini");
    let (cfg_leg, _) = import_legacy_ini_with_context(
        "[misc]\nport = 8082\n",
        dir.path().join("out_leg"),
        Some(&ini_leg),
        None,
    )
    .unwrap();
    assert_eq!(cfg_leg.script_env_prefixes, vec!["LEGACY_", "NZBRUSH_"]);

    // 3) Derive from `<legacy_download_dir>/<job>/__ADMIN__/XYZapp_nzo_data` -> ["XYZ_", "NZBRUSH_"]
    let leg_dl = dir.path().join("legacy_dl");
    let admin_dir = leg_dl.join("job_one").join("__ADMIN__");
    std::fs::create_dir_all(&admin_dir).unwrap();
    std::fs::write(admin_dir.join("XYZapp_nzo_data"), b"").unwrap();

    let (cfg_xyz, _) = import_legacy_ini_with_context(
        "[misc]\nport = 8083\n",
        dir.path().join("out_xyz"),
        Some(&dir.path().join("nzbrush.ini")),
        Some(&leg_dl),
    )
    .unwrap();
    assert_eq!(cfg_xyz.script_env_prefixes, vec!["XYZ_", "NZBRUSH_"]);

    // 4) Derive from `*_attrib` and deduplicate when both admin file and INI stem yield the same prefix
    let leg_dl2 = dir.path().join("legacy_dl2");
    let admin_dir2 = leg_dl2.join("job_two").join("__ADMIN__");
    std::fs::create_dir_all(&admin_dir2).unwrap();
    std::fs::write(admin_dir2.join("FOObar_attrib"), b"").unwrap();
    let ini_foo = dir.path().join("foonzbd.ini");
    let (cfg_foo, _) = import_legacy_ini_with_context(
        "[misc]\nscript_env_prefixes = custom, NZBRUSH_\n",
        dir.path().join("out_foo"),
        Some(&ini_foo),
        Some(&leg_dl2),
    )
    .unwrap();
    assert_eq!(
        cfg_foo.script_env_prefixes,
        vec!["FOO_", "CUSTOM_", "NZBRUSH_"]
    );

    // 5) Plain `nzbrush.ini` without legacy artifacts keeps only ["NZBRUSH_"]
    let (cfg_plain, _) = import_legacy_ini_with_context(
        "[misc]\nport = 8084\n",
        dir.path().join("out_plain"),
        Some(&dir.path().join("nzbrush.ini")),
        None,
    )
    .unwrap();
    assert_eq!(cfg_plain.script_env_prefixes, vec!["NZBRUSH_"]);
}

#[test]
fn test_migration_rejects_unverified_and_corrupted_disk_files() {
    let dir = tempdir().unwrap();
    let legacy_root = dir.path().join("legacy_inc");
    let job_dir = legacy_root.join("job_unverified");
    let admin_dir = job_dir.join("__ADMIN__");
    std::fs::create_dir_all(&admin_dir).unwrap();

    // 1) untracked.bin: exists on disk, NOT in `files` AND NOT in `finished_files` -> MUST stay Pending
    std::fs::write(job_dir.join("untracked.bin"), vec![0x11u8; 2000]).unwrap();
    // 2) truncated_fin.bin: in `finished_files` with file_size=2000, but disk only has 1200 bytes -> MUST stay Pending
    std::fs::write(job_dir.join("truncated_fin.bin"), vec![0x22u8; 1200]).unwrap();
    // 3) corrupt_fin.bin: in `finished_files` with decodetable, but disk bytes fail CRC32 -> MUST stay Pending
    let corrupt_fin_bytes = vec![0x33u8; 2000];
    let good_crc_a = crc32fast::hash(&corrupt_fin_bytes[0..1000]);
    let wrong_crc_b = crc32fast::hash(&corrupt_fin_bytes[1000..2000]) ^ 0xFFFF_FFFF;
    std::fs::write(job_dir.join("corrupt_fin.bin"), &corrupt_fin_bytes).unwrap();
    // 4) active_no_dt.bin: in `files` with NO decodetable -> MUST stay Pending
    std::fs::write(job_dir.join("active_no_dt.bin"), vec![0x44u8; 2000]).unwrap();
    // 5) active_mixed.bin: in `files` with decodetable:
    //    seg 1: matching CRC32 -> Verified
    //    seg 2: mismatched CRC32 on disk -> Pending
    //    seg 3: crc32=None, on_disk=true -> Verified
    //    seg 4: crc32=None, on_disk=false (decoded=true only) -> Pending
    let mut mixed_bytes = vec![0u8; 4000];
    for (i, b) in mixed_bytes.iter_mut().enumerate() {
        *b = ((i * 13 + 5) & 0xFF) as u8;
    }
    let crc_m1 = crc32fast::hash(&mixed_bytes[0..1000]);
    let bad_crc_m2 = crc32fast::hash(&mixed_bytes[1000..2000]) ^ 0xDEAD_BEEF;
    std::fs::write(job_dir.join("active_mixed.bin"), &mixed_bytes).unwrap();

    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject='"untracked.bin" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">untr.1@test</segment>
  <segment bytes="1050" number="2">untr.2@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"truncated_fin.bin" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">trunc.1@test</segment>
  <segment bytes="1050" number="2">trunc.2@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"corrupt_fin.bin" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">cfin.1@test</segment>
  <segment bytes="1050" number="2">cfin.2@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"active_no_dt.bin" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">nodt.1@test</segment>
  <segment bytes="1050" number="2">nodt.2@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"active_mixed.bin" yEnc (1/4)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="1050" number="1">mix.1@test</segment>
  <segment bytes="1050" number="2">mix.2@test</segment>
  <segment bytes="1050" number="3">mix.3@test</segment>
  <segment bytes="1050" number="4">mix.4@test</segment>
</segments>
  </file>
</nzb>"#;
    std::fs::write(admin_dir.join("job_unverified.nzb"), nzb_xml).unwrap();

    let mut pkl = vec![0x80, 4];
    p_newobj(&mut pkl, "legacy.queue", "JobObj");
    pkl.push(0x7d);
    pkl.push(0x28);
    p_str(&mut pkl, "status");
    p_str(&mut pkl, "Paused");

    // finished_files: [truncated_fin.bin, corrupt_fin.bin]
    p_str(&mut pkl, "finished_files");
    pkl.push(0x5d);
    pkl.push(0x28);
    encode_file_obj(&mut pkl, "truncated_fin.bin", 2000, None);
    encode_file_obj(
        &mut pkl,
        "corrupt_fin.bin",
        2000,
        Some(&[
            (
                "cfin.1@test",
                true,
                true,
                Some(0),
                Some(1000),
                Some(good_crc_a),
            ),
            (
                "cfin.2@test",
                true,
                true,
                Some(1000),
                Some(1000),
                Some(wrong_crc_b),
            ),
        ]),
    );
    pkl.push(0x65); // APPENDS finished_files

    // files: [active_no_dt.bin, active_mixed.bin]
    p_str(&mut pkl, "files");
    pkl.push(0x5d);
    pkl.push(0x28);
    encode_file_obj(&mut pkl, "active_no_dt.bin", 2000, None);
    encode_file_obj(
        &mut pkl,
        "active_mixed.bin",
        4000,
        Some(&[
            ("mix.1@test", true, true, Some(0), Some(1000), Some(crc_m1)),
            (
                "mix.2@test",
                true,
                true,
                Some(1000),
                Some(1000),
                Some(bad_crc_m2),
            ),
            ("mix.3@test", true, false, Some(2000), Some(1000), None),
            ("mix.4@test", false, true, Some(3000), Some(1000), None),
        ]),
    );
    pkl.push(0x65); // APPENDS files

    pkl.push(0x75);
    pkl.push(0x62);
    pkl.push(0x2e);
    std::fs::write(admin_dir.join("legacy_nzo_data"), &pkl).unwrap();

    let queue_json = serde_json::json!({
        "queue": {
            "slots": [{
                "nzo_id": "nzo_unv_1",
                "filename": "job_unverified",
                "status": "Paused"
            }]
        }
    })
    .to_string();

    let store = StateStore::open(dir.path().join("state.sqlite")).unwrap();
    let dl_dir = dir.path().join("nzbrush_inc");
    let (jobs, files, warns) =
        import_legacy_queue_json_detailed(&store, &dl_dir, &queue_json, Some(&legacy_root))
            .unwrap();
    assert_eq!(jobs, 1);
    assert_eq!(files, 5);
    assert!(warns.is_empty());

    let job_files = store.get_job_files("nzo_unv_1").unwrap();
    for (fidx, jf) in job_files.iter().enumerate().take(4) {
        assert!(
            !jf.completed,
            "file index {fidx} must NOT be marked completed"
        );
        let segs = store.get_file_segments("nzo_unv_1", fidx).unwrap();
        assert!(
            segs.iter().all(|s| s.state == SegmentState::Pending),
            "file index {fidx} segments must remain Pending"
        );
    }

    // active_mixed.bin: seg 1 (valid CRC) and seg 3 (on_disk=true, crc=None) Verified;
    // seg 2 (bad CRC) and seg 4 (on_disk=false, crc=None) Pending.
    assert!(!job_files[4].completed);
    let mix_segs = store.get_file_segments("nzo_unv_1", 4).unwrap();
    assert_eq!(mix_segs[0].state, SegmentState::Verified);
    assert_eq!(mix_segs[1].state, SegmentState::Pending);
    assert_eq!(mix_segs[2].state, SegmentState::Verified);
    assert_eq!(mix_segs[3].state, SegmentState::Pending);
}

#[test]
fn test_legacy_schedlines_quoted_and_multi_entry_migration() {
    let dir = tempdir().unwrap();

    let assert_sched = |s: &ScheduleItem,
                        enabled: bool,
                        hour: u8,
                        minute: u8,
                        days: &[u8],
                        expected_action: &ScheduleAction| {
        assert_eq!(s.enabled, enabled);
        assert_eq!(s.hour, hour);
        assert_eq!(s.minute, minute);
        assert_eq!(s.days, days);
        assert_eq!(
            std::mem::discriminant(&s.action),
            std::mem::discriminant(expected_action)
        );
        if let (ScheduleAction::SpeedLimit { bps }, ScheduleAction::SpeedLimit { bps: exp_bps }) =
            (&s.action, expected_action)
        {
            assert_eq!(bps, exp_bps);
        }
    };

    // Single quoted entry with trailing space and trailing comma
    let ini_single = "[misc]\nschedlines = \"1 33 3 1234567 pause \",\n";
    let (cfg1, rep1) = import_legacy_ini(ini_single, dir.path().join("s1")).unwrap();
    assert!(rep1.warnings.is_empty());
    assert_eq!(rep1.imported_schedules, 1);
    assert_eq!(cfg1.schedules.len(), 1);
    assert_sched(
        &cfg1.schedules[0],
        true,
        3,
        33,
        &[1, 2, 3, 4, 5, 6, 7],
        &ScheduleAction::PauseDownload,
    );

    // Multiple quoted entries
    let ini_multi = "\
[misc]
bandwidth_max = 10M
schedlines = \"1 33 3 1234567 pause \", \"0 15 22 12345 speedlimit 2M\", \"1 0 6 * resume_all\", \"1 30 12 * speedlimit 50%\", \"0 45 23 67 pause_all\",
";
    let (cfg2, rep2) = import_legacy_ini(ini_multi, dir.path().join("s2")).unwrap();
    assert!(rep2.warnings.is_empty());
    assert_eq!(rep2.imported_schedules, 5);
    assert_eq!(cfg2.schedules.len(), 5);
    for (idx, (en, hr, min, days, act)) in [
        (
            true,
            3,
            33,
            &[1u8, 2, 3, 4, 5, 6, 7][..],
            ScheduleAction::PauseDownload,
        ),
        (
            false,
            22,
            15,
            &[1, 2, 3, 4, 5][..],
            ScheduleAction::SpeedLimit {
                bps: 2 * 1024 * 1024,
            },
        ),
        (true, 6, 0, &[][..], ScheduleAction::ResumeDownload),
        (
            true,
            12,
            30,
            &[][..],
            ScheduleAction::SpeedLimit {
                bps: 5 * 1024 * 1024,
            },
        ),
        (false, 23, 45, &[6, 7][..], ScheduleAction::PauseDownload),
    ]
    .into_iter()
    .enumerate()
    {
        assert_sched(&cfg2.schedules[idx], en, hr, min, days, &act);
    }

    // Existing 4-token `schedules =` format remains supported
    let ini_legacy4 = "[misc]\nschedules = 0 22 * speedlimit 500K, 30 7 12345 resume\n";
    let (cfg3, rep3) = import_legacy_ini(ini_legacy4, dir.path().join("s3")).unwrap();
    assert!(rep3.warnings.is_empty());
    assert_eq!(rep3.imported_schedules, 2);
    assert_sched(
        &cfg3.schedules[0],
        true,
        22,
        0,
        &[],
        &ScheduleAction::SpeedLimit { bps: 500 * 1024 },
    );
    assert_sched(
        &cfg3.schedules[1],
        true,
        7,
        30,
        &[1, 2, 3, 4, 5],
        &ScheduleAction::ResumeDownload,
    );
}

#[test]
fn test_optional_external_snapshot_migration_if_env_set() {
    let Ok(queue_json_path) = std::env::var("NZBRUSH_TEST_LEGACY_QUEUE_JSON") else {
        return;
    };
    let Ok(legacy_inc_dir) = std::env::var("NZBRUSH_TEST_LEGACY_INCOMPLETE_DIR") else {
        return;
    };
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.sqlite")).unwrap();
    let dl_dir = dir.path().join("incomplete");
    let json_text = std::fs::read_to_string(&queue_json_path).unwrap();
    let (jobs, files, warns) = import_legacy_queue_json_detailed(
        &store,
        &dl_dir,
        &json_text,
        Some(Path::new(&legacy_inc_dir)),
    )
    .unwrap();
    assert!(jobs >= 1);
    assert!(files >= 1);
    assert!(warns.is_empty(), "Unexpected warnings: {warns:?}");

    for job in store.list_active_jobs().unwrap() {
        let left = job.bytes_total.saturating_sub(job.bytes_downloaded);
        let mbleft = left as f64 / 1_048_576.0;
        let job_files = store.get_job_files(&job.nzo_id).unwrap();
        let mut verified_total = 0usize;
        let mut pending_total = 0usize;
        for jf in &job_files {
            let segs = store.get_file_segments(&job.nzo_id, jf.file_index).unwrap();
            let v = segs
                .iter()
                .filter(|s| s.state == SegmentState::Verified)
                .count();
            verified_total += v;
            pending_total += segs.len() - v;
            if v > 0 {
                let recs = store
                    .get_verified_segments_for_file(&job.nzo_id, jf.file_index)
                    .unwrap();
                assert_eq!(
                    recs.len(),
                    v,
                    "All verified segments must have full offset/crc32"
                );
                let mut asm = FileAssembler::new(
                    job.work_dir.join(&jf.filename),
                    true,
                    64 * 1024 * 1024,
                    Arc::new(StorageMetrics::default()),
                );
                let rep = asm
                    .reconcile_from_disk(jf.actual_total_size, jf.declared_crc32, recs)
                    .unwrap();
                assert_eq!(rep.kept_segments.len(), v);
                assert!(rep.invalidated_segments.is_empty());
            }
        }
        eprintln!(
            "SNAPSHOT JOB name={} status={:?} mb={:.2} mbleft={:.2} verified={} pending={}",
            job.name,
            job.status,
            job.bytes_total as f64 / 1_048_576.0,
            mbleft,
            verified_total,
            pending_total
        );
    }
}

#[test]
fn test_parse_size_or_bps_strict_units_and_rejections() {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    assert_eq!(parse_size_or_bps_strict("0"), Some(0));
    assert_eq!(parse_size_or_bps_strict("12345"), Some(12345));
    assert_eq!(parse_size_or_bps_strict("512B"), Some(512));
    assert_eq!(parse_size_or_bps_strict("64K"), Some(64 * KIB));
    assert_eq!(parse_size_or_bps_strict("64KB"), Some(64 * KIB));
    assert_eq!(parse_size_or_bps_strict("64KiB"), Some(64 * KIB));
    assert_eq!(parse_size_or_bps_strict("128M"), Some(128 * MIB));
    assert_eq!(parse_size_or_bps_strict("128MB"), Some(128 * MIB));
    assert_eq!(parse_size_or_bps_strict("128MiB"), Some(128 * MIB));
    assert_eq!(parse_size_or_bps_strict("500G"), Some(500 * GIB));
    assert_eq!(parse_size_or_bps_strict("500GB"), Some(500 * GIB));
    assert_eq!(parse_size_or_bps_strict("500GiB"), Some(500 * GIB));
    assert_eq!(parse_size_or_bps_strict("1T"), Some(TIB));
    assert_eq!(parse_size_or_bps_strict("1TB"), Some(TIB));
    assert_eq!(parse_size_or_bps_strict("1TiB"), Some(TIB));
    assert_eq!(parse_size_or_bps_strict("1.5G"), Some(GIB + 512 * MIB));
    assert_eq!(parse_size_or_bps_strict(" 0.5 tb "), Some(512 * GIB));
    assert_eq!(
        parse_size_or_bps_strict(&u64::MAX.to_string()),
        Some(u64::MAX)
    );

    for bad in [
        "",
        "   ",
        "-5G",
        "-0",
        "+5G",
        "50%",
        "invalid",
        "bad",
        "100XB",
        "1.5",
        "NaN",
        "NaNG",
        "infG",
        "-infM",
        "16777216TB",
        "16777216.0TB",
        "18446744073709551616",
    ] {
        assert_eq!(
            parse_size_or_bps_strict(bad),
            None,
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn test_quota_and_bandwidth_strict_ini_import_and_warnings() {
    let dir = tempdir().unwrap();
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    // 1. Valid 1TB and 500GiB parse accurately.
    let (cfg_tb, rep_tb) =
        import_legacy_ini("[misc]\nquota_size = 1TB\n", dir.path().join("tb")).unwrap();
    assert_eq!(cfg_tb.quota_size_bytes, TIB);
    assert!(rep_tb.imported_keys.iter().any(|k| k == "quota_size"));
    assert!(rep_tb.warnings.is_empty());

    let (cfg_gib, rep_gib) =
        import_legacy_ini("[misc]\nquota_size = 500GiB\n", dir.path().join("gib")).unwrap();
    assert_eq!(cfg_gib.quota_size_bytes, 500 * GIB);
    assert!(rep_gib.imported_keys.iter().any(|k| k == "quota_size"));
    assert!(rep_gib.warnings.is_empty());

    // 2. Explicit 0 disables quota and marks imported.
    let (cfg_zero, rep_zero) =
        import_legacy_ini("[misc]\nquota_size = 0\n", dir.path().join("zero")).unwrap();
    assert_eq!(cfg_zero.quota_size_bytes, 0);
    assert!(rep_zero.imported_keys.iter().any(|k| k == "quota_size"));
    assert!(rep_zero.warnings.is_empty());

    // 3. Empty quota_size is skipped without warning and without marking imported.
    let (cfg_empty, rep_empty) =
        import_legacy_ini("[misc]\nquota_size = \n", dir.path().join("empty")).unwrap();
    assert_eq!(cfg_empty.quota_size_bytes, 0);
    assert!(!rep_empty.imported_keys.iter().any(|k| k == "quota_size"));
    assert!(rep_empty.warnings.is_empty());

    // 4. Invalid quota_size values do NOT mark imported and emit warnings.
    for bad in ["50%", "invalid", "-5G", "16777216TB"] {
        let ini = format!("[misc]\nquota_size = {bad}\n");
        let (cfg_bad, rep_bad) =
            import_legacy_ini(&ini, dir.path().join(format!("bad_{bad}"))).unwrap();
        assert_eq!(cfg_bad.quota_size_bytes, 0);
        assert!(
            !rep_bad.imported_keys.iter().any(|k| k == "quota_size"),
            "invalid quota_size '{bad}' must not be in imported_keys"
        );
        assert!(
            rep_bad.warnings.iter().any(|w| w.contains("quota_size")),
            "invalid quota_size '{bad}' must emit a warning, got: {:?}",
            rep_bad.warnings
        );
    }

    // 5. Invalid quota_size_bytes preserves an already-parsed quota_size and emits warning.
    let (cfg_keep, rep_keep) = import_legacy_ini(
        "[misc]\nquota_size = 100G\nquota_size_bytes = 50%\n",
        dir.path().join("keep"),
    )
    .unwrap();
    assert_eq!(cfg_keep.quota_size_bytes, 100 * GIB);
    assert!(rep_keep.imported_keys.iter().any(|k| k == "quota_size"));
    assert!(rep_keep
        .warnings
        .iter()
        .any(|w| w.contains("quota_size_bytes")));

    // 6. Unrecognized quota_period does NOT overwrite/mark imported and emits warning.
    let (cfg_qp, rep_qp) =
        import_legacy_ini("[misc]\nquota_period = yearly\n", dir.path().join("qp")).unwrap();
    assert_eq!(cfg_qp.quota_period, QuotaPeriod::None);
    assert!(!rep_qp.imported_keys.iter().any(|k| k == "quota_period"));
    assert!(rep_qp.warnings.iter().any(|w| w.contains("quota_period")));

    // 7. Invalid bandwidth_max does NOT mark imported and emits warning.
    let (cfg_bw, rep_bw) =
        import_legacy_ini("[misc]\nbandwidth_max = 50%\n", dir.path().join("bw")).unwrap();
    assert_eq!(cfg_bw.bandwidth_max_bps, 0);
    assert!(!rep_bw
        .imported_keys
        .iter()
        .any(|k| k == "bandwidth_max_bps"));
    assert!(rep_bw.warnings.iter().any(|w| w.contains("bandwidth_max")));
}

#[test]
fn import_download_switches_and_disk_limits() {
    let ini = "[misc]
start_paused = 1
rss_filenames = 1
max_url_retries = 0
size_limit = 4.5G
download_free = 2G
complete_free = 500M
replace_underscores = 1
auto_disconnect = 0
enable_all_par = 1
direct_write = 0
new_nzb_on_failure = 1";
    let (cfg, report) = super::import_legacy_ini(ini, "data".into()).unwrap();
    assert_eq!(cfg.size_limit, 4608 << 20);
    assert_eq!(cfg.complete_free, 500 << 20);
    assert_eq!(cfg.min_free_space_bytes, 2 << 30);
    assert_eq!(cfg.max_url_retries, 0);
    assert!(cfg.start_paused && cfg.rss_filenames && cfg.replace_underscores);
    assert!(!cfg.disconnect_on_empty_queue && !cfg.direct_write);
    assert!(cfg.enable_all_par && cfg.new_nzb_on_failure);
    assert!(report
        .imported_keys
        .iter()
        .any(|k| k == "disconnect_on_empty_queue"));
}

#[test]
fn extension_mode_and_action_are_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg,report)=import_legacy_ini("[misc]\nunwanted_extensions_mode = 1\naction_on_unwanted_extensions = 2\nunwanted_extensions = mkv, srt\nquota_period = x\n",dir.path().to_owned()).unwrap();
    assert!(cfg.extension_allowlist);
    assert_eq!(
        cfg.unwanted_extensions_mode,
        crate::config::UnwantedExtAction::Fail
    );
    assert_eq!(cfg.unwanted_extensions, ["mkv", "srt"]);
    assert_eq!(cfg.quota_period, QuotaPeriod::Manual);
    assert!(report
        .imported_keys
        .iter()
        .any(|k| k == "extension_allowlist"));
}

#[test]
fn import_legacy_switches_preserves_enum_codes_and_rejects_bad_values() {
    use crate::config::{DupAction, EncryptedArchivePolicy};
    for (code, expected) in [
        (0, DupAction::Off),
        (1, DupAction::Ignore),
        (2, DupAction::Pause),
        (3, DupAction::Fail),
        (4, DupAction::Tag),
    ] {
        let ini = format!("[misc]\nno_dupes={code}\nno_smart_dupes={code}\nno_series_dupes={code}");
        let (cfg, report) = import_legacy_ini(&ini, "data".into()).unwrap();
        assert_eq!(
            [cfg.no_dupes, cfg.no_smart_dupes, cfg.no_series_dupes],
            [expected; 3]
        );
        assert_eq!(report.imported_keys.len(), 3);
    }
    let (cfg, report) = import_legacy_ini("[misc]\npause_on_pwrar=2\nignore_samples=1\npropagation_delay=42\ndirscan_speed=15\npar2_threads=4", "data".into()).unwrap();
    assert_eq!(cfg.pause_on_pwrar, EncryptedArchivePolicy::Abort);
    assert_eq!(
        (
            cfg.ignore_samples,
            cfg.propagation_delay_mins,
            cfg.watch_dir_scan_secs,
            cfg.par2_threads
        ),
        (1, 42, 15, 4)
    );
    assert_eq!(report.imported_keys.len(), 5);
    let (_, report) = import_legacy_ini("[misc]\nno_dupes=5\nno_smart_dupes=-1\npause_on_pwrar=3\nignore_samples=3\npropagation_delay=-5\ndirscan_speed=0\npar2_threads=99999999999\nquota_period=SENTINEL\nflat_unpack=bogus\npre_check=\nallow_incomplete_nzb=oops", "data".into()).unwrap();
    assert!(report.imported_keys.is_empty());
    assert!(!report.warnings.join(" ").contains("SENTINEL"));
}

#[test]
fn import_legacy_pattern_lists_keep_quoted_commas_and_skip_incomplete_policies() {
    let ini = r#"[misc]
cleanup_list = "*.tmp", "covers/a,b.jpg", Thumbs.db,
quick_check_ext_ignore = .NFO, ".Sfv", srr,
api_logging = on
history_retention_option = all
"#;
    let (cfg, report) = import_legacy_ini(ini, "data".into()).unwrap();
    assert_eq!(cfg.cleanup_list, ["*.tmp", "covers/a,b.jpg", "Thumbs.db"]);
    assert_eq!(cfg.quick_check_ext_ignore, ["nfo", "sfv", "srr"]);
    assert!(cfg.logging.api_logging);
    assert_eq!(cfg.history_retention, "all");
    assert_eq!(report.imported_keys.len(), 4);
    let ini = "[misc]\ncleanup_list = \"*.tmp,*.jpg\nquick_check_ext_ignore = https://example.invalid/?apikey=SECRET\napi_logging=2\nhistory_retention_option=days-archive";
    let (_, report) = import_legacy_ini(ini, "data".into()).unwrap();
    assert!(report.imported_keys.is_empty());
    assert!(!report.warnings.join(" ").contains("SECRET"));
}

#[test]
fn legacy_security_exceptions_are_reported_without_exposing_values() {
    let dir = tempdir().unwrap();
    let flags = [
        "allow_old_ssl_tls",
        "enable_https_verification",
        "x_frame_options",
        "verify_xff_header",
        "overwrite_files",
    ];
    let (_,report)=import_legacy_ini("[misc]\nallow_old_ssl_tls=1\nenable_https_verification=0\nx_frame_options=0\nverify_xff_header=0\noverwrite_files=1\n",dir.path().to_owned()).unwrap();
    for key in flags {
        assert!(
            report.warnings.iter().any(|msg| msg.starts_with(key)),
            "{key}"
        );
        assert!(!report.imported_keys.iter().any(|s| s == key));
    }
}
