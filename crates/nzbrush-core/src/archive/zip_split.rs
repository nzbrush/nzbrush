use super::io_helpers::{
    parse_z_split_volume_path, parse_zip_volume_path, strip_split_volume_dedup_suffix,
};
use super::sevenz::{MultiVolumeReader, VolumeReadFault};
use std::collections::{BTreeMap, HashSet};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];
const ZIP64_LOCATOR_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];
const CD_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const MAX_SPLIT_ZIP_CD_BYTES: u64 = 64 * 1024 * 1024;

pub(super) enum ZipVolumePlan {
    Concatenated {
        slots: Vec<Vec<PathBuf>>,
        all_source_volumes: Vec<PathBuf>,
    },
    PkwareMultiDisk {
        slots: Vec<Vec<PathBuf>>,
        all_source_volumes: Vec<PathBuf>,
    },
}

impl ZipVolumePlan {
    pub(super) fn primary_volumes(&self) -> Vec<PathBuf> {
        let slots = match self {
            Self::Concatenated { slots, .. } | Self::PkwareMultiDisk { slots, .. } => slots,
        };
        slots.iter().map(|s| s[0].clone()).collect()
    }

    pub(super) fn slots(&self) -> &[Vec<PathBuf>] {
        match self {
            Self::Concatenated { slots, .. } | Self::PkwareMultiDisk { slots, .. } => slots,
        }
    }

    pub(super) fn all_source_volumes(&self) -> &[PathBuf] {
        match self {
            Self::Concatenated {
                all_source_volumes, ..
            }
            | Self::PkwareMultiDisk {
                all_source_volumes, ..
            } => all_source_volumes,
        }
    }

    pub(super) fn is_pkware_multidisk(&self) -> bool {
        matches!(self, Self::PkwareMultiDisk { .. })
    }
}

fn split_volume_dedup_rank(path: &Path) -> usize {
    path.file_name()
        .and_then(|s| s.to_str())
        .and_then(strip_split_volume_dedup_suffix)
        .map_or(0, |(_, rank)| rank)
}

fn single_zip_stem_and_dedup_rank(path: &Path) -> Option<(&str, usize)> {
    let fname = path.file_name()?.to_str()?;
    let (before_ext, ext) = fname.rsplit_once('.')?;
    if before_ext.is_empty() || !ext.eq_ignore_ascii_case("zip") {
        return None;
    }
    if let Some((stem, counter)) = before_ext.rsplit_once('.') {
        if !stem.is_empty()
            && !counter.is_empty()
            && !counter.starts_with('0')
            && counter.bytes().all(|b| b.is_ascii_digit())
        {
            if let Ok(rank) = counter.parse::<usize>() {
                if rank >= 1 {
                    return Some((stem, rank));
                }
            }
        }
    }
    Some((before_ext, 0))
}

pub(super) fn discover_zip_volume_plan(
    entrypoint: &Path,
    all_files: &[PathBuf],
) -> std::result::Result<ZipVolumePlan, String> {
    let ep_dir = entrypoint.parent();

    // 1. Byte-split `.zip.01` / `.zip.001` (+ dedup `.zip.1.001` / `.zip.001.1`).
    if let Some((ep_base, _)) = parse_zip_volume_path(entrypoint) {
        let any_existing = entrypoint.exists()
            || all_files.iter().any(|p| {
                p.parent() == ep_dir
                    && p.exists()
                    && parse_zip_volume_path(p)
                        .is_some_and(|(b, _)| b.eq_ignore_ascii_case(ep_base))
            });

        let mut seen_paths = HashSet::new();
        let mut by_number: BTreeMap<u32, Vec<(usize, PathBuf)>> = BTreeMap::new();
        for cand in std::iter::once(entrypoint).chain(all_files.iter().map(PathBuf::as_path)) {
            if cand.parent() != ep_dir {
                continue;
            }
            if any_existing && !cand.exists() {
                continue;
            }
            let Some((cand_base, vol_num)) = parse_zip_volume_path(cand) else {
                continue;
            };
            if !cand_base.eq_ignore_ascii_case(ep_base) {
                continue;
            }
            let pb = cand.to_path_buf();
            if seen_paths.insert(pb.clone()) {
                by_number
                    .entry(vol_num)
                    .or_default()
                    .push((split_volume_dedup_rank(cand), pb));
            }
        }

        let mut slots = Vec::with_capacity(by_number.len());
        let mut all_source_volumes = Vec::new();
        for (expected, (&vol_num, cands)) in (1u32..).zip(by_number.iter_mut()) {
            if expected != vol_num {
                return Err(format!(
                    "ZIP archive '{ep_base}' is missing volume {expected}"
                ));
            }
            cands.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            if cands.iter().filter(|(rank, _)| *rank == 0).count() > 1 {
                return Err(format!(
                    "ZIP archive '{ep_base}' has duplicate volume {vol_num}"
                ));
            }
            let slot_paths: Vec<PathBuf> = cands.iter().map(|(_, p)| p.clone()).collect();
            all_source_volumes.extend(slot_paths.iter().cloned());
            slots.push(slot_paths);
        }

        return Ok(ZipVolumePlan::Concatenated {
            slots,
            all_source_volumes,
        });
    }

    // 2. PKWARE / WinZip `.z01`, `.z02`, ..., `.zip` spanned/split archives.
    if let Some((ep_raw_stem, ep_rank)) = single_zip_stem_and_dedup_rank(entrypoint) {
        let full_stem = entrypoint
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(ep_raw_stem);

        let collect_z_companions = |target_stem: &str| -> BTreeMap<u32, Vec<(usize, PathBuf)>> {
            let mut seen = HashSet::new();
            let mut map: BTreeMap<u32, Vec<(usize, PathBuf)>> = BTreeMap::new();
            for cand in all_files {
                if cand.parent() != ep_dir || !cand.exists() {
                    continue;
                }
                let Some((z_stem, vol_num, dedup_opt)) = parse_z_split_volume_path(cand) else {
                    continue;
                };
                if !z_stem.eq_ignore_ascii_case(target_stem) {
                    continue;
                }
                if seen.insert(cand.clone()) {
                    map.entry(vol_num)
                        .or_default()
                        .push((dedup_opt.unwrap_or(0), cand.clone()));
                }
            }
            map
        };

        let mut chosen_stem = full_stem;
        let mut by_number = collect_z_companions(full_stem);
        if by_number.is_empty() && ep_rank > 0 && !ep_raw_stem.eq_ignore_ascii_case(full_stem) {
            let alt = collect_z_companions(ep_raw_stem);
            if !alt.is_empty() {
                chosen_stem = ep_raw_stem;
                by_number = alt;
            }
        }

        if !by_number.is_empty() {
            let mut slots = Vec::with_capacity(by_number.len() + 1);
            let mut all_source_volumes = Vec::new();
            for (expected, (&vol_num, cands)) in (1u32..).zip(by_number.iter_mut()) {
                if expected != vol_num {
                    return Err(format!(
                        "Split ZIP archive '{chosen_stem}.zip' is missing volume .z{expected:02}"
                    ));
                }
                cands.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                if cands.iter().filter(|(rank, _)| *rank == 0).count() > 1 {
                    return Err(format!(
                        "Split ZIP archive '{chosen_stem}.zip' has duplicate volume .z{vol_num:02}"
                    ));
                }
                let slot_paths: Vec<PathBuf> = cands.iter().map(|(_, p)| p.clone()).collect();
                all_source_volumes.extend(slot_paths.iter().cloned());
                slots.push(slot_paths);
            }

            let mut final_cands: Vec<(usize, PathBuf)> = Vec::new();
            let mut seen_final = HashSet::new();
            if entrypoint.exists() || !all_files.iter().any(|p| p.exists()) {
                seen_final.insert(entrypoint.to_path_buf());
                final_cands.push((
                    if chosen_stem.eq_ignore_ascii_case(full_stem) {
                        0
                    } else {
                        ep_rank
                    },
                    entrypoint.to_path_buf(),
                ));
            }
            for cand in all_files {
                if cand.parent() != ep_dir || !cand.exists() {
                    continue;
                }
                if let Some((c_stem, c_rank)) = single_zip_stem_and_dedup_rank(cand) {
                    let cand_full = cand.file_stem().and_then(|s| s.to_str()).unwrap_or(c_stem);
                    let rank_opt = if cand_full.eq_ignore_ascii_case(chosen_stem) {
                        Some(0)
                    } else if c_rank > 0 && c_stem.eq_ignore_ascii_case(chosen_stem) {
                        Some(c_rank)
                    } else {
                        None
                    };
                    if let Some(r) = rank_opt {
                        if seen_final.insert(cand.clone()) {
                            final_cands.push((r, cand.clone()));
                        }
                    }
                }
            }
            if final_cands.is_empty() {
                final_cands.push((0, entrypoint.to_path_buf()));
            }
            final_cands.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let final_paths: Vec<PathBuf> = final_cands.into_iter().map(|(_, p)| p).collect();
            all_source_volumes.extend(final_paths.iter().cloned());
            slots.push(final_paths);

            return Ok(ZipVolumePlan::PkwareMultiDisk {
                slots,
                all_source_volumes,
            });
        }
    }

    Ok(ZipVolumePlan::Concatenated {
        slots: vec![vec![entrypoint.to_path_buf()]],
        all_source_volumes: vec![entrypoint.to_path_buf()],
    })
}

pub(super) enum SplitZipOpenError {
    Io(std::io::Error),
    Corrupt(String),
}

/// Seekable reader supporting both byte-split concatenated ZIPs and PKWARE multi-disk
/// `.z01`..`.zNN` + `.zip` archives with O(Central Directory) memory overhead.
pub(super) struct SplitZipReader {
    inner: MultiVolumeReader,
    patched_tail: Option<(u64, Vec<u8>)>,
    virtual_len: u64,
    pos: u64,
}

impl SplitZipReader {
    pub(super) fn open_concatenated(volumes: &[PathBuf]) -> std::io::Result<Self> {
        let inner = MultiVolumeReader::open(volumes)?;
        let virtual_len = inner.total_len();
        Ok(Self {
            inner,
            patched_tail: None,
            virtual_len,
            pos: 0,
        })
    }

    pub(super) fn open_pkware_multidisk(
        volumes: &[PathBuf],
    ) -> std::result::Result<Self, SplitZipOpenError> {
        let mut inner = MultiVolumeReader::open(volumes).map_err(SplitZipOpenError::Io)?;
        let fault = inner.fault_handle();
        let map_io = |e: std::io::Error| -> SplitZipOpenError {
            match fault.lock().unwrap_or_else(|p| p.into_inner()).take() {
                Some(VolumeReadFault::PrematureEof(msg)) => SplitZipOpenError::Corrupt(msg),
                Some(f @ VolumeReadFault::Io { .. }) => SplitZipOpenError::Io(f.to_io_error()),
                None if e.kind() == ErrorKind::UnexpectedEof => {
                    SplitZipOpenError::Corrupt(format!("Truncated split ZIP volume: {e}"))
                }
                None => SplitZipOpenError::Io(e),
            }
        };

        let disk_starts = inner.volume_starts().to_vec();
        let num_disks = disk_starts.len();
        let total_len = inner.total_len();
        if total_len < 22 {
            return Err(SplitZipOpenError::Corrupt(
                "Split ZIP archive is smaller than 22-byte EOCD record".into(),
            ));
        }

        let search_len = total_len.min(65536 + 22 + 20 + 128) as usize;
        let search_start = total_len - search_len as u64;
        inner
            .seek(SeekFrom::Start(search_start))
            .map_err(&map_io)?;
        let mut tail_buf = vec![0u8; search_len];
        inner.read_exact(&mut tail_buf).map_err(&map_io)?;

        let mut eocd_rel_opt = None;
        for i in (0..=search_len - 22).rev() {
            if tail_buf[i..i + 4] == EOCD_SIG {
                let comment_len = u16::from_le_bytes([tail_buf[i + 20], tail_buf[i + 21]]) as usize;
                if i + 22 + comment_len == search_len {
                    eocd_rel_opt = Some(i);
                    break;
                }
            }
        }
        let Some(eocd_rel) = eocd_rel_opt else {
            return Err(SplitZipOpenError::Corrupt(
                "Split ZIP archive is missing End of Central Directory record".into(),
            ));
        };

        let eocd_abs = search_start + eocd_rel as u64;
        let eocd = &tail_buf[eocd_rel..];
        let mut eocd_disk = u16::from_le_bytes([eocd[4], eocd[5]]) as u64;
        let mut cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]) as u64;
        let mut total_entries = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
        let mut cd_size = u32::from_le_bytes(eocd[12..16].try_into().unwrap()) as u64;
        let mut cd_offset = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64;
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;
        let comment = eocd[22..22 + comment_len].to_vec();

        if eocd_rel >= 20 && tail_buf[eocd_rel - 20..eocd_rel - 16] == ZIP64_LOCATOR_SIG {
            let loc = &tail_buf[eocd_rel - 20..eocd_rel];
            let z64_disk = u32::from_le_bytes(loc[4..8].try_into().unwrap()) as usize;
            let z64_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            let z64_total_disks = u32::from_le_bytes(loc[16..20].try_into().unwrap()) as usize;
            if z64_total_disks != 0 && z64_total_disks != num_disks {
                return Err(SplitZipOpenError::Corrupt(format!(
                    "Split ZIP64 archive expects {z64_total_disks} disk(s), found {num_disks}"
                )));
            }
            if z64_disk >= num_disks {
                return Err(SplitZipOpenError::Corrupt(format!(
                    "Split ZIP64 EOCD disk index {z64_disk} exceeds volume count {num_disks}"
                )));
            }
            let z64_abs = disk_starts[z64_disk].checked_add(z64_off).ok_or_else(|| {
                SplitZipOpenError::Corrupt("Split ZIP64 EOCD offset overflow".into())
            })?;
            if z64_abs.saturating_add(56) > total_len {
                return Err(SplitZipOpenError::Corrupt(
                    "Split ZIP64 EOCD record is truncated".into(),
                ));
            }
            inner.seek(SeekFrom::Start(z64_abs)).map_err(&map_io)?;
            let mut z64 = [0u8; 56];
            inner.read_exact(&mut z64).map_err(&map_io)?;
            if z64[0..4] != ZIP64_EOCD_SIG {
                return Err(SplitZipOpenError::Corrupt(
                    "Split ZIP64 EOCD signature mismatch".into(),
                ));
            }
            eocd_disk = u32::from_le_bytes(z64[16..20].try_into().unwrap()) as u64;
            cd_disk = u32::from_le_bytes(z64[20..24].try_into().unwrap()) as u64;
            total_entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
            cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
            cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
        }

        if eocd_disk.saturating_add(1) != num_disks as u64 {
            return Err(SplitZipOpenError::Corrupt(format!(
                "Split ZIP archive expects {} disk(s) (EOCD disk {}), found {num_disks} volume(s)",
                eocd_disk.saturating_add(1),
                eocd_disk
            )));
        }
        if cd_disk >= num_disks as u64 {
            return Err(SplitZipOpenError::Corrupt(format!(
                "Split ZIP Central Directory disk {cd_disk} exceeds volume count {num_disks}"
            )));
        }
        if cd_size > MAX_SPLIT_ZIP_CD_BYTES {
            return Err(SplitZipOpenError::Corrupt(format!(
                "Split ZIP Central Directory ({cd_size} bytes) exceeds safety limit"
            )));
        }

        let virtual_cd_offset = disk_starts[cd_disk as usize]
            .checked_add(cd_offset)
            .ok_or_else(|| {
                SplitZipOpenError::Corrupt("Split ZIP Central Directory offset overflow".into())
            })?;
        let virtual_cd_end = virtual_cd_offset.checked_add(cd_size).ok_or_else(|| {
            SplitZipOpenError::Corrupt("Split ZIP Central Directory end overflow".into())
        })?;
        if virtual_cd_end > eocd_abs {
            return Err(SplitZipOpenError::Corrupt(
                "Split ZIP Central Directory overlaps End of Central Directory".into(),
            ));
        }

        inner
            .seek(SeekFrom::Start(virtual_cd_offset))
            .map_err(&map_io)?;
        let mut raw_cd = vec![0u8; cd_size as usize];
        inner.read_exact(&mut raw_cd).map_err(&map_io)?;

        let new_cd = rewrite_split_central_directory(&raw_cd, total_entries, &disk_starts)?;
        let new_cd_size = new_cd.len() as u64;
        let need_zip64 = total_entries >= u16::MAX as u64
            || new_cd_size >= u32::MAX as u64
            || virtual_cd_offset >= u32::MAX as u64;

        let mut rebuilt = Vec::with_capacity(new_cd.len() + 128 + comment.len());
        rebuilt.extend_from_slice(&new_cd);
        if need_zip64 {
            let z64_eocd_pos = virtual_cd_offset + new_cd_size;
            rebuilt.extend_from_slice(&ZIP64_EOCD_SIG);
            rebuilt.extend_from_slice(&44u64.to_le_bytes()); // remaining size of ZIP64 EOCD
            rebuilt.extend_from_slice(&45u16.to_le_bytes()); // version made by (4.5)
            rebuilt.extend_from_slice(&45u16.to_le_bytes()); // version needed (4.5)
            rebuilt.extend_from_slice(&0u32.to_le_bytes()); // disk number = 0
            rebuilt.extend_from_slice(&0u32.to_le_bytes()); // cd start disk = 0
            rebuilt.extend_from_slice(&total_entries.to_le_bytes());
            rebuilt.extend_from_slice(&total_entries.to_le_bytes());
            rebuilt.extend_from_slice(&new_cd_size.to_le_bytes());
            rebuilt.extend_from_slice(&virtual_cd_offset.to_le_bytes());

            rebuilt.extend_from_slice(&ZIP64_LOCATOR_SIG);
            rebuilt.extend_from_slice(&0u32.to_le_bytes()); // disk with ZIP64 EOCD = 0
            rebuilt.extend_from_slice(&z64_eocd_pos.to_le_bytes());
            rebuilt.extend_from_slice(&1u32.to_le_bytes()); // total disks = 1
        }

        rebuilt.extend_from_slice(&EOCD_SIG);
        rebuilt.extend_from_slice(&0u16.to_le_bytes()); // number_of_this_disk = 0
        rebuilt.extend_from_slice(&0u16.to_le_bytes()); // disk_where_cd_starts = 0
        let entries_16 = total_entries.min(u16::MAX as u64) as u16;
        rebuilt.extend_from_slice(&entries_16.to_le_bytes());
        rebuilt.extend_from_slice(&entries_16.to_le_bytes());
        let cd_size_32 = new_cd_size.min(u32::MAX as u64) as u32;
        let cd_off_32 = virtual_cd_offset.min(u32::MAX as u64) as u32;
        rebuilt.extend_from_slice(&cd_size_32.to_le_bytes());
        rebuilt.extend_from_slice(&cd_off_32.to_le_bytes());
        rebuilt.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        rebuilt.extend_from_slice(&comment);

        let virtual_len = virtual_cd_offset + rebuilt.len() as u64;
        inner.seek(SeekFrom::Start(0)).map_err(&map_io)?;
        inner.clear_eof_flag();

        Ok(Self {
            inner,
            patched_tail: Some((virtual_cd_offset, rebuilt)),
            virtual_len,
            pos: 0,
        })
    }

    pub(super) fn fault_handle(&self) -> Arc<Mutex<Option<VolumeReadFault>>> {
        self.inner.fault_handle()
    }

    pub(super) fn eof_flag_handle(&self) -> Arc<AtomicBool> {
        self.inner.eof_flag_handle()
    }
}

fn rewrite_split_central_directory(
    raw_cd: &[u8],
    expected_entries: u64,
    disk_starts: &[u64],
) -> std::result::Result<Vec<u8>, SplitZipOpenError> {
    let num_disks = disk_starts.len();
    let mut out = Vec::with_capacity(raw_cd.len() + (expected_entries.min(4096) as usize) * 12);
    let mut cur = 0usize;
    let mut seen_entries = 0u64;

    while cur < raw_cd.len() {
        if cur + 46 > raw_cd.len() || raw_cd[cur..cur + 4] != CD_HEADER_SIG {
            return Err(SplitZipOpenError::Corrupt(
                "Split ZIP Central Directory entry header is corrupt or truncated".into(),
            ));
        }
        let comp_32 = u32::from_le_bytes(raw_cd[cur + 20..cur + 24].try_into().unwrap());
        let uncomp_32 = u32::from_le_bytes(raw_cd[cur + 24..cur + 28].try_into().unwrap());
        let fname_len = u16::from_le_bytes([raw_cd[cur + 28], raw_cd[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([raw_cd[cur + 30], raw_cd[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([raw_cd[cur + 32], raw_cd[cur + 33]]) as usize;
        let disk_16 = u16::from_le_bytes([raw_cd[cur + 34], raw_cd[cur + 35]]);
        let rel_off_32 = u32::from_le_bytes(raw_cd[cur + 42..cur + 46].try_into().unwrap());

        let entry_end = cur
            .checked_add(46)
            .and_then(|v| v.checked_add(fname_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| SplitZipOpenError::Corrupt("Split ZIP CD entry overflow".into()))?;
        if entry_end > raw_cd.len() {
            return Err(SplitZipOpenError::Corrupt(
                "Split ZIP Central Directory entry extends past CD boundary".into(),
            ));
        }

        let fname = &raw_cd[cur + 46..cur + 46 + fname_len];
        let extra = &raw_cd[cur + 46 + fname_len..cur + 46 + fname_len + extra_len];
        let entry_comment = &raw_cd[cur + 46 + fname_len + extra_len..entry_end];

        let mut entry_disk = disk_16 as u64;
        let mut entry_rel_off = rel_off_32 as u64;
        let mut z64_uncomp: Option<u64> = None;
        let mut z64_comp: Option<u64> = None;
        let mut other_extras = Vec::with_capacity(extra.len());

        let mut ex_pos = 0usize;
        while ex_pos + 4 <= extra.len() {
            let tag = u16::from_le_bytes([extra[ex_pos], extra[ex_pos + 1]]);
            let sz = u16::from_le_bytes([extra[ex_pos + 2], extra[ex_pos + 3]]) as usize;
            let body_start = ex_pos + 4;
            let body_end = (body_start + sz).min(extra.len());
            let body = &extra[body_start..body_end];
            if tag == 0x0001 {
                let mut bp = 0usize;
                if uncomp_32 == u32::MAX && bp + 8 <= body.len() {
                    z64_uncomp = Some(u64::from_le_bytes(body[bp..bp + 8].try_into().unwrap()));
                    bp += 8;
                }
                if comp_32 == u32::MAX && bp + 8 <= body.len() {
                    z64_comp = Some(u64::from_le_bytes(body[bp..bp + 8].try_into().unwrap()));
                    bp += 8;
                }
                if rel_off_32 == u32::MAX && bp + 8 <= body.len() {
                    entry_rel_off = u64::from_le_bytes(body[bp..bp + 8].try_into().unwrap());
                    bp += 8;
                }
                if disk_16 == u16::MAX && bp + 4 <= body.len() {
                    entry_disk = u32::from_le_bytes(body[bp..bp + 4].try_into().unwrap()) as u64;
                }
            } else {
                other_extras.extend_from_slice(&extra[ex_pos..body_end]);
            }
            ex_pos = body_end;
        }
        if ex_pos < extra.len() {
            other_extras.extend_from_slice(&extra[ex_pos..]);
        }

        if entry_disk >= num_disks as u64 {
            return Err(SplitZipOpenError::Corrupt(format!(
                "Split ZIP entry references disk {entry_disk}, but only {num_disks} volume(s) exist"
            )));
        }
        let abs_offset = disk_starts[entry_disk as usize]
            .checked_add(entry_rel_off)
            .ok_or_else(|| {
                SplitZipOpenError::Corrupt("Split ZIP local header offset overflow".into())
            })?;

        let need_z64_off = abs_offset >= u32::MAX as u64;
        let mut new_extra = Vec::with_capacity(other_extras.len() + 28);
        if z64_uncomp.is_some() || z64_comp.is_some() || need_z64_off {
            let mut z64_body = Vec::with_capacity(24);
            if let Some(u) = z64_uncomp {
                z64_body.extend_from_slice(&u.to_le_bytes());
            }
            if let Some(c) = z64_comp {
                z64_body.extend_from_slice(&c.to_le_bytes());
            }
            if need_z64_off {
                z64_body.extend_from_slice(&abs_offset.to_le_bytes());
            }
            new_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            new_extra.extend_from_slice(&(z64_body.len() as u16).to_le_bytes());
            new_extra.extend_from_slice(&z64_body);
        }
        new_extra.extend_from_slice(&other_extras);

        let mut hdr = [0u8; 46];
        hdr.copy_from_slice(&raw_cd[cur..cur + 46]);
        if need_z64_off && u16::from_le_bytes([hdr[6], hdr[7]]) < 45 {
            hdr[6..8].copy_from_slice(&45u16.to_le_bytes());
        }
        hdr[30..32].copy_from_slice(&(new_extra.len() as u16).to_le_bytes());
        hdr[34..36].copy_from_slice(&0u16.to_le_bytes()); // disk_number_start = 0
        let new_rel_32 = if need_z64_off {
            u32::MAX
        } else {
            abs_offset as u32
        };
        hdr[42..46].copy_from_slice(&new_rel_32.to_le_bytes());

        out.extend_from_slice(&hdr);
        out.extend_from_slice(fname);
        out.extend_from_slice(&new_extra);
        out.extend_from_slice(entry_comment);

        cur = entry_end;
        seen_entries += 1;
    }

    if seen_entries != expected_entries {
        return Err(SplitZipOpenError::Corrupt(format!(
            "Split ZIP Central Directory entry count mismatch (expected {expected_entries}, parsed {seen_entries})"
        )));
    }
    Ok(out)
}

impl Read for SplitZipReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.virtual_len {
            self.inner.mark_eof_reached();
            return Ok(0);
        }
        if let Some((tail_start, ref tail_bytes)) = self.patched_tail {
            if self.pos >= tail_start {
                let off = (self.pos - tail_start) as usize;
                let n = buf.len().min(tail_bytes.len().saturating_sub(off));
                buf[..n].copy_from_slice(&tail_bytes[off..off + n]);
                self.pos += n as u64;
                return Ok(n);
            }
            let max_disk = (buf.len() as u64).min(tail_start - self.pos) as usize;
            self.inner.seek(SeekFrom::Start(self.pos))?;
            let n = self.inner.read(&mut buf[..max_disk])?;
            self.pos += n as u64;
            return Ok(n);
        }

        self.inner.seek(SeekFrom::Start(self.pos))?;
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SplitZipReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::End(delta) => {
                if delta >= 0 {
                    self.virtual_len.checked_add(delta as u64).ok_or_else(|| {
                        std::io::Error::new(ErrorKind::InvalidInput, "ZIP seek overflow")
                    })?
                } else {
                    self.virtual_len
                        .checked_sub(delta.unsigned_abs())
                        .ok_or_else(|| {
                            std::io::Error::new(
                                ErrorKind::InvalidInput,
                                "cannot seek before start of ZIP archive",
                            )
                        })?
                }
            }
            SeekFrom::Current(delta) => {
                if delta >= 0 {
                    self.pos.checked_add(delta as u64).ok_or_else(|| {
                        std::io::Error::new(ErrorKind::InvalidInput, "ZIP seek overflow")
                    })?
                } else {
                    self.pos.checked_sub(delta.unsigned_abs()).ok_or_else(|| {
                        std::io::Error::new(
                            ErrorKind::InvalidInput,
                            "cannot seek before start of ZIP archive",
                        )
                    })?
                }
            }
        };
        self.pos = target;
        Ok(self.pos)
    }
}
