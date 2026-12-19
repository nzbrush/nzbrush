use super::super::archive_ops::has_explicit_archive_or_volume_ext;
use nzbrush_core::archive::detect_archive_format;
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Default)]
pub(in crate::postproc) struct Joined {
    pub staging: Option<tempfile::TempDir>,
    pub outputs: Vec<(PathBuf, PathBuf)>,
    pub sources: HashSet<PathBuf>,
}

// Both name.ts.001 and name.001.ts are MPEG-TS sets. The output type
// selects the user switch; the suffix pattern only groups compatible parts.
// Keep the naming schemes separate to avoid splicing unrelated recordings.
fn part(path: &Path, cfg: &Config) -> Option<(PathBuf, bool, u32)> {
    let name = path.file_name()?.to_str()?;
    let (base, ext) = name.rsplit_once('.')?;
    let ts_suffix = ext.eq_ignore_ascii_case("ts");
    let (stem, index) = if ts_suffix {
        base.rsplit_once('.')?
    } else {
        (base, ext)
    };
    if stem.trim().is_empty()
        || stem.starts_with('.')
        || stem.contains(['\\', ':'])
        || index.len() != 3
        || !index.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let target = if ts_suffix {
        path.with_file_name(format!("{stem}.{ext}"))
    } else {
        path.with_file_name(stem)
    };
    let ts = target
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ts"));
    if !(if ts {
        cfg.enable_tsjoin
    } else {
        cfg.enable_filejoin
    }) || has_explicit_archive_or_volume_ext(&target)
    {
        return None;
    }
    Some((target, ts_suffix, index.parse().ok()?))
}

pub(in crate::postproc) async fn assemble(
    work: &Path,
    candidates: &[(PathBuf, PathBuf)],
    cfg: &Config,
    cancel: Arc<AtomicBool>,
) -> Result<Joined> {
    let mut sets = BTreeMap::<_, Vec<_>>::new();
    for (root, path) in candidates {
        if let Some((target, suffix, number)) = part(path, cfg) {
            sets.entry((root.clone(), target, suffix))
                .or_default()
                .push((number, path.clone()));
        }
    }
    if sets.is_empty() {
        return Ok(Joined::default());
    }
    let work = work.to_owned();
    crate::postproc::priority::spawn_blocking(move || {
        let mut result = Joined::default();
        let mut buffer = vec![0u8; 256 * 1024];
        for ((root, target, _), mut parts) in sets {
            parts.sort_unstable();
            if parts.len() < 2
                || parts
                    .iter()
                    .enumerate()
                    .any(|(i, (n, _))| *n as usize != i + 1)
                || target.try_exists()?
                || detect_archive_format(&parts[0].1).is_some()
            {
                continue;
            }
            let Ok(rel) = target.strip_prefix(&root) else {
                continue;
            };
            if !rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            {
                continue;
            }
            if result.staging.is_none() {
                result.staging = Some(
                    tempfile::Builder::new()
                        .prefix("__nzbrush_join_")
                        .tempdir_in(&work)?,
                );
            }
            let stage = result.staging.as_ref().unwrap().path();
            let dest = stage.join(rel);
            if dest.try_exists()? {
                continue;
            }
            fs::create_dir_all(dest.parent().unwrap())?;
            let mut out = File::create_new(&dest)?;
            for (_, src) in parts {
                if !fs::symlink_metadata(&src)?.is_file() {
                    return Err(NzbError::Storage("Split part is not a regular file".into()));
                }
                let mut file = File::open(&src)?;
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(NzbError::Cancelled);
                    }
                    let n = file.read(&mut buffer)?;
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buffer[..n])?;
                }
                result.sources.insert(src);
            }
            out.sync_data()?;
            result.outputs.push((stage.to_owned(), dest));
        }
        Ok(result)
    })
    .await
    .map_err(|e| NzbError::Storage(e.to_string()))?
    .map_err(|e| match e {
        NzbError::Io(err) if err.kind() == std::io::ErrorKind::StorageFull => {
            NzbError::DiskFull(err.to_string())
        }
        other => other,
    })
}
