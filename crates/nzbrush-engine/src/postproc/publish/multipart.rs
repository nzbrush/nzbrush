use super::{validate_safe_publish_rel_path, PlannedPublishFile};
use nzbrush_core::{config::Config, error::Result, sorting::normalize_name};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// A sequence exists only when multiple eligible files would publish to the
/// same sorted name. Number in source order, independently of directory iteration.
#[derive(Default)]
pub(super) struct Sequences<'a>(BTreeMap<(&'a str, PathBuf), Vec<usize>>);

impl<'a> Sequences<'a> {
    pub(super) fn record(
        &mut self,
        cfg: &'a Config,
        name: &str,
        size: u64,
        path: &Path,
        idx: usize,
    ) {
        if let Some(rule) = cfg.sorting.iter().find(|r| r.enabled && r.name == name) {
            let label = rule.multipart_label.trim();
            if !label.is_empty()
                && size >= rule.min_size_bytes
                && rule.template.trim_end_matches('}').ends_with("%ext")
            {
                self.0
                    .entry((label, path.to_owned()))
                    .or_default()
                    .push(idx);
            }
        }
    }

    pub(super) fn apply(
        self,
        cfg: &Config,
        stage: &Path,
        files: &mut [PlannedPublishFile],
        logs: &mut Vec<String>,
    ) -> Result<()> {
        for ((label, target), mut indices) in self.0 {
            if indices.len() < 2 {
                continue;
            }
            let Some(stem) = target.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let ext = target
                .extension()
                .map(|s| format!(".{}", s.to_string_lossy()))
                .unwrap_or_default();
            static DIGITS: std::sync::LazyLock<regex::Regex> =
                std::sync::LazyLock::new(|| regex::Regex::new("[0-9]+").unwrap());
            indices.sort_by_cached_key(|&i| {
                let file = &files[i];
                let path = file.src.strip_prefix(&file.root_dir).unwrap_or(&file.src);
                let name = path.to_string_lossy().to_ascii_lowercase();
                let natural = DIGITS.replace_all(&name, |caps: &regex::Captures<'_>| {
                    format!("{:0>20}", &caps[0])
                });
                (natural.into_owned(), path.to_owned())
            });
            for (offset, idx) in indices.into_iter().enumerate() {
                let number = (offset + 1).to_string();
                let suffix = if label.contains("%1") {
                    label.replace("%1", &number)
                } else {
                    format!("{label}{number}")
                };
                let tail = normalize_name(&format!(" {suffix}{ext}"), cfg);
                let end =
                    stem.floor_char_boundary((245usize.saturating_sub(tail.len())).min(stem.len()));
                let name = format!("{}{tail}", &stem[..end]);
                let out = target.with_file_name(name);
                validate_safe_publish_rel_path(stage, &out)?;
                logs.push(format!(
                    "{}->{} (multipart)",
                    target.display(),
                    out.display()
                ));
                files[idx].rel_out = out;
            }
        }
        Ok(())
    }
}
