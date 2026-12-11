use super::format::{floor_char_boundary, format_log_entry};
use super::{RuntimeLogEntry, LOG_FILE_NAME};
use crate::config::{LogFormat, LoggingConfig};
use jiff::Timestamp;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;

const FILE_CHANNEL_CAPACITY: usize = 4096;

/// Settings for the size-rotating file sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSinkSettings {
    pub enabled: bool,
    pub log_dir: PathBuf,
    pub max_log_size: u64,
    pub log_backups: usize,
}

impl FileSinkSettings {
    pub fn from_config(cfg: &LoggingConfig, log_dir: PathBuf) -> Self {
        Self {
            enabled: cfg.log_to_file,
            log_dir,
            max_log_size: cfg.clamped_max_log_size(),
            log_backups: cfg.clamped_log_backups(),
        }
    }

    pub fn active_file_path(&self) -> PathBuf {
        self.log_dir.join(LOG_FILE_NAME)
    }
}

/// Synchronous size-rotating log file writer (`nzbrush.log`, `nzbrush.log.1`..`nzbrush.log.N`).
///
/// Guarantees total disk usage stays strictly bounded to `(log_backups + 1) * max_log_size`,
/// truncating any individual line that would exceed `max_log_size`.
pub struct RotatingFileWriter {
    settings: FileSinkSettings,
    file: Option<File>,
    current_size: u64,
    write_buf: Vec<u8>,
}

impl RotatingFileWriter {
    pub fn new(mut settings: FileSinkSettings) -> Self {
        settings.max_log_size = settings.max_log_size.max(256);
        let mut w = Self {
            settings,
            file: None,
            current_size: 0,
            write_buf: Vec::with_capacity(512),
        };
        if w.settings.enabled {
            let _ = w.prepare_dir_and_prune();
        }
        w
    }

    pub fn reconfigure(&mut self, mut next: FileSinkSettings) {
        next.max_log_size = next.max_log_size.max(256);
        let dir_changed = self.settings.log_dir != next.log_dir;
        let backups_reduced = next.log_backups < self.settings.log_backups;
        self.settings = next;
        if !self.settings.enabled || dir_changed {
            self.flush();
            self.file = None;
            self.current_size = 0;
        }
        if self.settings.enabled && (dir_changed || backups_reduced || self.file.is_none()) {
            let _ = self.prepare_dir_and_prune();
        }
    }

    fn prepare_dir_and_prune(&mut self) -> io::Result<()> {
        fs::create_dir_all(&self.settings.log_dir)?;
        self.prune_excess_backups();
        Ok(())
    }

    fn backup_path(&self, index: usize) -> PathBuf {
        self.settings
            .log_dir
            .join(format!("{LOG_FILE_NAME}.{index}"))
    }

    /// Delete any stale `nzbrush.log.<n>` where `n > log_backups` so reducing `log_backups`
    /// actually reclaims disk space.
    fn prune_excess_backups(&self) {
        let Ok(entries) = fs::read_dir(&self.settings.log_dir) else {
            return;
        };
        let prefix = format!("{LOG_FILE_NAME}.");
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(suffix) = name_str.strip_prefix(&prefix) else {
                continue;
            };
            if let Ok(idx) = suffix.parse::<usize>() {
                if idx == 0 || idx > self.settings.log_backups {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    fn ensure_open(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        if let Some(ref f) = self.file {
            let unlinked = f.metadata().map(|m| m.nlink() == 0).unwrap_or(false);
            if unlinked {
                self.file = None;
                self.current_size = 0;
            }
        }
        if self.file.is_some() {
            return Ok(());
        }
        fs::create_dir_all(&self.settings.log_dir)?;
        let active = self.settings.active_file_path();
        let file = OpenOptions::new().create(true).append(true).open(&active)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.current_size = len;
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        let active = self.settings.active_file_path();
        if self.settings.log_backups == 0 {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&active)?;
            self.prune_excess_backups();
            self.current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
            return Ok(());
        }

        let oldest = self.backup_path(self.settings.log_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        for idx in (1..self.settings.log_backups).rev() {
            let src = self.backup_path(idx);
            if src.exists() {
                let dst = self.backup_path(idx + 1);
                let _ = fs::rename(&src, &dst);
            }
        }
        let rename_failed = match fs::rename(&active, self.backup_path(1)) {
            Ok(()) => false,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => true,
        };
        self.prune_excess_backups();

        // If renaming the active file to `.1` failed (e.g. `.1` is a directory or locked),
        // fall back immediately to in-place truncation so the strict disk cap is never breached.
        let file = if rename_failed {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&active)?
        } else {
            OpenOptions::new().create(true).append(true).open(&active)?
        };
        self.current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(file);
        Ok(())
    }

    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        const TRUNC_SUFFIX: &str = "...[truncated]";

        if !self.settings.enabled {
            return Ok(());
        }
        self.ensure_open()?;

        let max_bytes = usize::try_from(self.settings.max_log_size).unwrap_or(usize::MAX);
        let max_content_bytes = max_bytes.saturating_sub(1);
        self.write_buf.clear();
        if line.len() <= max_content_bytes {
            self.write_buf.extend_from_slice(line.as_bytes());
        } else if max_content_bytes >= TRUNC_SUFFIX.len() {
            let cut = floor_char_boundary(line, max_content_bytes - TRUNC_SUFFIX.len());
            self.write_buf.extend_from_slice(&line.as_bytes()[..cut]);
            self.write_buf.extend_from_slice(TRUNC_SUFFIX.as_bytes());
        } else {
            let cut = floor_char_boundary(line, max_content_bytes);
            self.write_buf.extend_from_slice(&line.as_bytes()[..cut]);
        }
        self.write_buf.push(b'\n');

        let write_len = self.write_buf.len() as u64;
        if self.current_size > 0
            && self.current_size.saturating_add(write_len) > self.settings.max_log_size
        {
            self.rotate()?;
        }
        if let Some(ref mut f) = self.file {
            f.write_all(&self.write_buf)?;
            self.current_size = self.current_size.saturating_add(write_len);
        }
        if self.write_buf.capacity() > 64 * 1024 && self.write_buf.len() <= 4096 {
            self.write_buf.shrink_to(4096);
        }
        Ok(())
    }

    pub fn flush(&mut self) {
        if let Some(ref mut f) = self.file {
            let _ = f.flush();
        }
    }
}

enum FileLogCommand {
    Write(String),
    Reconfigure(FileSinkSettings),
    Flush(SyncSender<()>),
}

pub(super) fn format_dropped_lines_notice(prior_dropped: u64, format: LogFormat) -> String {
    let now = Timestamp::now();
    let note_entry = RuntimeLogEntry {
        time: now.as_second(),
        time_ms: now.as_millisecond(),
        level: 0,
        level_name: "WARNING".to_string(),
        component: "logging".to_string(),
        nzo_id: None,
        server: None,
        message: format!(
            "Dropped {prior_dropped} log line(s) because file log writer queue was full"
        ),
    };
    format_log_entry(&note_entry, format)
}

pub(super) struct AsyncRotatingFileSink {
    tx: SyncSender<FileLogCommand>,
    dropped: Arc<AtomicU64>,
}

impl AsyncRotatingFileSink {
    pub(super) fn spawn(initial: FileSinkSettings) -> Self {
        let (tx, rx) = mpsc::sync_channel::<FileLogCommand>(FILE_CHANNEL_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let _ = std::thread::Builder::new()
            .name("nzbrush-log-writer".into())
            .spawn(move || {
                let mut writer = RotatingFileWriter::new(initial);
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        FileLogCommand::Write(line) => {
                            let _ = writer.write_line(&line);
                        }
                        FileLogCommand::Reconfigure(next) => {
                            writer.reconfigure(next);
                        }
                        FileLogCommand::Flush(ack) => {
                            writer.flush();
                            let _ = ack.send(());
                        }
                    }
                    // Drain any immediately queued lines before flushing once per burst.
                    let mut flushed = false;
                    while let Ok(next_cmd) = rx.try_recv() {
                        match next_cmd {
                            FileLogCommand::Write(line) => {
                                let _ = writer.write_line(&line);
                            }
                            FileLogCommand::Reconfigure(next) => {
                                writer.reconfigure(next);
                            }
                            FileLogCommand::Flush(ack) => {
                                writer.flush();
                                flushed = true;
                                let _ = ack.send(());
                            }
                        }
                    }
                    if !flushed {
                        writer.flush();
                    }
                }
                writer.flush();
            });
        Self { tx, dropped }
    }

    pub(super) fn write_line(&self, line: String, format: LogFormat) {
        let prior_dropped = self.dropped.load(Ordering::Relaxed);
        if prior_dropped > 0 {
            let note = format_dropped_lines_notice(prior_dropped, format);
            if self.tx.try_send(FileLogCommand::Write(note)).is_ok() {
                self.dropped.fetch_sub(prior_dropped, Ordering::Relaxed);
            }
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(FileLogCommand::Write(line)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn reconfigure(&self, settings: FileSinkSettings) {
        let _ = self.tx.send(FileLogCommand::Reconfigure(settings));
    }

    pub(super) fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(FileLogCommand::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(std::time::Duration::from_secs(2));
        }
    }

    #[cfg(test)]
    pub(super) fn set_dropped_for_test(&self, count: u64) {
        self.dropped.store(count, Ordering::Relaxed);
    }
}
