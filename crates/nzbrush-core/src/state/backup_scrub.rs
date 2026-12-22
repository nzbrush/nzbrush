//! Scrubbing of exported SQLite backup copies (never mutating the live online DB).

use super::sql::{db_err, run_sqlite_backup};
use super::{JobSource, StageLogEntry};
use crate::config::{redact_external_download_url, scrub_secrets_in_text};
use crate::error::{NzbError, Result};
use crate::logging::{redact_braced_passwords, redact_log_message};
use crate::secret_store::is_secret_ref;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

/// `state_meta` key stamped inside scrubbed backup SQLite files to record the scrub schema version.
pub(super) const BACKUP_SCRUB_VERSION_META_KEY: &str = "backup_scrub_version";
/// Current scrub version covering braced archive passwords in `history.nzb_name`, `jobs.name`,
/// `source_json`, `job_files`, `clean_restart_files`, and decompressed/inline `nzb_xml`.
pub(super) const CURRENT_BACKUP_SCRUB_VERSION: i64 = 2;

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            params![table],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(exists != 0)
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(NzbError::SecurityBoundary(
            "Automatic backup is not a regular file".into(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(NzbError::Storage(format!(
            "Automatic backup exceeds maximum download size ({max_bytes} bytes)"
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(1024 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(NzbError::Storage(format!(
            "Automatic backup exceeds maximum download size ({max_bytes} bytes)"
        )));
    }
    Ok(bytes)
}

fn staging_dir_for(db_path: &Path) -> PathBuf {
    if !super::batch::is_in_memory_db_path(db_path) {
        db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::temp_dir()
    }
}

fn scrub_text(text: &str, extra_secrets: &[String]) -> String {
    let braced = redact_braced_passwords(text);
    let log_scrubbed = redact_log_message(&braced);
    scrub_secrets_in_text(&log_scrubbed, extra_secrets)
}

fn scrub_nzb_text(text: &str, extra_secrets: &[String]) -> String {
    let mut cleaned = redact_braced_passwords(text);
    if !extra_secrets.is_empty() && !cleaned.is_empty() {
        cleaned = scrub_secrets_in_text(&cleaned, extra_secrets);
    }
    cleaned
}

fn scrub_url_field(raw: &str, extra_secrets: &[String]) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return String::new();
    }
    let redacted = if trimmed.contains("://") {
        redact_braced_passwords(&redact_external_download_url(trimmed))
    } else {
        redact_log_message(trimmed)
    };
    scrub_secrets_in_text(&redacted, extra_secrets)
}

fn scrub_fetch_source_raw_url(raw: &str, extra_secrets: &[String]) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(display) = val.get("display_url").and_then(|v| v.as_str()) {
                return scrub_url_field(display, extra_secrets);
            }
            if let Some(u) = val.get("url").and_then(|v| v.as_str()) {
                return scrub_url_field(u, extra_secrets);
            }
            if let Some(u) = val.get("resource_url_without_key").and_then(|v| v.as_str()) {
                return scrub_url_field(u, extra_secrets);
            }
        }
    }
    scrub_url_field(trimmed, extra_secrets)
}

fn scrub_opts_json(raw_json: &str, extra_secrets: &[String]) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return "{}".into();
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert("failure_url".into(), serde_json::Value::Null);
        obj.insert("password".into(), serde_json::Value::Null);
        obj.insert("indexer_header_pw".into(), serde_json::Value::Null);
        if let Some(origin) = obj.get("source_origin").and_then(|v| v.as_str()) {
            obj.insert(
                "source_origin".into(),
                serde_json::Value::String(scrub_url_field(origin, extra_secrets)),
            );
        }
        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
            obj.insert(
                "name".into(),
                serde_json::Value::String(scrub_text(name, extra_secrets)),
            );
        }
        if let Some(orig_fn) = obj.get("original_filename").and_then(|v| v.as_str()) {
            obj.insert(
                "original_filename".into(),
                serde_json::Value::String(scrub_text(orig_fn, extra_secrets)),
            );
        }
    }
    serde_json::to_string(&val).unwrap_or_else(|_| "{}".into())
}

fn scrub_stage_log_json(raw_json: &str, extra_secrets: &[String]) -> String {
    let Ok(mut entries) = serde_json::from_str::<Vec<StageLogEntry>>(raw_json) else {
        return scrub_text(raw_json, extra_secrets);
    };
    for entry in &mut entries {
        for action in &mut entry.actions {
            *action = scrub_text(action, extra_secrets);
        }
    }
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
}

fn scrub_warnings_json(raw_json: &str, extra_secrets: &[String]) -> String {
    let Ok(mut warnings) = serde_json::from_str::<Vec<String>>(raw_json) else {
        return scrub_text(raw_json, extra_secrets);
    };
    for w in &mut warnings {
        *w = scrub_text(w, extra_secrets);
    }
    serde_json::to_string(&warnings).unwrap_or_else(|_| "[]".into())
}

fn scrub_nzb_xml(nzb_xml: &str, extra_secrets: &[String]) -> String {
    let stripped = crate::nzb::strip_nzb_meta_passwords(nzb_xml);
    if stripped.is_empty() {
        return stripped;
    }
    scrub_nzb_text(&stripped, extra_secrets)
}

fn scrub_source_json(raw_json: &str, extra_secrets: &[String]) -> String {
    let Ok(mut src) = serde_json::from_str::<JobSource>(raw_json) else {
        return scrub_text(raw_json, extra_secrets);
    };
    src.origin = scrub_url_field(&src.origin, extra_secrets);
    if let Some(ref orig_fn) = src.original_filename {
        src.original_filename = Some(scrub_text(orig_fn, extra_secrets));
    }
    serde_json::to_string(&src).unwrap_or_else(|_| "{}".into())
}

fn scrub_fetch_table(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    extra_secrets: &[String],
) -> Result<()> {
    let select_sql = format!("SELECT nzo_id, raw_url, opts_json FROM {table}");
    let rows: Vec<(String, String, String)> = {
        let mut stmt = tx.prepare(&select_sql).map_err(db_err)?;
        let iter = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(db_err)?;
        let mut collected = Vec::new();
        for row in iter {
            collected.push(row.map_err(db_err)?);
        }
        collected
    };
    let update_sql = format!("UPDATE {table} SET raw_url = ?1, opts_json = ?2 WHERE nzo_id = ?3");
    let mut upd = tx.prepare(&update_sql).map_err(db_err)?;
    for (nzo_id, raw_url, opts_json) in rows {
        let safe_url = scrub_fetch_source_raw_url(&raw_url, extra_secrets);
        let safe_opts = scrub_opts_json(&opts_json, extra_secrets);
        upd.execute(params![safe_url, safe_opts, nzo_id])
            .map_err(db_err)?;
    }
    Ok(())
}

/// Scrub all credentials, secret-bearing URLs, and secret references from a **temporary backup
/// copy** of the SQLite database, then run `PRAGMA secure_delete = ON; VACUUM;` so zero deleted
/// secret bytes survive in unallocated SQLite pages.
pub(super) fn scrub_backup_database(dst: &mut Connection, extra_secrets: &[String]) -> Result<()> {
    dst.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = OFF;",
    )
    .map_err(db_err)?;

    let tx = dst.transaction().map_err(db_err)?;

    // Session verifiers and device metadata must never travel with a snapshot.
    tx.execute_batch("DROP TABLE IF EXISTS sessions")
        .map_err(db_err)?;
    if table_exists(&tx, "pending_fetches")? {
        scrub_fetch_table(&tx, "pending_fetches", extra_secrets)?;
    }
    if table_exists(&tx, "retry_sources")? {
        scrub_fetch_table(&tx, "retry_sources", extra_secrets)?;
    }

    // Scrub `rss_items`: redact url & guid, scrub title, clear url_secret_ref.
    if table_exists(&tx, "rss_items")? {
        let rows: Vec<(i64, String, String, String)> = {
            let mut stmt = tx
                .prepare("SELECT rowid, guid, title, url FROM rss_items")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare(
                "UPDATE rss_items
                 SET guid = ?1, title = ?2, url = ?3, url_secret_ref = NULL
                 WHERE rowid = ?4",
            )
            .map_err(db_err)?;
        let mut del = tx
            .prepare("DELETE FROM rss_items WHERE rowid = ?1")
            .map_err(db_err)?;
        for (rowid, guid, title, url) in rows {
            let safe_guid = if guid.trim().contains("://") {
                scrub_url_field(&guid, extra_secrets)
            } else {
                scrub_text(&guid, extra_secrets)
            };
            let safe_title = scrub_text(&title, extra_secrets);
            let safe_url = scrub_url_field(&url, extra_secrets);
            if let Err(err) = upd.execute(params![safe_guid, safe_title, safe_url, rowid]) {
                if matches!(
                    err,
                    rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error {
                            code: rusqlite::ErrorCode::ConstraintViolation,
                            ..
                        },
                        _
                    )
                ) {
                    del.execute(params![rowid]).map_err(db_err)?;
                } else {
                    return Err(db_err(err));
                }
            }
        }
    }

    // Scrub `jobs`: clear failure_url/password/indexer_password, strip inline nzb_xml passwords,
    // and redact text/JSON columns.
    if table_exists(&tx, "jobs")? {
        struct JobScrubRow {
            nzo_id: String,
            name: String,
            source_json: String,
            fail_msg: String,
            warnings_json: String,
            stage_log_json: String,
            nzb_xml: Option<String>,
        }
        let rows: Vec<JobScrubRow> = {
            let mut stmt = tx
                .prepare(
                    "SELECT nzo_id, name, source_json, fail_message, warnings_json, stage_log_json, nzb_xml
                     FROM jobs",
                )
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| {
                    Ok(JobScrubRow {
                        nzo_id: r.get(0)?,
                        name: r.get(1)?,
                        source_json: r.get(2)?,
                        fail_msg: r.get(3)?,
                        warnings_json: r.get(4)?,
                        stage_log_json: r.get(5)?,
                        nzb_xml: r.get(6)?,
                    })
                })
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare(
                "UPDATE jobs
                 SET name = ?1,
                     source_json = ?2,
                     fail_message = ?3,
                     warnings_json = ?4,
                     stage_log_json = ?5,
                     nzb_xml = ?6,
                     failure_url = NULL,
                     password = NULL,
                     indexer_password = NULL
                 WHERE nzo_id = ?7",
            )
            .map_err(db_err)?;
        for row in rows {
            let safe_xml = row.nzb_xml.map(|xml| scrub_nzb_xml(&xml, extra_secrets));
            upd.execute(params![
                scrub_text(&row.name, extra_secrets),
                scrub_source_json(&row.source_json, extra_secrets),
                scrub_text(&row.fail_msg, extra_secrets),
                scrub_warnings_json(&row.warnings_json, extra_secrets),
                scrub_stage_log_json(&row.stage_log_json, extra_secrets),
                safe_xml,
                row.nzo_id,
            ])
            .map_err(db_err)?;
        }
    }

    // Scrub `job_payloads.nzb_xml`: remove password-bearing `<meta>` tags while preserving valid XML.
    if table_exists(&tx, "job_payloads")? {
        let ids = super::sql::query_rows(&tx, "SELECT nzo_id FROM job_payloads", [], |r| {
            r.get::<_, String>(0)
        })?;
        let mut read = tx
            .prepare("SELECT nzb_xml FROM job_payloads WHERE nzo_id=?1")
            .map_err(db_err)?;
        let mut upd = tx
            .prepare("UPDATE job_payloads SET nzb_xml = ?1 WHERE nzo_id = ?2")
            .map_err(db_err)?;
        for nzo_id in ids {
            let nzb_xml = read
                .query_row([&nzo_id], |r| r.get::<_, super::payload::Xml>(0))
                .map_err(db_err)?
                .0;
            let safe_xml = scrub_nzb_xml(&nzb_xml, extra_secrets);
            if safe_xml != nzb_xml {
                upd.execute(params![super::payload::encode(&safe_xml)?, nzo_id])
                    .map_err(db_err)?;
            }
        }
    }
    if table_exists(&tx, "job_payload_secret_refs")? {
        tx.execute("DELETE FROM job_payload_secret_refs", [])
            .map_err(db_err)?;
    }

    // Scrub `job_files`: redact braced passwords and extra secrets from `filename` and `subject`.
    if table_exists(&tx, "job_files")? {
        let rows: Vec<(String, i64, String, String)> = {
            let mut stmt = tx
                .prepare("SELECT nzo_id, file_index, filename, subject FROM job_files")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare(
                "UPDATE job_files
                 SET filename = ?1, subject = ?2
                 WHERE nzo_id = ?3 AND file_index = ?4",
            )
            .map_err(db_err)?;
        for (nzo_id, file_index, filename, subject) in rows {
            let safe_filename = scrub_nzb_text(&filename, extra_secrets);
            let safe_subject = scrub_nzb_text(&subject, extra_secrets);
            if safe_filename != filename || safe_subject != subject {
                upd.execute(params![safe_filename, safe_subject, nzo_id, file_index])
                    .map_err(db_err)?;
            }
        }
    }

    // Scrub `clean_restart_files.filename` if it contains braced passwords or extra secrets.
    if table_exists(&tx, "clean_restart_files")? {
        let rows: Vec<(String, i64, String)> = {
            let mut stmt = tx
                .prepare("SELECT nzo_id, file_index, filename FROM clean_restart_files")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare(
                "UPDATE clean_restart_files
                 SET filename = ?1
                 WHERE nzo_id = ?2 AND file_index = ?3",
            )
            .map_err(db_err)?;
        for (nzo_id, file_index, filename) in rows {
            let safe_filename = scrub_nzb_text(&filename, extra_secrets);
            if safe_filename != filename {
                upd.execute(params![safe_filename, nzo_id, file_index])
                    .map_err(db_err)?;
            }
        }
    }

    // Scrub `history`: clear failure_url/password and redact text/filename/stage_log columns.
    if table_exists(&tx, "history")? {
        let rows: Vec<(String, String, String, String, String)> = {
            let mut stmt = tx
                .prepare("SELECT nzo_id, name, nzb_name, fail_message, stage_log_json FROM history")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare(
                "UPDATE history
                 SET name = ?1,
                     nzb_name = ?2,
                     fail_message = ?3,
                     stage_log_json = ?4,
                     failure_url = NULL,
                     password = NULL
                 WHERE nzo_id = ?5",
            )
            .map_err(db_err)?;
        for (nzo_id, name, nzb_name, fail_msg, stage_log_json) in rows {
            upd.execute(params![
                scrub_text(&name, extra_secrets),
                scrub_text(&nzb_name, extra_secrets),
                scrub_text(&fail_msg, extra_secrets),
                scrub_stage_log_json(&stage_log_json, extra_secrets),
                nzo_id,
            ])
            .map_err(db_err)?;
        }
    }

    // Scrub `app_warnings.text`
    if table_exists(&tx, "app_warnings")? {
        let rows: Vec<(i64, String)> = {
            let mut stmt = tx
                .prepare("SELECT id, text FROM app_warnings")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare("UPDATE app_warnings SET text = ?1 WHERE id = ?2")
            .map_err(db_err)?;
        for (id, text) in rows {
            upd.execute(params![scrub_text(&text, extra_secrets), id])
                .map_err(db_err)?;
        }
    }

    // Scrub `script_logs.output`
    if table_exists(&tx, "script_logs")? {
        let rows: Vec<(i64, String)> = {
            let mut stmt = tx
                .prepare("SELECT id, output FROM script_logs")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare("UPDATE script_logs SET output = ?1 WHERE id = ?2")
            .map_err(db_err)?;
        for (id, output) in rows {
            upd.execute(params![scrub_text(&output, extra_secrets), id])
                .map_err(db_err)?;
        }
    }

    // Scrub `server_stats.last_error`
    if table_exists(&tx, "server_stats")? {
        let rows: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT server_name, last_error FROM server_stats WHERE last_error IS NOT NULL",
                )
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in iter {
                out.push(row.map_err(db_err)?);
            }
            out
        };
        let mut upd = tx
            .prepare("UPDATE server_stats SET last_error = ?1 WHERE server_name = ?2")
            .map_err(db_err)?;
        for (server_name, last_error) in rows {
            upd.execute(params![scrub_text(&last_error, extra_secrets), server_name])
                .map_err(db_err)?;
        }
    }

    if table_exists(&tx, "rpc_pp_params")? {
        tx.execute("DELETE FROM rpc_pp_params", [])
            .map_err(db_err)?;
    }
    if table_exists(&tx, "published_outputs")? {
        tx.execute("DELETE FROM published_outputs", [])
            .map_err(db_err)?;
    }
    if table_exists(&tx, "indexer_api_calls")? {
        tx.execute("DELETE FROM indexer_api_calls", [])
            .map_err(db_err)?;
    }

    tx.execute(
        "CREATE TABLE IF NOT EXISTS state_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)",
        [],
    )
    .map_err(db_err)?;
    tx.execute(
        "INSERT OR REPLACE INTO state_meta (key, value) VALUES (?1, ?2)",
        params![BACKUP_SCRUB_VERSION_META_KEY, CURRENT_BACKUP_SCRUB_VERSION],
    )
    .map_err(db_err)?;

    tx.commit().map_err(db_err)?;

    dst.execute_batch("PRAGMA secure_delete = ON; VACUUM;")
        .map_err(db_err)?;
    Ok(())
}

/// Read an automatic state DB backup for download.
///
/// Snapshots already stamped with `backup_scrub_version >= CURRENT_BACKUP_SCRUB_VERSION` are
/// served directly from disk; older pre-upgrade snapshots without the marker are transparently
/// copied into an isolated temporary SQLite file, re-scrubbed + `VACUUM`ed, and read from the
/// scrubbed copy so legacy retained backups never leak braced archive passwords or secrets.
pub(super) fn read_scrubbed_backup_bytes(
    db_path: &Path,
    backup_path: &Path,
    extra_secrets: &[String],
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(backup_path)?;
    if !meta.is_file() {
        return Err(NzbError::SecurityBoundary(
            "Automatic backup is not a regular file".into(),
        ));
    }
    if meta.len() == 0 {
        return Err(NzbError::Database("Backup file is empty".into()));
    }
    if meta.len() > max_bytes {
        return Err(NzbError::Storage(format!(
            "Automatic backup exceeds maximum download size ({max_bytes} bytes)"
        )));
    }

    let src = Connection::open_with_flags(
        backup_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(db_err)?;
    super::check_schema_version(&src)?;
    verify_sqlite_quick_check(&src, "Backup")?;

    let scrub_version = if table_exists(&src, "state_meta")? {
        src.query_row(
            "SELECT value FROM state_meta WHERE key = ?1",
            params![BACKUP_SCRUB_VERSION_META_KEY],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(db_err)?
    } else {
        None
    };

    if scrub_version.is_some_and(|v| v >= CURRENT_BACKUP_SCRUB_VERSION)
        && !table_exists(&src, "sessions")?
    {
        drop(src);
        return read_regular_file_bounded(backup_path, max_bytes);
    }

    let guard = StagingDbGuard::create_in(&staging_dir_for(db_path))?;
    let mut staging = Connection::open(&guard.path).map_err(db_err)?;
    run_sqlite_backup(&src, &mut staging)?;
    drop(src);

    scrub_backup_database(&mut staging, extra_secrets)?;
    drop(staging);

    read_regular_file_bounded(&guard.path, max_bytes)
}

/// Core tables and columns present in every NZBrush schema version (older backups may omit
/// later-added tables like `state_meta` or `job_payloads`, which staged migration creates).
const REQUIRED_RESTORE_SCHEMA: &[(&str, &[&str])] = &[
    (
        "jobs",
        &["nzo_id", "status", "name", "source_json", "queue_order"],
    ),
    ("job_files", &["nzo_id", "file_index", "filename"]),
    ("job_segments", &["nzo_id", "file_index", "seg_number"]),
    ("history", &["nzo_id", "status", "name"]),
    ("server_stats", &["server_name"]),
];

fn capture_sqlite_schema_fingerprint(conn: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name, sql FROM sqlite_master
             WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND tbl_name != 'sessions'
             ORDER BY type, name",
        )
        .map_err(db_err)?;
    let iter = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(db_err)?;
    let mut out = Vec::new();
    for row in iter {
        out.push(row.map_err(db_err)?);
    }
    Ok(out)
}

/// Read-only summary of row counts and timestamps inside an NZBrush SQLite state database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDbSummary {
    pub active_jobs: u64,
    pub queued_jobs: u64,
    pub paused_jobs: u64,
    pub fetching_jobs: u64,
    pub history_count: u64,
    pub archived_history_count: u64,
    pub newest_history_at: Option<i64>,
    pub warnings_count: u64,
    pub rss_items_count: u64,
    pub server_stats_count: u64,
    pub auto_backup_last_run: Option<i64>,
}

/// Read-only diff inspection comparing the live state database against a validated backup snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRestoreInspection {
    pub schema_migration_needed: bool,
    pub live: BackupDbSummary,
    pub snapshot: BackupDbSummary,
    pub snapshot_fetching_urls: Vec<(String, Option<String>)>,
    pub preserved_live_quota_calls: u64,
}

pub(super) struct StagedRestore {
    pub(super) conn: Connection,
    pub(super) schema_migration_needed: bool,
    _guard: StagingDbGuard,
}

struct StagingDbGuard {
    path: PathBuf,
}

impl StagingDbGuard {
    fn create_in(dir: &Path) -> Result<Self> {
        let name = format!(
            ".nzbrush-restore-stage-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let path = dir.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&path)?;
        Ok(Self { path })
    }
}

impl Drop for StagingDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        for suffix in ["-wal", "-shm"] {
            let mut os = self.path.as_os_str().to_os_string();
            os.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }
    }
}

pub(super) struct PreservedLiveState {
    sessions: Vec<super::WebSession>,
    indexer_api_calls: Vec<(i64, String, i64, String)>,
    auto_backup_last_run: Option<i64>,
}

pub(super) fn verify_sqlite_quick_check(conn: &Connection, context: &str) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA quick_check").map_err(db_err)?;
    let iter = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(db_err)?;
    let mut results = Vec::new();
    for row in iter {
        results.push(row.map_err(db_err)?);
    }
    if results.is_empty() || results.iter().any(|line| !line.eq_ignore_ascii_case("ok")) {
        let detail = if results.is_empty() {
            "empty quick_check output".to_string()
        } else {
            results.join("; ")
        };
        return Err(NzbError::Database(format!(
            "{context} failed SQLite integrity check: {detail}"
        )));
    }
    Ok(())
}

fn validate_backup_schema(conn: &Connection) -> Result<()> {
    let tables: HashSet<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .map_err(db_err)?;
        let iter = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(db_err)?;
        let mut out = HashSet::new();
        for row in iter {
            out.insert(row.map_err(db_err)?);
        }
        out
    };
    let missing_tables: Vec<&str> = REQUIRED_RESTORE_SCHEMA
        .iter()
        .map(|(tbl, _)| *tbl)
        .filter(|tbl| !tables.contains(*tbl))
        .collect();
    if !missing_tables.is_empty() {
        return Err(NzbError::Database(format!(
            "Backup is missing required NZBrush table(s): {}",
            missing_tables.join(", ")
        )));
    }
    for (tbl, req_cols) in REQUIRED_RESTORE_SCHEMA {
        let sql = format!("PRAGMA table_info({tbl})");
        let cols: HashSet<String> = {
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(db_err)?;
            let mut out = HashSet::new();
            for row in iter {
                out.insert(row.map_err(db_err)?);
            }
            out
        };
        let missing_cols: Vec<&str> = req_cols
            .iter()
            .copied()
            .filter(|col| !cols.contains(*col))
            .collect();
        if !missing_cols.is_empty() {
            return Err(NzbError::Database(format!(
                "Backup table `{tbl}` is missing required column(s): {}",
                missing_cols.join(", ")
            )));
        }
    }
    Ok(())
}

fn verify_job_payloads_decodable(conn: &Connection) -> Result<()> {
    let mut stmt = conn
        .prepare("SELECT nzo_id, nzb_xml FROM job_payloads")
        .map_err(db_err)?;
    let mut rows = stmt.query([]).map_err(db_err)?;
    while let Some(row) = rows.next().map_err(db_err)? {
        let nzo_id: String = row.get(0).map_err(db_err)?;
        let _xml = row.get::<_, super::payload::Xml>(1).map_err(|e| {
            NzbError::Database(format!(
                "Backup contains corrupt NZB payload for job {nzo_id}: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Validate `backup_path` read-only, copy it into a temporary staging SQLite database, run full
/// schema/data migrations, and verify integrity and payload decodability before touching live DB.
pub(super) fn prepare_staged_restore<F>(
    db_path: &Path,
    backup_path: &Path,
    migrate_staged: F,
) -> Result<StagedRestore>
where
    F: FnOnce(&Connection) -> Result<()>,
{
    let meta = match std::fs::metadata(backup_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NzbError::Storage(format!(
                "Backup file not found: {}",
                backup_path.display()
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(NzbError::Storage(format!(
            "Backup path is not a regular file: {}",
            backup_path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(NzbError::Database("Backup file is empty".into()));
    }

    let src = Connection::open_with_flags(
        backup_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(db_err)?;
    super::check_schema_version(&src)?;
    verify_sqlite_quick_check(&src, "Backup")?;
    validate_backup_schema(&src)?;

    let staging_dir = staging_dir_for(db_path);
    let guard = StagingDbGuard::create_in(&staging_dir)?;
    let mut staging = Connection::open(&guard.path).map_err(db_err)?;
    run_sqlite_backup(&src, &mut staging)?;
    drop(src);

    staging
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;",
        )
        .map_err(db_err)?;

    // Even a raw uploaded state DB must not import another instance's logins
    // or table definition. The normal migration creates a clean local table.
    staging
        .execute_batch("DROP TABLE IF EXISTS sessions")
        .map_err(db_err)?;
    let schema_before = capture_sqlite_schema_fingerprint(&staging)?;
    migrate_staged(&staging)?;
    let schema_after = capture_sqlite_schema_fingerprint(&staging)?;
    let schema_migration_needed = schema_before != schema_after;
    verify_sqlite_quick_check(&staging, "Staged backup")?;
    verify_job_payloads_decodable(&staging)?;
    super::sql::query_rows(&staging, "SELECT DISTINCT status FROM jobs", [], |r| {
        r.get::<_, super::JobStatus>(0)
    })?;
    super::sql::query_rows(
        &staging,
        "SELECT DISTINCT state FROM job_segments",
        [],
        |r| r.get::<_, super::SegmentState>(0),
    )?;

    Ok(StagedRestore {
        conn: staging,
        schema_migration_needed,
        _guard: guard,
    })
}

fn count_query(conn: &Connection, sql: &str) -> Result<u64> {
    let count: i64 = conn.query_row(sql, [], |r| r.get(0)).map_err(db_err)?;
    Ok(count.max(0) as u64)
}

fn summarize_backup_db(conn: &Connection) -> Result<BackupDbSummary> {
    let active_jobs = count_query(
        conn,
        "SELECT COUNT(*) FROM jobs WHERE status NOT IN ('Completed', 'Failed', 'Deleted')",
    )?;
    let queued_jobs = count_query(conn, "SELECT COUNT(*) FROM jobs WHERE status = 'Queued'")?;
    let paused_jobs = count_query(
        conn,
        "SELECT COUNT(*) FROM jobs
         WHERE status NOT IN ('Completed', 'Failed', 'Deleted')
           AND (paused != 0 OR status = 'Paused')",
    )?;
    let fetching_jobs = count_query(conn, "SELECT COUNT(*) FROM jobs WHERE status = 'Fetching'")?;
    let history_count = count_query(conn, "SELECT COUNT(*) FROM history WHERE archived = 0")?;
    let archived_history_count =
        count_query(conn, "SELECT COUNT(*) FROM history WHERE archived != 0")?;
    let newest_history_at: Option<i64> = conn
        .query_row("SELECT MAX(completed) FROM history", [], |r| r.get(0))
        .map_err(db_err)?;
    let warnings_count = count_query(conn, "SELECT COUNT(*) FROM app_warnings")?;
    let rss_items_count = count_query(conn, "SELECT COUNT(*) FROM rss_items")?;
    let server_stats_count = count_query(conn, "SELECT COUNT(*) FROM server_stats")?;
    let auto_backup_last_run: Option<i64> = conn
        .query_row(
            "SELECT value FROM state_meta WHERE key = ?1",
            params![super::AUTO_BACKUP_LAST_RUN_META_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;

    Ok(BackupDbSummary {
        active_jobs,
        queued_jobs,
        paused_jobs,
        fetching_jobs,
        history_count,
        archived_history_count,
        newest_history_at,
        warnings_count,
        rss_items_count,
        server_stats_count,
        auto_backup_last_run,
    })
}

fn collect_snapshot_fetching_urls(conn: &Connection) -> Result<Vec<(String, Option<String>)>> {
    let mut stmt = conn
        .prepare(
            "SELECT j.nzo_id, p.raw_url
             FROM jobs j
             LEFT JOIN pending_fetches p ON p.nzo_id = j.nzo_id
             WHERE j.status = 'Fetching'
             ORDER BY j.queue_order ASC, j.nzo_id ASC",
        )
        .map_err(db_err)?;
    let iter = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(db_err)?;
    let mut out = Vec::new();
    for row in iter {
        out.push(row.map_err(db_err)?);
    }
    Ok(out)
}

/// Validate and migrate `backup_path` in an isolated staging database, summarize both the
/// staged snapshot and the live database read-only, and clean up the staging database without
/// ever mutating `backup_path` or the live connection.
pub(super) fn inspect_staged_restore<F, R, G>(
    db_path: &Path,
    backup_path: &Path,
    migrate_staged: F,
    acquire_live_conn: R,
) -> Result<BackupRestoreInspection>
where
    F: FnOnce(&Connection) -> Result<()>,
    R: FnOnce() -> G,
    G: std::ops::Deref<Target = Connection>,
{
    let staged = prepare_staged_restore(db_path, backup_path, migrate_staged)?;
    let schema_migration_needed = staged.schema_migration_needed;
    let snapshot = summarize_backup_db(&staged.conn)?;
    let snapshot_fetching_urls = collect_snapshot_fetching_urls(&staged.conn)?;
    drop(staged);

    let live_conn = acquire_live_conn();
    let live = summarize_backup_db(&live_conn)?;
    let preserved_live_quota_calls =
        count_query(&live_conn, "SELECT COUNT(*) FROM indexer_api_calls")?;
    drop(live_conn);

    Ok(BackupRestoreInspection {
        schema_migration_needed,
        live,
        snapshot,
        snapshot_fetching_urls,
        preserved_live_quota_calls,
    })
}

/// Snapshot live operational state (`indexer_api_calls` and `auto_backup_last_run`) that must
/// survive a database restore.
pub(super) fn capture_live_state_for_restore(conn: &Connection) -> Result<PreservedLiveState> {
    let indexer_api_calls = {
        let mut stmt = conn
            .prepare(
                "SELECT id, indexer_id, called_at, kind FROM indexer_api_calls ORDER BY id ASC",
            )
            .map_err(db_err)?;
        let iter = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in iter {
            out.push(row.map_err(db_err)?);
        }
        out
    };
    let auto_backup_last_run: Option<i64> = conn
        .query_row(
            "SELECT value FROM state_meta WHERE key = ?1",
            params![super::AUTO_BACKUP_LAST_RUN_META_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    Ok(PreservedLiveState {
        sessions: super::sessions::active(conn, jiff::Timestamp::now().as_second())?,
        indexer_api_calls,
        auto_backup_last_run,
    })
}

/// Merge preserved live `indexer_api_calls` (without duplicating any rows already present in an
/// unscrubbed backup) and keep the newer `auto_backup_last_run` timestamp in one transaction.
pub(super) fn reapply_live_state_after_restore(
    conn: &mut Connection,
    preserved: PreservedLiveState,
) -> Result<()> {
    let tx = conn.transaction().map_err(db_err)?;

    for session in preserved.sessions {
        super::sessions::insert(&tx, &session)?;
    }
    if !preserved.indexer_api_calls.is_empty() {
        let mut restored_counts: HashMap<(String, i64, String), usize> = HashMap::new();
        let restored_empty = {
            let mut stmt = tx
                .prepare("SELECT indexer_id, called_at, kind FROM indexer_api_calls")
                .map_err(db_err)?;
            let iter = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(db_err)?;
            let mut empty = true;
            for row in iter {
                empty = false;
                *restored_counts.entry(row.map_err(db_err)?).or_insert(0) += 1;
            }
            empty
        };
        if restored_empty {
            let mut ins = tx
                .prepare(
                    "INSERT INTO indexer_api_calls (id, indexer_id, called_at, kind)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(db_err)?;
            for (id, indexer_id, called_at, kind) in preserved.indexer_api_calls {
                ins.execute(params![id, indexer_id, called_at, kind])
                    .map_err(db_err)?;
            }
        } else {
            let mut ins = tx
                .prepare(
                    "INSERT INTO indexer_api_calls (indexer_id, called_at, kind)
                     VALUES (?1, ?2, ?3)",
                )
                .map_err(db_err)?;
            for (_id, indexer_id, called_at, kind) in preserved.indexer_api_calls {
                let key = (indexer_id, called_at, kind);
                if let Some(count) = restored_counts.get_mut(&key).filter(|c| **c > 0) {
                    *count -= 1;
                } else {
                    ins.execute(params![key.0, key.1, key.2]).map_err(db_err)?;
                }
            }
        }
    }

    let restored_last_run: Option<i64> = tx
        .query_row(
            "SELECT value FROM state_meta WHERE key = ?1",
            params![super::AUTO_BACKUP_LAST_RUN_META_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    let merged_last_run = match (preserved.auto_backup_last_run, restored_last_run) {
        (Some(live), Some(restored)) => Some(live.max(restored)),
        (Some(live), None) => Some(live),
        (None, Some(restored)) => Some(restored),
        (None, None) => None,
    };
    if merged_last_run != restored_last_run {
        if let Some(ts) = merged_last_run {
            tx.execute(
                "INSERT OR REPLACE INTO state_meta (key, value) VALUES (?1, ?2)",
                params![super::AUTO_BACKUP_LAST_RUN_META_KEY, ts],
            )
            .map_err(db_err)?;
        }
    }

    tx.execute(
        "DELETE FROM state_meta WHERE key = ?1",
        params![BACKUP_SCRUB_VERSION_META_KEY],
    )
    .map_err(db_err)?;

    tx.commit().map_err(db_err)?;
    Ok(())
}
