//! Scrubbing of exported SQLite backup copies (never mutating the live online DB).

use super::sql::db_err;
use super::{JobSource, StageLogEntry};
use crate::config::{redact_external_download_url, scrub_secrets_in_text};
use crate::error::Result;
use crate::logging::{redact_braced_passwords, redact_log_message};
use crate::secret_store::is_secret_ref;
use rusqlite::{params, Connection};

fn scrub_text(text: &str, extra_secrets: &[String]) -> String {
    let log_scrubbed = redact_log_message(text);
    scrub_secrets_in_text(&log_scrubbed, extra_secrets)
}

fn scrub_url_field(raw: &str, extra_secrets: &[String]) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return String::new();
    }
    let redacted = if trimmed.contains("://") {
        redact_external_download_url(trimmed)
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
    let mut cleaned = crate::nzb::strip_nzb_meta_passwords(nzb_xml);
    if !extra_secrets.is_empty() && !cleaned.is_empty() {
        cleaned = scrub_secrets_in_text(&cleaned, extra_secrets);
    }
    cleaned
}

fn scrub_source_json(raw_json: &str, extra_secrets: &[String]) -> String {
    let Ok(mut src) = serde_json::from_str::<JobSource>(raw_json) else {
        return scrub_text(raw_json, extra_secrets);
    };
    src.origin = scrub_url_field(&src.origin, extra_secrets);
    if let Some(ref orig_fn) = src.original_filename {
        src.original_filename = Some(scrub_text(&redact_braced_passwords(orig_fn), extra_secrets));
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

    scrub_fetch_table(&tx, "pending_fetches", extra_secrets)?;
    scrub_fetch_table(&tx, "retry_sources", extra_secrets)?;

    // Scrub `rss_items`: redact url & guid, scrub title, clear url_secret_ref.
    {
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
    {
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
    {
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
        tx.execute("DELETE FROM job_payload_secret_refs", [])
            .map_err(db_err)?;
    }

    // Scrub `history`: clear failure_url/password and redact text/stage_log columns.
    {
        let rows: Vec<(String, String, String, String)> = {
            let mut stmt = tx
                .prepare("SELECT nzo_id, name, fail_message, stage_log_json FROM history")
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
                "UPDATE history
                 SET name = ?1,
                     fail_message = ?2,
                     stage_log_json = ?3,
                     failure_url = NULL,
                     password = NULL
                 WHERE nzo_id = ?4",
            )
            .map_err(db_err)?;
        for (nzo_id, name, fail_msg, stage_log_json) in rows {
            upd.execute(params![
                scrub_text(&name, extra_secrets),
                scrub_text(&fail_msg, extra_secrets),
                scrub_stage_log_json(&stage_log_json, extra_secrets),
                nzo_id,
            ])
            .map_err(db_err)?;
        }
    }

    // Scrub `app_warnings.text`
    {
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
    {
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
    {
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

    tx.execute("DELETE FROM indexer_api_calls", [])
        .map_err(db_err)?;

    tx.commit().map_err(db_err)?;

    dst.execute_batch("PRAGMA secure_delete = ON; VACUUM;")
        .map_err(db_err)?;
    Ok(())
}
