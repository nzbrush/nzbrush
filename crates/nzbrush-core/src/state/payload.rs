//! Payloads are either legacy UTF-8 TEXT or a single checksummed Zstd frame
//! stored as a SQLite BLOB. All secret processing stays on the XML side.
use crate::error::{NzbError, Result};
use crate::nzb::MAX_NZB_DECOMPRESSED_BYTES;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, Value, ValueRef};
use rusqlite::{params, Connection, OptionalExtension};
use std::io;
use zstd::zstd_safe::{find_frame_compressed_size, get_frame_content_size, CParameter};

const MIGRATED: &str = "job_payload_zstd_v1";
const MIN_SIZE: usize = 512;

pub(super) fn encode(xml: &str) -> Result<Value> {
    // Retry merges and legacy imports can exceed the single-upload limit.
    // Leave these as TEXT, never produce a frame that we would refuse to read.
    if (MIN_SIZE..=MAX_NZB_DECOMPRESSED_BYTES).contains(&xml.len()) {
        let mut encoder = zstd::bulk::Compressor::new(3)?;
        encoder.set_parameter(CParameter::ChecksumFlag(true))?;
        let bytes = encoder.compress(xml.as_bytes())?;
        if bytes.len() < xml.len() {
            return Ok(Value::Blob(bytes));
        }
    }
    Ok(Value::Text(xml.to_owned()))
}

fn decode(bytes: &[u8]) -> io::Result<String> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid compressed NZB payload");
    let size = get_frame_content_size(bytes)
        .ok()
        .flatten()
        .filter(|&n| n > 0 && n <= MAX_NZB_DECOMPRESSED_BYTES as u64)
        .ok_or_else(invalid)? as usize;
    if bytes.len() > MAX_NZB_DECOMPRESSED_BYTES
        || find_frame_compressed_size(bytes) != Ok(bytes.len())
    {
        return Err(invalid());
    }
    let xml = zstd::bulk::decompress(bytes, size)?;
    if xml.len() != size {
        return Err(invalid());
    }
    String::from_utf8(xml).map_err(|_| invalid())
}

pub(super) struct Xml(pub String);

impl FromSql for Xml {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => decode(bytes)
                .map(Self)
                .map_err(|err| FromSqlError::Other(Box::new(err))),
            _ => String::column_result(value).map(Self),
        }
    }
}

/// Read one legacy inline document at a time. The caller clears the inline
/// column and rebuilds the metadata reference index in the normal upgrade path.
pub(super) fn move_inline(
    conn: &Connection,
    mut protect: impl FnMut(&str) -> Result<String>,
) -> Result<()> {
    let map_err = |e: rusqlite::Error| NzbError::Database(e.to_string());
    let mut select = conn
        .prepare("SELECT nzo_id, nzb_xml FROM jobs WHERE nzb_xml IS NOT NULL AND nzb_xml != ''")
        .map_err(map_err)?;
    let mut insert = conn
        .prepare("INSERT OR IGNORE INTO job_payloads(nzo_id,nzb_xml) VALUES (?1,?2)")
        .map_err(map_err)?;
    let mut rows = select.query([]).map_err(map_err)?;
    while let Some(row) = rows.next().map_err(map_err)? {
        let id: String = row.get(0).map_err(map_err)?;
        let xml: String = row.get(1).map_err(map_err)?;
        let protected = protect(&xml)?;
        insert
            .execute(params![id, encode(&protected)?])
            .map_err(map_err)?;
    }
    Ok(())
}

/// One pass over IDs, one XML in memory at a time. A crash between transactions
/// leaves a readable mixed database. The next run skips already encoded rows.
pub(super) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let done: Option<i64> = conn
        .query_row(
            "SELECT value FROM state_meta WHERE key=?1",
            [MIGRATED],
            |r| r.get(0),
        )
        .optional()?;
    if done == Some(1) {
        return Ok(());
    }
    let ids: Vec<String> = {
        let mut stmt =
            conn.prepare_cached("SELECT nzo_id FROM job_payloads WHERE typeof(nzb_xml)='text'")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let mut ids = ids.into_iter().peekable();
    while ids.peek().is_some() {
        let tx = conn.unchecked_transaction()?;
        let mut total = 0;
        for id in ids.by_ref() {
            let xml: String = tx.query_row(
                "SELECT nzb_xml FROM job_payloads WHERE nzo_id=?1",
                [&id],
                |r| r.get(0),
            )?;
            total += xml.len();
            if let Value::Blob(bytes) =
                encode(&xml).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?
            {
                tx.execute(
                    "UPDATE job_payloads SET nzb_xml=?1 WHERE nzo_id=?2",
                    params![bytes, id],
                )?;
            }
            if total >= 8 * 1024 * 1024 {
                break;
            }
        }
        tx.commit()?;
    }
    conn.execute(
        "INSERT OR REPLACE INTO state_meta(key,value) VALUES(?1,1)",
        [MIGRATED],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_helpers::{nzb_doc, nzb_file};
    use crate::state::{JobRecord, StateStore};

    #[test]
    fn zstd_rejects_corruption_truncation_concatenation_and_excessive_frame_sizes() {
        assert!(matches!(encode("<nzb/>").unwrap(), Value::Text(_)));
        let xml = "file".repeat(1000);
        let Value::Blob(mut frame) = encode(&xml).unwrap() else {
            panic!()
        };
        assert_eq!(decode(&frame).unwrap(), xml);
        assert!(decode(&frame[..frame.len() - 1]).is_err());
        assert!(decode(&frame.repeat(2)).is_err());
        *frame.last_mut().unwrap() ^= 1;
        assert!(decode(&frame).is_err());
        // A single-segment frame with a 4-byte declared size above the NZB cap.
        let mut oversized = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
        oversized.extend_from_slice(&(MAX_NZB_DECOMPRESSED_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            get_frame_content_size(&oversized).unwrap(),
            Some(MAX_NZB_DECOMPRESSED_BYTES as u64 + 1)
        );
        assert!(decode(&oversized).is_err());
    }

    #[test]
    fn zstd_migrates_mixed_payloads_once_and_preserves_export_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("state.db");
        let store = StateStore::open(&db).unwrap();
        let doc = nzb_doc("hash", vec![nzb_file("large.bin", "test", 250, 123, 123)]);
        let xml = doc.to_xml();
        for id in ["legacy", "compressed"] {
            store
                .insert_job(&JobRecord::test_new(id, tmp.path().join(id)), &doc)
                .unwrap();
        }
        {
            let c = store.conn.lock();
            c.execute(
                "UPDATE job_payloads SET nzb_xml=?1 WHERE nzo_id='legacy'",
                [&xml],
            )
            .unwrap();
            c.execute("DELETE FROM state_meta WHERE key=?1", [MIGRATED])
                .unwrap();
            c.execute(
                "DELETE FROM state_meta WHERE key=?1",
                [crate::state::secret_lifecycle::JOB_PAYLOAD_SECRET_REFS_META_KEY],
            )
            .unwrap();
        }
        drop(store);
        let store = StateStore::open(&db).unwrap();
        for id in ["legacy", "compressed"] {
            assert_eq!(store.get_job_nzb_xml(id).unwrap().unwrap(), xml);
            let bytes: Vec<u8> = store
                .conn
                .lock()
                .query_row(
                    "SELECT nzb_xml FROM job_payloads WHERE nzo_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(bytes.len() < xml.len() / 2);
        }
        assert_eq!(store.get_state_meta_i64(MIGRATED).unwrap(), Some(1));
        store
            .conn
            .lock()
            .execute(
                "UPDATE job_payloads SET nzb_xml=x'1234' WHERE nzo_id='legacy'",
                [],
            )
            .unwrap();
        assert!(store.get_job_nzb_xml("legacy").is_err());
        let backup = tmp.path().join("backup.db");
        assert!(store.backup_to(&backup).is_err());
        assert!(!backup.exists());
    }
}
