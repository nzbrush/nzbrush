//! SecretStore protection and resolution helpers for `StateStore` payloads.

use crate::config::secret_store::{is_secret_ref, SecretStore};
use crate::error::Result;
use crate::nzb::{rewrite_nzb_meta_passwords, NzbMetaRewriteAction};

/// Protect any non-empty, non-`sec:` password metadata values inside `nzb_xml`
/// (`<meta type="password">`, `<meta type="retry_password">`, `<meta type="retry_password_*">`)
/// into `SecretStore` before writing to SQLite.
pub(super) fn protect_nzb_xml(secret_store: Option<&SecretStore>, nzb_xml: &str) -> Result<String> {
    let Some(ss) = secret_store else {
        return Ok(nzb_xml.to_string());
    };
    if nzb_xml.is_empty() {
        return Ok(String::new());
    }
    rewrite_nzb_meta_passwords(nzb_xml, |_meta_type, value| match value {
        None => Ok(NzbMetaRewriteAction::Keep),
        Some(s) if is_secret_ref(s) => Ok(NzbMetaRewriteAction::Keep),
        Some(s) => Ok(NzbMetaRewriteAction::Replace(ss.put_secret(s)?)),
    })
}

/// Resolve any `sec:<uuid>` password metadata values inside `nzb_xml` back to plaintext in memory.
///
/// If a `sec:<uuid>` reference cannot be resolved (missing from `SecretStore` or no `SecretStore`
/// attached), the `<meta>` tag is removed so a raw `"sec:<uuid>"` token is never returned as a
/// password candidate.
pub(super) fn resolve_nzb_xml(secret_store: Option<&SecretStore>, nzb_xml: &str) -> String {
    if nzb_xml.is_empty() {
        return String::new();
    }
    rewrite_nzb_meta_passwords(nzb_xml, |_meta_type, value| match value {
        Some(s) if is_secret_ref(s) => {
            let resolved = secret_store
                .and_then(|ss| ss.get_secret(s).ok().flatten())
                .filter(|v| !v.is_empty());
            match resolved {
                Some(plain) => Ok(NzbMetaRewriteAction::Replace(plain)),
                None => Ok(NzbMetaRewriteAction::Remove),
            }
        }
        _ => Ok(NzbMetaRewriteAction::Keep),
    })
    .unwrap_or_else(|_| nzb_xml.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nzb::{extract_nzb_meta_password, extract_nzb_meta_passwords, parse_nzb};
    use crate::state::test_helpers::{nzb_doc_with_pw, nzb_file};
    use crate::state::{JobRecord, JobStatus, StateStore};
    use rusqlite::Connection;
    use std::sync::Arc;
    use tempfile::tempdir;

    #[test]
    fn nzb_xml_meta_passwords_protected_in_db_and_retry_merge_without_mutating_content_hash() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
        let store =
            StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

        let pw_primary = "SENTINEL_PRIMARY_META_PW_01&<>";
        let pw_supp = "SENTINEL_SUPP_META_PW_02!#";

        let mut base_doc = nzb_doc_with_pw(
            "hash_base",
            pw_primary,
            vec![nzb_file(
                "archive.part01.rar",
                "m-p1",
                2,
                512,
                1_700_000_000,
            )],
        );
        base_doc.content_hash = crate::nzb::NzbDocument::compute_content_hash(&base_doc.files);
        let expected_base_hash = base_doc.content_hash.clone();

        let mut job = JobRecord::test_new("nzo_meta_pw_1", dir.path().join("work"));
        job.status = JobStatus::Failed;
        job.password = Some(pw_primary.into());
        job.content_hash = expected_base_hash.clone();
        store.insert_job(&job, &base_doc).unwrap();

        // Raw SQLite `job_payloads.nzb_xml` must store `sec:<uuid>`, never plaintext.
        {
            let raw_conn = Connection::open(&db_path).unwrap();
            let raw_xml: String = raw_conn
                .query_row(
                    "SELECT nzb_xml FROM job_payloads WHERE nzo_id = 'nzo_meta_pw_1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!raw_xml.contains(pw_primary));
            assert!(!raw_xml.contains("SENTINEL_PRIMARY_META_PW_01"));
            let raw_meta_pw = extract_nzb_meta_password(&raw_xml).unwrap();
            assert!(
                is_secret_ref(&raw_meta_pw),
                "expected sec:<uuid> in job_payloads, got {raw_meta_pw}"
            );
        }

        // Loading resolves exact plaintext password (with XML entities round-tripped) and preserves content_hash.
        let loaded_xml = store.get_job_nzb_xml("nzo_meta_pw_1").unwrap().unwrap();
        assert_eq!(
            extract_nzb_meta_password(&loaded_xml).as_deref(),
            Some(pw_primary)
        );
        let reparsed = parse_nzb(loaded_xml.as_bytes(), false).unwrap();
        assert_eq!(reparsed.document.meta.password.as_deref(), Some(pw_primary));
        assert_eq!(reparsed.document.content_hash, expected_base_hash);

        // Supplemental NZB retry merge with a second distinct `<meta type="password">`.
        let supp_doc = nzb_doc_with_pw(
            "hash_supp",
            pw_supp,
            vec![nzb_file(
                "archive.part02.rar",
                "m-p2",
                2,
                512,
                1_700_000_001,
            )],
        );
        let expected_merged_hash = crate::nzb::NzbDocument::compute_content_hash(&[
            base_doc.files[0].clone(),
            supp_doc.files[0].clone(),
        ]);
        store.merge_retry_nzb("nzo_meta_pw_1", &supp_doc).unwrap();

        // Raw DB and WAL must contain ZERO plaintext bytes for either primary or supplemental password.
        for path in [&db_path, &dir.path().join("state.db-wal")] {
            if let Ok(bytes) = std::fs::read(path) {
                let text = String::from_utf8_lossy(&bytes);
                for needle in [pw_primary, "SENTINEL_PRIMARY_META_PW_01", pw_supp] {
                    assert!(
                        !text.contains(needle),
                        "plaintext '{needle}' leaked into {}",
                        path.display()
                    );
                }
            }
        }

        // Both primary and supplemental retry passwords resolve cleanly in order and content_hash matches.
        let merged_xml = store.get_job_nzb_xml("nzo_meta_pw_1").unwrap().unwrap();
        assert_eq!(
            extract_nzb_meta_passwords(&merged_xml),
            vec![pw_primary.to_string(), pw_supp.to_string()]
        );
        let merged_doc = parse_nzb(merged_xml.as_bytes(), false).unwrap().document;
        assert_eq!(merged_doc.content_hash, expected_merged_hash);

        // Opening without matching SecretStore must drop password meta tags (never return "sec:...").
        let unattached = StateStore::open(&db_path).unwrap();
        let unattached_xml = unattached
            .get_job_nzb_xml("nzo_meta_pw_1")
            .unwrap()
            .unwrap();
        assert!(extract_nzb_meta_passwords(&unattached_xml).is_empty());
        assert!(!unattached_xml.contains("sec:"));
        let unattached_doc = parse_nzb(unattached_xml.as_bytes(), false)
            .unwrap()
            .document;
        assert_eq!(unattached_doc.meta.password, None);
        assert_eq!(unattached_doc.content_hash, expected_merged_hash);

        // Exported backup must strip password meta tags completely while keeping valid XML + files.
        let backup_path = dir.path().join("backup.db");
        store.backup_to(&backup_path).unwrap();
        let backup_bytes = std::fs::read(&backup_path).unwrap();
        let backup_text = String::from_utf8_lossy(&backup_bytes);
        for needle in [pw_primary, "SENTINEL_PRIMARY_META_PW_01", pw_supp] {
            assert!(!backup_text.contains(needle), "backup leaked {needle}");
        }
        let backup_store = StateStore::open(&backup_path).unwrap();
        let backup_xml = backup_store
            .get_job_nzb_xml("nzo_meta_pw_1")
            .unwrap()
            .unwrap();
        assert!(extract_nzb_meta_passwords(&backup_xml).is_empty());
        assert!(!backup_xml.contains("sec:"));
        let backup_doc = parse_nzb(backup_xml.as_bytes(), false).unwrap().document;
        assert_eq!(backup_doc.content_hash, expected_merged_hash);
    }

    #[test]
    fn rewrite_nzb_meta_passwords_handles_case_quotes_cdata_entities_and_extra_password_key() {
        let dir = tempdir().unwrap();
        let ss = SecretStore::open(dir.path()).unwrap();
        let raw = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Demo</meta>
    <META foo="1" TYPE='Password'>  pw&amp;1  </META>
    <meta type="RETRY_PASSWORD"><![CDATA[pw<2>]]></meta>
    <meta type="password" />
  </head>
  <file poster="p" date="1" subject="&quot;a.rar&quot; yEnc (1/1)">
    <groups><group>alt.test</group></groups>
    <segments><segment bytes="10" number="1">m1@test</segment></segments>
  </file>
</nzb>
"#;
        let protected = protect_nzb_xml(Some(&ss), raw).unwrap();
        assert!(!protected.contains("pw&amp;1"));
        assert!(!protected.contains("pw<2>"));
        let raw_pws = extract_nzb_meta_passwords(&protected);
        assert_eq!(raw_pws.len(), 2);
        assert!(raw_pws.iter().all(|p| is_secret_ref(p)));

        let resolved = resolve_nzb_xml(Some(&ss), &protected);
        assert_eq!(
            extract_nzb_meta_passwords(&resolved),
            vec!["  pw&1  ".to_string(), "pw<2>".to_string()]
        );

        let stripped = crate::nzb::strip_nzb_meta_passwords(&protected);
        assert!(extract_nzb_meta_passwords(&stripped).is_empty());
        assert!(!stripped.contains("sec:"));
        let parsed = parse_nzb(stripped.as_bytes(), false).unwrap();
        assert_eq!(parsed.document.files.len(), 1);
        assert_eq!(parsed.document.meta.title.as_deref(), Some("Demo"));
    }
}
