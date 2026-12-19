//! Strict public CA bundles. Avoid permissive PEM readers which ignore
//! unrelated blocks, private keys, or trailing content in pasted input.
use base64::{engine::general_purpose::STANDARD, Engine};
use x509_parser::parse_x509_certificate;

const INVALID: &str = "Expected only public HTTPS CA certificates in PEM format";
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

pub fn validate_https_ca_pem(raw: &str) -> Result<(), String> {
    parse(raw, true).map(drop)
}

/// Return only currently valid trust anchors. Time validity is checked anew
/// when a client is built, not just when the setting was saved.
pub fn https_ca_roots(raw: &str) -> Result<Vec<Vec<u8>>, String> {
    parse(raw, false)
}

fn parse(raw: &str, require_current: bool) -> Result<Vec<Vec<u8>>, String> {
    if raw.len() > 32 * 1024 {
        return Err("HTTPS CA bundle exceeds 32 KiB".into());
    }
    let mut lines = raw.lines();
    let mut roots = Vec::new();
    while let Some(line) = lines.next() {
        if line.trim_ascii().is_empty() {
            continue;
        }
        if line != BEGIN {
            return Err(INVALID.into());
        }
        let mut body = String::new();
        loop {
            let part = lines.next().ok_or(INVALID)?;
            if part == END {
                break;
            }
            if part.is_empty() {
                return Err(INVALID.into());
            }
            body.push_str(part);
        }
        let der = STANDARD.decode(body).map_err(|_| INVALID)?;
        let (rest, cert) = parse_x509_certificate(&der).map_err(|_| INVALID)?;
        if !rest.is_empty()
            || !cert
                .basic_constraints()
                .map_err(|_| INVALID)?
                .is_some_and(|c| c.value.ca)
            || cert
                .key_usage()
                .map_err(|_| INVALID)?
                .is_some_and(|v| !v.value.key_cert_sign())
            || cert.extensions_map().is_err()
        {
            return Err(INVALID.into());
        }
        if cert.validity().is_valid() {
            roots.push(der);
        } else if require_current {
            return Err("HTTPS CA certificate has expired or is not yet valid".into());
        }
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ProxyConfig};
    #[test]
    fn ca_reject_non_certificate_inputs_on_import_without_echoing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let cfg = Config::with_base_dir(dir.path());
        cfg.save_toml(&path).unwrap();
        let prefix = std::fs::read_to_string(&path).unwrap();
        for bad in [
            "-----BEGIN PRIVATE KEY-----TEST_KEY_SENTINEL",
            "TEST_KEY_SENTINEL",
            "-----BEGIN CERTIFICATE-----\nTEST_KEY_SENTINEL\n-----END CERTIFICATE-----",
        ] {
            assert!(validate_https_ca_pem(bad).is_err());
            std::fs::write(
                &path,
                prefix.replace("[proxy]", &format!("[proxy]\nhttps_ca_pem = {bad:?}")),
            )
            .unwrap();
            let error = Config::load_toml(&path).unwrap_err().to_string();
            assert!(!error.contains("TEST_KEY_SENTINEL"));
        }
        assert!(validate_https_ca_pem(&" ".repeat(32769)).is_err());
        assert_eq!(ProxyConfig::default().https_ca_pem, "");
    }
}
