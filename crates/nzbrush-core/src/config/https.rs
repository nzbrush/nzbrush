use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HttpsMode {
    #[default]
    Off,
    Manual,
    Automatic,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum Challenge {
    #[default]
    #[serde(rename = "http-01")]
    Http,
    #[serde(rename = "dns-01")]
    Dns,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct HttpsConfig {
    pub mode: HttpsMode,
    pub domain: String,
    pub port: u16,
    pub redirect_http: bool,
    pub cert_path: String,
    pub key_path: String,
    pub challenge: Challenge,
    pub email: String,
    pub staging: bool,
    pub accept_terms: bool,
    pub zone_id: String,
    /// Opaque reference into a dedicated HTTPS SecretStore, never a bearer token.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token_id: String,
}
impl Default for HttpsConfig {
    fn default() -> Self {
        Self {
            mode: HttpsMode::Off,
            domain: String::new(),
            port: 443,
            redirect_http: true,
            cert_path: String::new(),
            key_path: String::new(),
            challenge: Challenge::Http,
            email: String::new(),
            staging: false,
            accept_terms: false,
            zone_id: String::new(),
            token_id: String::new(),
        }
    }
}
impl HttpsConfig {
    pub fn validate(&self, http_port: u16) -> Result<(), &'static str> {
        if self.mode == HttpsMode::Off {
            return Ok(());
        }
        if self.port == 0 || self.port == http_port {
            return Err("HTTPS requires a separate nonzero port");
        }
        let d = &self.domain;
        if d.len() > 253
            || d.split('.').any(|l| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("Invalid HTTPS domain");
        }
        if self.mode == HttpsMode::Manual {
            if self.cert_path.is_empty() || self.key_path.is_empty() {
                return Err("Certificate and key paths required");
            }
            return Ok(());
        }
        if !d.contains('.') || d.parse::<std::net::IpAddr>().is_ok() || !self.accept_terms {
            return Err("ACME requires a DNS name and acceptance of the subscriber agreement");
        }
        if !self.email.is_empty()
            && (!self.email.contains('@') || self.email.contains(['?', '#', '\n', '\r', ' ']))
        {
            return Err("Invalid ACME contact");
        }
        if self.challenge == Challenge::Dns
            && [self.zone_id.as_str(), self.token_id.as_str()]
                .iter()
                .any(|v| v.len() != 32 || !v.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("Cloudflare zone ID and token required");
        }
        Ok(())
    }
}
