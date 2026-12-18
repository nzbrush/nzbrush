use super::{client, DnsProvider};
use anyhow::{ensure, Context, Result};
use nzbrush_core::config::{secret_store::SecretStore, HttpsConfig};
use serde_json::{json, Value};

const API: &str = "https://api.cloudflare.com/client/v4";

pub(super) struct Cloudflare<'a> {
    storage: &'a SecretStore,
    config: &'a HttpsConfig,
    api: &'a str,
}

impl<'a> Cloudflare<'a> {
    pub(super) fn new(storage: &'a SecretStore, config: &'a HttpsConfig) -> Self {
        Self {
            storage,
            config,
            api: API,
        }
    }

    #[cfg(test)]
    pub(super) fn with_endpoint(mut self, api: &'a str) -> Self {
        self.api = api;
        self
    }

    fn records(&self) -> String {
        format!("{}/zones/{}/dns_records", self.api, self.config.zone_id)
    }

    fn token(&self) -> Result<String> {
        self.storage
            .get_secret(&format!("sec:token-{}", self.config.token_id))?
            .filter(|v| super::valid_credentials(self.config, v))
            .context("Missing Cloudflare token")
    }
}

fn check_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid Cloudflare record ID"
    );
    Ok(())
}

impl DnsProvider for Cloudflare<'_> {
    async fn create_txt(&self, name: &str, value: &str) -> Result<String> {
        let payload = json!({"type":"TXT","name":name,"content":value,"ttl":60});
        let response = client()?
            .post(self.records())
            .bearer_auth(self.token()?)
            .json(&payload)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        ensure!(
            response["success"] == true,
            "Cloudflare rejected TXT record"
        );
        let id = response["result"]["id"]
            .as_str()
            .context("Missing record ID")?;
        check_id(id)?;
        Ok(id.to_owned())
    }

    async fn delete_txt(&self, id: &str) -> Result<()> {
        check_id(id)?;
        let response = client()?
            .delete(format!("{}/{id}", self.records()))
            .bearer_auth(self.token()?)
            .send()
            .await?;
        if response.status() != reqwest::StatusCode::NOT_FOUND {
            ensure!(
                response.error_for_status()?.json::<Value>().await?["success"] == true,
                "TXT deletion failed"
            );
        }
        Ok(())
    }
}
