//! Provider-independent DNS-01 lifecycle. The persisted handle belongs to the
//! provider that created it. Never remove records by name or TXT value.
mod cloudflare;
use super::*;
use cloudflare::Cloudflare;
use serde_json::Value;
use std::future::Future;

trait DnsProvider: Send + Sync {
    fn create_txt(&self, name: &str, value: &str) -> impl Future<Output = Result<String>> + Send;
    fn delete_txt(&self, handle: &str) -> impl Future<Output = Result<()>> + Send;
}

fn provider<'a>(storage: &'a SecretStore, c: &'a HttpsConfig) -> impl DnsProvider + 'a {
    Cloudflare::new(storage, c)
}

fn pending(c: &HttpsConfig) -> String {
    format!("sec:pending-{}-{}", c.zone_id, c.domain)
}
fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?)
}

async fn remove(storage: &SecretStore, c: &HttpsConfig, provider: &impl DnsProvider) -> Result<()> {
    let key = pending(c);
    if let Some(handle) = storage.get_secret(&key)? {
        provider.delete_txt(&handle).await?;
        storage.remove_secret(&key)?;
    }
    Ok(())
}

async fn create(
    storage: &SecretStore,
    c: &HttpsConfig,
    provider: &impl DnsProvider,
    name: &str,
    value: &str,
) -> Result<()> {
    remove(storage, c, provider).await?;
    let handle = provider.create_txt(name, value).await?;
    if let Err(error) = storage.put_secret_at(&pending(c), &handle) {
        let _ = provider.delete_txt(&handle).await;
        return Err(error.into());
    }
    Ok(())
}

pub(super) async fn cleanup(storage: &SecretStore, c: &HttpsConfig) -> Result<()> {
    remove(storage, c, &provider(storage, c)).await
}

pub(super) async fn present(storage: &SecretStore, c: &HttpsConfig, value: &str) -> Result<()> {
    let name = format!("_acme-challenge.{}", c.domain);
    create(storage, c, &provider(storage, c), &name, value).await?;
    // Wait until a public resolver returns this specific proof, not a stale TXT.
    let client = client()?;
    for _ in 0..24 {
        sleep(Duration::from_secs(5)).await;
        let Ok(response) = client
            .get("https://cloudflare-dns.com/dns-query")
            .header("accept", "application/dns-json")
            .query(&[("name", name.as_str()), ("type", "TXT")])
            .send()
            .await
        else {
            continue;
        };
        if let Ok(data) = response.json::<Value>().await {
            if data["Answer"].as_array().is_some_and(|a| {
                a.iter().any(|rr| {
                    rr["type"] == 16
                        && rr["data"]
                            .as_str()
                            .is_some_and(|s| s.trim_matches('"') == value)
                })
            }) {
                return Ok(());
            }
        }
    }
    anyhow::bail!("DNS propagation timeout")
}

#[cfg(test)]
pub(super) async fn exercise_cloudflare(
    storage: &SecretStore,
    c: &HttpsConfig,
    api: &str,
) -> Result<()> {
    let provider = Cloudflare::new(storage, c).with_endpoint(api);
    create(
        storage,
        c,
        &provider,
        "_acme-challenge.test.invalid",
        "proof",
    )
    .await?;
    remove(storage, c, &provider).await
}
