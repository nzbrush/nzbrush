//! Provider-independent DNS-01 lifecycle. The persisted handle belongs to the
//! provider that created it. Never remove sibling TXT values.
mod cloudflare;
mod providers;
mod resolver;
pub(super) use providers::{probe, profiles, valid_credentials};
#[cfg(test)]
pub(super) mod tests;

use super::*;
use cloudflare::Cloudflare;
use resolver::Resolver;
use std::future::Future;

trait DnsProvider: Send + Sync {
    fn create_txt(&self, name: &str, value: &str) -> impl Future<Output = Result<String>> + Send;
    fn delete_txt(&self, handle: &str) -> impl Future<Output = Result<()>> + Send;
}

fn provider<'a>(storage: &'a SecretStore, c: &'a HttpsConfig) -> impl DnsProvider + 'a {
    providers::Selected(storage, c)
}

fn pending(c: &HttpsConfig) -> String {
    if c.dns_provider != "cloudflare" {
        return format!("sec:pending-{}-{}-{}", c.dns_provider, c.token_id, c.domain);
    }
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
    present_with(
        storage,
        c,
        &provider(storage, c),
        &Resolver::new()?,
        value,
        Duration::from_secs(5),
    )
    .await
}

async fn present_with(
    storage: &SecretStore,
    c: &HttpsConfig,
    provider: &impl DnsProvider,
    resolver: &Resolver<'_>,
    value: &str,
    interval: Duration,
) -> Result<()> {
    let original = format!("_acme-challenge.{}", c.domain);
    let owner = resolver.owner(&original).await?;
    create(storage, c, provider, &owner, value).await?;
    // The initial CNAME lookup may have primed an NXDOMAIN cache for
    // a newly created owner. Allow for a five-minute negative TTL.
    for _ in 0..72 {
        sleep(interval).await;
        if resolver
            .propagated(&original, &owner, value)
            .await
            .unwrap_or(false)
        {
            return Ok(());
        }
    }
    anyhow::bail!("DNS propagation timeout")
}
