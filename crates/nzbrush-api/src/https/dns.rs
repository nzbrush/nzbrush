use super::*;
use serde_json::{json, Value};
const API: &str = "https://api.cloudflare.com/client/v4";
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
fn token(storage: &SecretStore, c: &HttpsConfig) -> Result<String> {
    storage
        .get_secret(&format!("sec:token-{}", c.token_id))?
        .context("Missing Cloudflare token")
}
pub(super) async fn cleanup(storage: &SecretStore, c: &HttpsConfig) -> Result<()> {
    remove(storage, c, API).await
}
pub(super) async fn remove(storage: &SecretStore, c: &HttpsConfig, api: &str) -> Result<()> {
    let key = pending(c);
    let Some(id) = storage.get_secret(&key)? else {
        return Ok(());
    };
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid record ID"
    );
    let r = client()?
        .delete(format!("{api}/zones/{}/dns_records/{id}", c.zone_id))
        .bearer_auth(token(storage, c)?)
        .send()
        .await?;
    if r.status() != reqwest::StatusCode::NOT_FOUND {
        ensure!(
            r.error_for_status()?.json::<Value>().await?["success"] == true,
            "TXT deletion failed"
        )
    }
    storage.remove_secret(&key)?;
    Ok(())
}
pub(super) async fn create(
    storage: &SecretStore,
    c: &HttpsConfig,
    value: &str,
    api: &str,
) -> Result<()> {
    remove(storage, c, api).await?;
    let response = client()?
        .post(format!("{api}/zones/{}/dns_records",c.zone_id))
        .bearer_auth(token(storage,c)?)
        .json(&json!({"type":"TXT","name":format!("_acme-challenge.{}",c.domain),"content":value,"ttl":60}))
        .send().await?.error_for_status()?.json::<Value>().await?;
    ensure!(
        response["success"] == true,
        "Cloudflare rejected TXT record"
    );
    let id = response["result"]["id"]
        .as_str()
        .context("Missing record ID")?;
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid record ID"
    );
    if let Err(error) = storage.put_secret_at(&pending(c), id) {
        // We own only this TXT ID. Never enumerate/delete matching names.
        let _ = client()?
            .delete(format!("{api}/zones/{}/dns_records/{id}", c.zone_id))
            .bearer_auth(token(storage, c)?)
            .send()
            .await;
        return Err(error.into());
    }
    Ok(())
}
pub(super) async fn present(storage: &SecretStore, c: &HttpsConfig, value: &str) -> Result<()> {
    create(storage, c, value, API).await?;
    // Wait until a public resolver returns this specific proof, not a stale TXT.
    let client = client()?;
    let name = format!("_acme-challenge.{}", c.domain);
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
