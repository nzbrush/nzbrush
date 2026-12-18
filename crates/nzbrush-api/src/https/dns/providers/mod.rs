mod alidns;
mod azure;
mod digitalocean;
mod dnspod;
mod duckdns;
mod godaddy;
mod google;
mod hetzner;
mod namecheap;
mod ovh;
mod porkbun;
mod preflight;
pub(in crate::https) use preflight::probe;
mod route53;
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{Method, RequestBuilder, Response};
use ring::{digest, hmac};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[cfg(test)]
mod tests;

pub(super) struct Selected<'a>(pub &'a SecretStore, pub &'a HttpsConfig);

#[derive(Serialize, Deserialize)]
struct Proof {
    name: String,
    value: String,
    id: String,
}
struct Api<'a> {
    zone: &'a str,
    keys: BTreeMap<String, String>,
    http: reqwest::Client,
    #[cfg(test)]
    endpoint: Option<String>,
}
macro_rules! backends {
    ($($id:ident => $label:literal [$($key:literal),+]),+) => {

        const PROFILES:&[(&str,&str,&[&str])]=&[
            ("cloudflare","Cloudflare",&["API Token"]),
            $((stringify!($id),$label,&[$($key),+])),+
        ];
        async fn update(provider:&str,a:&Api<'_>,p:&mut Proof,add:bool)->Result<()> {
            match provider {
                $(stringify!($id)=>$id::update(a,p,add).await,)+
                _=>anyhow::bail!("Unknown DNS provider"),
            }
        }
    }
}
backends! {
    route53=>"AWS Route 53" ["HostedZoneId","AccessKeyId","SecretAccessKey","SessionToken?"],
    alidns=>"AliDNS" ["AccessKeyId","AccessKeySecret"],
    dnspod=>"Tencent Cloud DNSPod" ["SecretId","SecretKey"],
    porkbun=>"Porkbun" ["apikey","secretapikey"],
    namecheap=>"Namecheap" ["ApiUser","ApiKey","ClientIp"],
    ovh=>"OVHcloud" ["Region (eu/ca/us)","ApplicationKey","ApplicationSecret","ConsumerKey"],
    hetzner=>"Hetzner" ["Token"],
    digitalocean=>"DigitalOcean" ["Token"],
    godaddy=>"GoDaddy" ["Key","Secret"],
    google=>"Google Cloud DNS" ["ManagedZone","ServiceAccountJSON"],
    azure=>"Azure DNS" ["SubscriptionId","ResourceGroup","TenantId","ClientId","ClientSecret"],
    duckdns=>"DuckDNS" ["Token"]
}
pub(in crate::https) fn profiles() -> Value {
    json!(PROFILES)
}
fn parse(provider: &str, v: &str) -> Result<BTreeMap<String, String>> {
    ensure!(v.len() <= 16384, "Credentials too long");
    let fields = PROFILES
        .iter()
        .find(|(id, _, _)| *id == provider)
        .context("Unknown provider")?
        .2;
    let map: BTreeMap<String, String> = serde_json::from_str(v)?;
    for k in fields {
        let key = k.trim_end_matches('?');
        let val = map.get(key).map(String::as_str).unwrap_or_default();
        if val.is_empty() && k.ends_with('?') {
            continue;
        }
        ensure!(
            !val.is_empty() && !val.contains(char::is_control),
            "Invalid credential"
        );
        match key {
            "ClientIp" => {
                val.parse::<std::net::Ipv4Addr>()?;
            }
            "Region (eu/ca/us)" => ensure!(matches!(val, "eu" | "ca" | "us"), "Invalid region"),
            "ServiceAccountJSON" => {
                google::account(val)?;
            }
            "HostedZoneId" | "ManagedZone" | "ResourceGroup" | "SubscriptionId" | "TenantId" => {
                ensure!(valid_id(val), "Invalid resource ID")
            }
            _ => ensure!(val.bytes().all(|b| b.is_ascii_graphic()), "Invalid key"),
        }
    }
    Ok(map)
}
pub(in crate::https) fn valid_credentials(c: &HttpsConfig, v: &str) -> bool {
    if c.dns_provider == "cloudflare" {
        return !v.is_empty()
            && v.len() <= 1024
            && v.bytes().all(|b| b.is_ascii_graphic() && b != b'[');
    }
    parse(&c.dns_provider, v).is_ok()
}
fn valid_id(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'(' | b')'))
}
impl Selected<'_> {
    async fn apply(&self, p: &mut Proof, add: bool) -> Result<()> {
        let c = self.1;
        let raw = self
            .0
            .get_secret(&format!("sec:token-{}", c.token_id))?
            .context("Missing credentials")?;
        let (provider, zone, token): (String, String, String) = serde_json::from_str(&raw)?;
        ensure!(
            provider == c.dns_provider && zone == c.zone_id,
            "DNS credential binding changed"
        );
        let a = Api {
            zone: &zone,
            keys: parse(&provider, &token)?,
            http: client()?,
            #[cfg(test)]
            endpoint: None,
        };
        a.relative(p)?;
        ensure!(
            !p.value.is_empty()
                && p.value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "Invalid DNS proof"
        );
        ensure!(p.id.is_empty() || valid_id(&p.id), "Invalid record ID");
        // Request errors can include signed URLs. Never pass them to diagnostics.
        update(&provider, &a, p, add)
            .await
            .map_err(|_| anyhow::anyhow!("DNS update failed for {provider}"))
    }
}
impl DnsProvider for Selected<'_> {
    async fn create_txt(&self, name: &str, value: &str) -> Result<String> {
        if self.1.dns_provider == "cloudflare" {
            return Cloudflare::new(self.0, self.1)
                .create_txt(name, value)
                .await;
        }
        let mut p = Proof {
            name: name.into(),
            value: value.into(),
            id: String::new(),
        };
        self.apply(&mut p, true).await?;
        Ok(serde_json::to_string(&p)?)
    }
    async fn delete_txt(&self, handle: &str) -> Result<()> {
        if self.1.dns_provider == "cloudflare" {
            return Cloudflare::new(self.0, self.1).delete_txt(handle).await;
        }
        let mut p = serde_json::from_str(handle)?;
        self.apply(&mut p, false).await
    }
}
impl Api<'_> {
    fn relative<'b>(&self, p: &'b Proof) -> Result<&'b str> {
        ensure!(
            p.name.split('.').all(|l| !l.is_empty()
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))),
            "Invalid record name"
        );
        if p.name == self.zone {
            return Ok("");
        }
        p.name
            .strip_suffix(self.zone)
            .and_then(|s| s.strip_suffix('.'))
            .context("Outside configured DNS zone")
    }
    fn label<'b>(&self, p: &'b Proof) -> Result<&'b str> {
        let r = self.relative(p)?;
        Ok(if r.is_empty() { "@" } else { r })
    }
    fn req(&self, method: Method, url: &str) -> RequestBuilder {
        #[cfg(test)]
        if let Some(base) = &self.endpoint {
            return self.http.request(
                method,
                format!("{base}/{}", url.strip_prefix("https://").unwrap()),
            );
        }
        self.http.request(method, url)
    }
}
impl Proof {
    fn record(&mut self, v: &Value) -> Result<()> {
        let id = match v {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => anyhow::bail!("Missing DNS ID"),
        };
        ensure!(valid_id(&id), "Invalid DNS ID");
        self.id = id;
        Ok(())
    }
    fn quoted(&self) -> String {
        format!("\"{}\"", self.value)
    }
}
async fn send(r: RequestBuilder) -> Result<Response> {
    let response = r.send().await?;
    ensure!(response.status().is_success(), "DNS API request failed");
    Ok(response)
}
async fn json(r: RequestBuilder) -> Result<Value> {
    Ok(send(r).await?.json().await?)
}
async fn optional(r: RequestBuilder) -> Result<Option<Value>> {
    let res = r.send().await?;
    if res.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(res.status().is_success(), "DNS lookup failed");
    Ok(Some(res.json().await?))
}
async fn delete(r: RequestBuilder) -> Result<()> {
    let res = r.send().await?;
    ensure!(
        res.status().is_success() || res.status() == StatusCode::NOT_FOUND,
        "DNS delete failed"
    );
    Ok(())
}
fn hash(s: &str) -> String {
    hex::encode(digest::digest(&digest::SHA256, s.as_bytes()))
}
fn mac(k: &[u8], s: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), s.as_bytes())
        .as_ref()
        .to_vec()
}
fn pct(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
        .replace("%7E", "~")
        .replace('*', "%2A")
}
fn query(fields: &BTreeMap<&str, &str>) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
        .collect::<Vec<_>>()
        .join("&")
}
fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}
