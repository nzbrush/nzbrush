//! Read-only provider operations. Never invoke a record update to test credentials.
use super::*;

pub(in crate::https) async fn probe(c: &HttpsConfig, token: &str) -> Result<(String, bool)> {
    let owner = Resolver::new()?
        .owner(&format!("_acme-challenge.{}", c.domain))
        .await?;
    ensure!(valid_credentials(c, token), "Invalid credentials");
    let api = Api {
        zone: &c.zone_id,
        keys: if c.dns_provider == "cloudflare" {
            BTreeMap::new()
        } else {
            parse(&c.dns_provider, token)?
        },
        http: client()?,
        #[cfg(test)]
        endpoint: None,
    };
    let checked = inspect(&api, &c.dns_provider, &owner, token).await?;
    Ok((owner, checked))
}

pub(super) async fn inspect(a: &Api<'_>, provider: &str, owner: &str, token: &str) -> Result<bool> {
    let z = a.zone;
    let k = &a.keys;
    let get = |url: &str| a.req(Method::GET, url);
    if provider == "cloudflare" {
        let root = format!("https://api.cloudflare.com/client/v4/zones/{z}");
        let zone = json(get(&root).bearer_auth(token)).await?;
        let domain = zone["result"]["name"].as_str().context("Missing zone")?;
        ensure!(
            zone["success"] == true && (owner == domain || owner.ends_with(&format!(".{domain}"))),
            "Zone mismatch"
        );
        let result = json(
            get(&format!("{root}/dns_records"))
                .query(&[("type", "TXT"), ("name", owner)])
                .bearer_auth(token),
        )
        .await?;
        ensure!(result["success"] == true, "Read failed");
        return Ok(true);
    }
    let p = Proof {
        name: owner.to_owned(),
        value: String::new(),
        id: String::new(),
    };
    let label = a.label(&p)?;
    match provider {
        "duckdns" => {
            ensure!(
                z.strip_suffix(".duckdns.org")
                    .is_some_and(|s| !s.is_empty() && !s.contains('.')),
                "Invalid zone"
            );
            return Ok(false);
        }
        "alidns" => {
            let v = alidns::signed(
                a,
                BTreeMap::from([("Action", "DescribeDomainInfo"), ("DomainName", z)]),
            )
            .await?;
            ensure!(v["DomainName"] == z, "Zone mismatch");
        }
        "dnspod" => {
            let v = dnspod::signed(a, "DescribeDomain", json!({"Domain":z})).await?;
            ensure!(v["Response"]["DomainInfo"]["Domain"] == z, "Zone mismatch");
        }
        "azure" => {
            let (scope, bearer) = azure::authorize(a).await?;
            send(
                get(&format!(
                    "{scope}/providers/Microsoft.Network/dnsZones/{z}?api-version=2018-05-01"
                ))
                .bearer_auth(bearer),
            )
            .await?;
        }
        "route53" => {
            let path = format!("/2013-04-01/hostedzone/{}/rrset", k["HostedZoneId"]);
            let xml = send(route53::signed(a, Method::GET, &path, "maxitems=1", ""))
                .await?
                .text()
                .await?;
            ensure!(xml.contains(&format!("<Name>{z}.</Name>")), "Zone mismatch");
        }
        "google" => {
            let sa: Value = serde_json::from_str(&k["ServiceAccountJSON"])?;
            let project = sa["project_id"].as_str().context("Missing project")?;
            let url = format!(
                "https://dns.googleapis.com/dns/v1/projects/{project}/managedZones/{}",
                k["ManagedZone"]
            );
            let v = json(get(&url).bearer_auth(google::oauth(a).await?)).await?;
            ensure!(v["dnsName"] == format!("{z}."), "Zone mismatch");
        }
        "porkbun" => {
            let url = format!(
                "https://api.porkbun.com/api/json/v3/dns/retrieveByNameType/{z}/TXT/{label}"
            );
            let v = json(
                a.req(Method::POST, &url)
                    .json(&json!({"apikey":k["apikey"],"secretapikey":k["secretapikey"]})),
            )
            .await?;
            ensure!(v["status"] == "SUCCESS", "Record lookup failed");
        }
        "namecheap" => namecheap::inspect(a).await?,
        "ovh" => {
            send(ovh::request(a, Method::GET, "record?fieldType=TXT", "")).await?;
        }
        "hetzner" => {
            send(
                get(&format!(
                    "https://api.hetzner.cloud/v1/zones/{z}/rrsets?per_page=1"
                ))
                .bearer_auth(&k["Token"]),
            )
            .await?;
        }
        "digitalocean" => {
            send(
                get(&format!(
                    "https://api.digitalocean.com/v2/domains/{z}/records?per_page=1"
                ))
                .bearer_auth(&k["Token"]),
            )
            .await?;
        }
        "godaddy" => {
            send(
                get(&format!(
                    "https://api.godaddy.com/v1/domains/{z}/records/TXT"
                ))
                .header(
                    "Authorization",
                    format!("sso-key {}:{}", k["Key"], k["Secret"]),
                ),
            )
            .await?;
        }
        _ => anyhow::bail!("Unsupported provider"),
    }
    Ok(true)
}

#[cfg(test)]
#[tokio::test]
async fn preflight_checks_zone_before_dispatch_and_never_updates_duckdns() {
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let a = Api {
        zone: "unit.duckdns.org",
        keys: BTreeMap::new(),
        http: client().unwrap(),
        endpoint: Some("http://127.0.0.1:0".into()),
    };
    assert!(
        !inspect(&a, "duckdns", "_acme-challenge.unit.duckdns.org", "")
            .await
            .unwrap()
    );
    assert_eq!(
        inspect(
            &a,
            "digitalocean",
            "_acme-challenge.notunit.duckdns.org",
            ""
        )
        .await
        .unwrap_err()
        .to_string(),
        "Outside configured DNS zone"
    );
}
