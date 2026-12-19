//! DNS-01 delegation is discovered afresh for each order. DNS data may select
//! a record name, never an API endpoint, zone ID or bearer-token destination.
use anyhow::{ensure, Result};
use serde::Deserialize;
use std::collections::HashSet;

const MAX_ALIASES: usize = 8;
const CNAME: u16 = 5;
const TXT: u16 = 16;
const DOH: &str = "https://cloudflare-dns.com/dns-query";

pub(super) struct Resolver<'a> {
    client: reqwest::Client,
    endpoint: &'a str,
}

#[derive(Deserialize)]
struct Answer {
    name: String,
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "TC")]
    truncated: bool,
    #[serde(rename = "Answer", default)]
    answers: Vec<Answer>,
}

fn normalize(name: &str) -> Result<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    ensure!(
        name.len() <= 253
            && name.contains('.')
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            }),
        "Invalid challenge record name"
    );
    Ok(name.to_ascii_lowercase())
}

impl Reply {
    fn next_owner(&self, name: &str) -> Result<Option<String>> {
        let next = self.alias(name)?;
        ensure!(
            next.is_some() || !self.answers.iter().any(|r| r.kind == CNAME),
            "Unrelated DNS alias"
        );
        Ok(next)
    }

    fn alias(&self, owner: &str) -> Result<Option<String>> {
        let mut alias = None;
        for rr in self.answers.iter().filter(|r| r.kind == CNAME) {
            if normalize(&rr.name)? != owner {
                continue;
            }
            let target = normalize(&rr.data)?;
            ensure!(
                alias.as_ref().is_none_or(|prior| prior == &target),
                "Conflicting DNS aliases"
            );
            alias = Some(target);
        }
        Ok(alias)
    }

    // A recursive TXT response must connect the original name to the owner
    // where this order wrote the proof. Unrelated or stale TXT records don't count.
    fn proves(&self, original: &str, owner: &str, value: &str) -> Result<bool> {
        if self.status != 0 {
            return Ok(false);
        }
        let mut name = normalize(original)?;
        for _ in 0..=MAX_ALIASES {
            if let Some(next) = self.alias(&name)? {
                name = next;
                continue;
            }
            return Ok(name == owner
                && self.answers.iter().any(|r| {
                    r.kind == TXT
                        && normalize(&r.name).is_ok_and(|s| s == owner)
                        && (r.data == value
                            || r.data.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                                == Some(value))
                }));
        }
        Ok(false)
    }
}

impl<'a> Resolver<'a> {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            client: super::client()?,
            endpoint: DOH,
        })
    }

    #[cfg(test)]
    pub(super) fn with_endpoint(mut self, url: &'a str) -> Self {
        self.endpoint = url;
        self
    }

    async fn query(&self, name: &str, kind: &str) -> Result<Reply> {
        let reply = self
            .client
            .get(self.endpoint)
            .header("accept", "application/dns-json")
            .query(&[("name", name), ("type", kind)])
            .send()
            .await?
            .error_for_status()?
            .json::<Reply>()
            .await?;
        // NOERROR/NODATA and NXDOMAIN are normal for a name without a TXT yet.
        // Never guess that a failed lookup means there is no delegation.
        ensure!(
            !reply.truncated && matches!(reply.status, 0 | 3),
            "DNS lookup failed"
        );
        Ok(reply)
    }

    pub(super) async fn owner(&self, original: &str) -> Result<String> {
        let mut name = normalize(original)?;
        let mut seen = HashSet::new();
        for _ in 0..=MAX_ALIASES {
            ensure!(seen.insert(name.clone()), "CNAME loop");
            let reply = self.query(&name, "CNAME").await?;
            if let Some(next) = reply.next_owner(&name)? {
                name = next
            } else {
                return Ok(name);
            }
        }
        anyhow::bail!("CNAME chain too long")
    }

    pub(super) async fn propagated(
        &self,
        original: &str,
        owner: &str,
        value: &str,
    ) -> Result<bool> {
        self.query(original, "TXT")
            .await?
            .proves(original, owner, value)
    }
}
