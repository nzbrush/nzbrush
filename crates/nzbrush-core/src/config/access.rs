use serde::Deserialize;

pub fn validate_local_range_entry(entry: &str) -> Result<(), String> {
    let raw = entry.trim();
    let (ip, prefix) = raw
        .split_once('/')
        .map_or((raw, None), |(ip, p)| (ip, Some(p)));
    let max = match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => 32,
        Ok(std::net::IpAddr::V6(_)) => 128,
        Err(_) => return Err("Expected an IP address or CIDR in local_ranges".into()),
    };
    if prefix.is_some_and(|p| {
        !p.bytes().all(|b| b.is_ascii_digit())
            || !matches!(p.parse::<u8>(),Ok(bits) if bits>0 && bits<=max)
    }) {
        return Err("Invalid prefix length in local_ranges".into());
    }
    Ok(())
}

pub(super) fn deserialize_local_ranges<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<String>, D::Error> {
    let mut values = Vec::<String>::deserialize(d)?;
    for value in &mut values {
        *value = value.trim().to_owned();
        validate_local_range_entry(value).map_err(serde::de::Error::custom)?;
    }
    Ok(values)
}

/// Accept bare DNS names and IP addresses, without URLs, wildcards or ports.
pub fn validate_host_whitelist_entry(entry: &str) -> Result<(), String> {
    let raw = entry.trim();
    if raw.parse::<std::net::IpAddr>().is_ok()
        || raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
    {
        return Ok(());
    }
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Ok(());
    }
    Err("Expected an exact hostname or IP without a port in host_whitelist".into())
}

pub(super) fn deserialize_host_whitelist<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<String>, D::Error> {
    let mut values = Vec::<String>::deserialize(d)?;
    for value in &mut values {
        *value = value.trim().to_owned();
        validate_host_whitelist_entry(value).map_err(serde::de::Error::custom)?;
    }
    Ok(values)
}

/// CSP sources must be exact origins. Never splice raw configuration into a header.
pub fn frame_origins(values: &[String]) -> Result<Vec<String>, &'static str> {
    const ERR: &str = "Expected up to 16 exact HTTPS origins without credentials or paths";
    if values.len() > 16 {
        return Err(ERR);
    }
    let mut result = Vec::new();
    for raw in values {
        let url = url::Url::parse(raw).map_err(|_| ERR)?;
        let normalized = url.origin().ascii_serialization();
        if url.scheme() != "https"
            || url.port() == Some(0)
            || !url
                .host_str()
                .is_some_and(|h| validate_host_whitelist_entry(h).is_ok())
            || !(raw
                .strip_suffix('/')
                .unwrap_or(raw)
                .eq_ignore_ascii_case(&normalized)
                || (url.port().is_none()
                    && raw
                        .strip_suffix('/')
                        .unwrap_or(raw)
                        .eq_ignore_ascii_case(&format!("{normalized}:443"))))
        {
            return Err(ERR);
        }
        if !result.contains(&normalized) {
            result.push(normalized);
        }
    }
    Ok(result)
}
