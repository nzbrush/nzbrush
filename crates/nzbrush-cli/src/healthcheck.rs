use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HEALTH_RESPONSE_BYTES: usize = 64 * 1024;
const DEFAULT_HEALTHCHECK_HOST: &str = "127.0.0.1";
const DEFAULT_HEALTHCHECK_PORT: u16 = 8080;

fn healthcheck_url_for_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => {
            if v4.ip().is_unspecified() {
                format!("http://127.0.0.1:{}/healthz", v4.port())
            } else {
                format!("http://{}:{}/healthz", v4.ip(), v4.port())
            }
        }
        SocketAddr::V6(v6) => {
            if v6.ip().is_unspecified() {
                format!("http://[::1]:{}/healthz", v6.port())
            } else {
                format!("http://[{}]:{}/healthz", v6.ip(), v6.port())
            }
        }
    }
}

fn normalize_fallback_host(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "" | "0.0.0.0" | "*" => DEFAULT_HEALTHCHECK_HOST.to_string(),
        "::" | "[::]" => "[::1]".to_string(),
        _ if trimmed.contains(':') && !(trimmed.starts_with('[') && trimmed.ends_with(']')) => {
            format!("[{trimmed}]")
        }
        _ => trimmed.to_string(),
    }
}

pub fn resolve_healthcheck_url(
    explicit_url: Option<&str>,
    config_path: Option<&Path>,
    data_dir: &Path,
) -> Result<String> {
    resolve_healthcheck_url_with_env(explicit_url, config_path, data_dir, |key| {
        std::env::var(key).ok()
    })
}

pub(crate) fn resolve_healthcheck_url_with_env<F>(
    explicit_url: Option<&str>,
    config_path: Option<&Path>,
    data_dir: &Path,
    mut get_env: F,
) -> Result<String>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(url) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(url.to_string());
    }
    if let Some(env_url) = get_env("NZBRUSH_HEALTHCHECK_URL")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Ok(env_url);
    }
    if let Some(active_addr) = nzbrush_host::read_runtime_listener(data_dir) {
        return Ok(healthcheck_url_for_addr(active_addr));
    }

    let env_host = get_env("NZBRUSH_HOST")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let env_port = match get_env("NZBRUSH_PORT")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let port: u16 = raw
                .parse()
                .with_context(|| format!("invalid NZBRUSH_PORT value: {raw:?}"))?;
            if port == 0 {
                bail!("NZBRUSH_PORT must be between 1 and 65535");
            }
            Some(port)
        }
        None => None,
    };

    let loaded_cfg = if env_host.is_none() || env_port.is_none() {
        let candidate_path = config_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| data_dir.join("nzbrush.toml"));
        if candidate_path.is_file() {
            nzbrush_core::config::Config::load_toml(&candidate_path).ok()
        } else {
            None
        }
    } else {
        None
    };

    let raw_host = env_host
        .or_else(|| loaded_cfg.as_ref().map(|cfg| cfg.host.clone()))
        .unwrap_or_else(|| DEFAULT_HEALTHCHECK_HOST.to_string());
    let host = normalize_fallback_host(&raw_host);
    let port = env_port
        .or_else(|| loaded_cfg.as_ref().map(|cfg| cfg.port))
        .unwrap_or(DEFAULT_HEALTHCHECK_PORT);

    Ok(format!("http://{host}:{port}/healthz"))
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedHttpUrl {
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    let trimmed = raw.trim();
    if !trimmed
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
    {
        bail!("healthcheck URL must use http:// scheme: {raw}");
    }
    let rest = &trimmed[7..];
    let rest = rest.split('#').next().unwrap_or(rest);
    if rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid whitespace or control character in healthcheck URL: {raw}");
    }

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() || authority.contains('@') {
        bail!("invalid authority in healthcheck URL: {raw}");
    }

    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            bail!("unterminated IPv6 host in healthcheck URL: {raw}");
        };
        let host = &after_open[..close_idx];
        if host.is_empty() {
            bail!("empty IPv6 host in healthcheck URL: {raw}");
        }
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            80
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str, raw)?
        } else {
            bail!("invalid IPv6 authority in healthcheck URL: {raw}");
        };
        let host_header = if port == 80 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        };
        (host.to_string(), port, host_header)
    } else {
        let mut parts = authority.split(':');
        let host = parts.next().unwrap_or("");
        if host.is_empty() {
            bail!("empty host in healthcheck URL: {raw}");
        }
        let port = match (parts.next(), parts.next()) {
            (None, None) => 80,
            (Some(port_str), None) => parse_port(port_str, raw)?,
            _ => bail!("invalid host:port in healthcheck URL: {raw}"),
        };
        let host_header = if port == 80 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        (host.to_string(), port, host_header)
    };

    Ok(ParsedHttpUrl {
        host,
        port,
        host_header,
        path_and_query,
    })
}

fn parse_port(port_str: &str, raw: &str) -> Result<u16> {
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in healthcheck URL: {raw}"))?;
    if port == 0 {
        bail!("port 0 is not valid in healthcheck URL: {raw}");
    }
    Ok(port)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_content_length_and_chunked(header_block: &str) -> (Option<usize>, bool) {
    let mut content_length = None;
    let mut is_chunked = false;
    for line in header_block.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = value.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        }
    }
    (content_length, is_chunked)
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = find_subslice(input, b"\r\n") else {
            bail!("malformed chunked HTTP response");
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .context("non-UTF-8 HTTP chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("invalid HTTP chunk size {size_line:?}"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            bail!("truncated chunked HTTP response");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

async fn fetch_http_get(parsed: &ParsedHttpUrl) -> Result<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .await
        .with_context(|| format!("failed to connect to {}:{}", parsed.host, parsed.port))?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nzbrush-healthcheck/{}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        parsed.path_and_query,
        parsed.host_header,
        env!("CARGO_PKG_VERSION"),
    );
    stream
        .write_all(request.as_bytes())
        .await
        .context("failed to send HTTP request")?;
    stream
        .flush()
        .await
        .context("failed to flush HTTP request")?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;

    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .context("failed to read HTTP response")?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > MAX_HEALTH_RESPONSE_BYTES {
            bail!("HTTP response exceeded {MAX_HEALTH_RESPONSE_BYTES} bytes");
        }
        buf.extend_from_slice(&chunk[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                header_end = Some(pos);
                let header_str =
                    std::str::from_utf8(&buf[..pos]).context("non-UTF-8 HTTP response headers")?;
                let (cl, is_chunked) = parse_content_length_and_chunked(header_str);
                if !is_chunked {
                    content_length = cl;
                }
            }
        }

        if let (Some(h_end), Some(cl)) = (header_end, content_length) {
            if buf.len() >= h_end + 4 + cl {
                break;
            }
        }
    }

    let Some(h_end) = header_end else {
        bail!("incomplete HTTP response (missing header terminator)");
    };
    let header_str =
        std::str::from_utf8(&buf[..h_end]).context("non-UTF-8 HTTP response headers")?;
    let status_line = header_str
        .split("\r\n")
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status line"))?;
    if !status_line.starts_with("HTTP/") {
        bail!("invalid HTTP status line: {status_line}");
    }
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status code in {status_line:?}"))?
        .parse()
        .with_context(|| format!("invalid HTTP status code in {status_line:?}"))?;

    let (cl, is_chunked) = parse_content_length_and_chunked(header_str);
    let raw_body = &buf[h_end + 4..];
    let body = if is_chunked {
        decode_chunked(raw_body)?
    } else if let Some(expected) = cl {
        if raw_body.len() < expected {
            bail!(
                "truncated HTTP response body (expected {expected} bytes, got {})",
                raw_body.len()
            );
        }
        raw_body[..expected].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok((status_code, body))
}

pub async fn run_healthcheck(url: &str, timeout_secs: u64) -> Result<()> {
    if timeout_secs == 0 {
        bail!("--timeout-secs must be at least 1");
    }
    let parsed = parse_http_url(url)?;
    let timeout = Duration::from_secs(timeout_secs);
    let (status_code, body) = match tokio::time::timeout(timeout, fetch_http_get(&parsed)).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => bail!("healthcheck failed for {url}: {err}"),
        Err(_) => bail!("healthcheck failed for {url}: timed out after {timeout_secs}s"),
    };

    let json_status = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(str::to_string));

    if status_code != 200 {
        if let Some(state) = json_status {
            bail!("healthcheck failed for {url}: HTTP {status_code} ({state})");
        }
        bail!("healthcheck failed for {url}: HTTP {status_code}");
    }

    if json_status.as_deref() != Some("ok") {
        bail!("healthcheck failed for {url}: HTTP 200 but response did not report status=\"ok\"");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_ipv6_http_urls() {
        assert_eq!(
            parse_http_url("http://127.0.0.1:8080/healthz").unwrap(),
            ParsedHttpUrl {
                host: "127.0.0.1".into(),
                port: 8080,
                host_header: "127.0.0.1:8080".into(),
                path_and_query: "/healthz".into(),
            }
        );
        assert_eq!(
            parse_http_url("http://[::1]:9090/nzbrush/healthz").unwrap(),
            ParsedHttpUrl {
                host: "::1".into(),
                port: 9090,
                host_header: "[::1]:9090".into(),
                path_and_query: "/nzbrush/healthz".into(),
            }
        );
        assert_eq!(
            parse_http_url("http://localhost/healthz?check=1").unwrap(),
            ParsedHttpUrl {
                host: "localhost".into(),
                port: 80,
                host_header: "localhost".into(),
                path_and_query: "/healthz?check=1".into(),
            }
        );
        assert!(parse_http_url("https://127.0.0.1:8080/healthz").is_err());
        assert!(parse_http_url("http://127.0.0.1:8080/healthz\r\nX-Bad: 1").is_err());
    }

    #[test]
    fn decodes_chunked_response_body() {
        let raw = b"11\r\n{\"status\":\"ok\",\"s\r\n12\r\nervice\":\"nzbrush\"}\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw).unwrap();
        assert_eq!(decoded, br#"{"status":"ok","service":"nzbrush"}"#);
    }

    #[test]
    fn resolve_healthcheck_url_honors_explicit_runtime_env_and_config_precedence() {
        use nzbrush_core::config::Config;
        use std::collections::HashMap;

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let cfg_path = data_dir.join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.host = "0.0.0.0".into();
        cfg.port = 9191;
        cfg.url_base = "/nzbrush/".into();
        cfg.save_toml(&cfg_path).unwrap();

        let runtime_path = nzbrush_host::runtime_listener_path(&data_dir);
        std::fs::write(&runtime_path, "addr=0.0.0.0:8080\npid=42\nseq=1\n").unwrap();

        let empty_env = |_k: &str| None;

        // 1. Explicit --url wins over everything (including runtime listener & env).
        let mut env_all = HashMap::from([
            (
                "NZBRUSH_HEALTHCHECK_URL",
                "http://127.0.0.1:7777/custom/healthz".to_string(),
            ),
            ("NZBRUSH_HOST", "127.0.0.2".to_string()),
            ("NZBRUSH_PORT", "6666".to_string()),
        ]);
        let url = resolve_healthcheck_url_with_env(
            Some("http://127.0.0.1:9999/explicit/healthz"),
            Some(&cfg_path),
            &data_dir,
            |k| env_all.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(url, "http://127.0.0.1:9999/explicit/healthz");

        // 2. NZBRUSH_HEALTHCHECK_URL wins when --url is omitted.
        let url = resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, |k| {
            env_all.get(k).cloned()
        })
        .unwrap();
        assert_eq!(url, "http://127.0.0.1:7777/custom/healthz");

        // 3. Active runtime listener wins over NZBRUSH_HOST/NZBRUSH_PORT and pending TOML changes,
        //    probing root /healthz without depending on url_base.
        env_all.insert("NZBRUSH_HEALTHCHECK_URL", "   ".into());
        let url = resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, |k| {
            env_all.get(k).cloned()
        })
        .unwrap();
        assert_eq!(url, "http://127.0.0.1:8080/healthz");

        // IPv6 unspecified runtime listener maps to [::1]; specific IPv4/IPv6 addresses are preserved.
        std::fs::write(&runtime_path, "addr=[::]:8081\npid=42\nseq=2\n").unwrap();
        let url =
            resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, empty_env).unwrap();
        assert_eq!(url, "http://[::1]:8081/healthz");

        std::fs::write(&runtime_path, "addr=127.0.0.2:8082\npid=42\nseq=3\n").unwrap();
        let url =
            resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, empty_env).unwrap();
        assert_eq!(url, "http://127.0.0.2:8082/healthz");

        // 4. Without a runtime listener file, NZBRUSH_HOST + NZBRUSH_PORT win over static config.
        std::fs::remove_file(&runtime_path).unwrap();
        let url = resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, |k| {
            env_all.get(k).cloned()
        })
        .unwrap();
        assert_eq!(url, "http://127.0.0.2:6666/healthz");

        // NZBRUSH_PORT alone overrides config port while normalizing config host and probing root /healthz.
        env_all.remove("NZBRUSH_HOST");
        let url = resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, |k| {
            env_all.get(k).cloned()
        })
        .unwrap();
        assert_eq!(url, "http://127.0.0.1:6666/healthz");

        // 5. Reads host + port from --data-dir/nzbrush.toml when env vars are unset (ignores url_base).
        let url = resolve_healthcheck_url_with_env(None, None, &data_dir, empty_env).unwrap();
        assert_eq!(url, "http://127.0.0.1:9191/healthz");

        // Also reads from explicit --config path outside data_dir, bracketing IPv6 hosts.
        let alt_cfg_path = tmp.path().join("custom.toml");
        let mut alt_cfg = Config::with_base_dir(&data_dir);
        alt_cfg.host = "::".into();
        alt_cfg.port = 9292;
        alt_cfg.url_base = "/ignored".into();
        alt_cfg.save_toml(&alt_cfg_path).unwrap();
        let url =
            resolve_healthcheck_url_with_env(None, Some(&alt_cfg_path), tmp.path(), empty_env)
                .unwrap();
        assert_eq!(url, "http://[::1]:9292/healthz");

        // 6. Falls back to default 127.0.0.1:8080/healthz when no config exists.
        let missing_dir = tmp.path().join("missing");
        let url = resolve_healthcheck_url_with_env(None, None, &missing_dir, empty_env).unwrap();
        assert_eq!(url, "http://127.0.0.1:8080/healthz");

        // 7. Rejects invalid or zero NZBRUSH_PORT when falling back to env/config.
        assert!(
            resolve_healthcheck_url_with_env(None, None, &missing_dir, |k| {
                (k == "NZBRUSH_PORT").then(|| "not-a-port".to_string())
            })
            .is_err()
        );
        assert!(
            resolve_healthcheck_url_with_env(None, None, &missing_dir, |k| {
                (k == "NZBRUSH_PORT").then(|| "0".to_string())
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn healthcheck_keeps_probing_active_listener_after_pending_port_and_url_base_edit() {
        use nzbrush_core::config::Config;
        use nzbrush_host::{serve, Lifecycle, ServeOptions};
        use tokio::sync::{mpsc, oneshot};

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let cfg_path = data_dir.join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.host = "127.0.0.1".into();
        cfg.port = 0;
        cfg.save_toml(&cfg_path).unwrap();

        let opts = ServeOptions {
            config_path: cfg_path.clone(),
            data_dir: data_dir.clone(),
            host: None,
            port: None,
            http: true,
        };

        let (step_tx, mut steps) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let run = serve(
            &opts,
            async {
                let _ = stop_rx.await;
            },
            move |step| {
                let _ = step_tx.send(step);
            },
        );
        let drive = async move {
            let Lifecycle::Started(running) =
                tokio::time::timeout(Duration::from_secs(30), steps.recv())
                    .await
                    .expect("serve start timed out")
                    .expect("serve exited early")
            else {
                panic!("expected Started");
            };
            let bound = running.http_addr.expect("expected active HTTP listener");

            // Persist a pending-restart port and url_base edit to disk without restarting.
            let mut edited = Config::load_toml(&cfg_path).unwrap();
            edited.port = if bound.port() == 59999 { 59998 } else { 59999 };
            edited.url_base = "/pending-prefix".into();
            edited.save_toml(&cfg_path).unwrap();

            let resolved =
                resolve_healthcheck_url_with_env(None, Some(&cfg_path), &data_dir, |_| None)
                    .unwrap();
            assert_eq!(
                resolved,
                format!("http://127.0.0.1:{}/healthz", bound.port())
            );
            run_healthcheck(&resolved, 5)
                .await
                .expect("healthcheck should keep succeeding against active listener");

            stop_tx.send(()).unwrap();
        };
        let (res, _) = tokio::join!(run, drive);
        res.unwrap();
    }
}
