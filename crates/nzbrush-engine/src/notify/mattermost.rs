//! Mattermost incoming webhooks using Apprise mmost(s) URLs.
use super::{apprise_http_origin, percent_decode_utf8_strict, send_http_post_with_client};
use crate::http_client::build_http_client_no_redirect;
use nzbrush_core::config::Config;
use url::Url;

pub(super) async fn send(
    cfg: &Config,
    url: &Url,
    title: &str,
    message: &str,
) -> Result<(), String> {
    let origin = apprise_http_origin(url, url.scheme(), "Mattermost")?;
    let (prefix, token) = url
        .path()
        .trim_end_matches('/')
        .rsplit_once('/')
        .ok_or("Missing Mattermost webhook token")?;
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("Invalid Mattermost webhook token".into());
    }
    let mut channels = Vec::new();
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "mode" if !value.eq_ignore_ascii_case("webhook") => {
                return Err("Only Mattermost incoming webhooks are supported".into())
            }
            "channel" | "channels" | "to" => {
                for name in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let channel = name.strip_prefix('#').unwrap_or(name);
                    if channel.is_empty() {
                        return Err("Invalid Mattermost channel".into());
                    }
                    if !channels.iter().any(|c| c == channel) {
                        channels.push(channel.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    if channels.is_empty() {
        channels.push(String::new());
    }
    let target = format!("{origin}{prefix}/hooks/{token}");
    let client = build_http_client_no_redirect(&cfg.proxy, &target, 15)
        .map_err(|_| "Mattermost client setup failed")?;
    let mut body = serde_json::json!({"text":format!("**{title}**\n{message}")});
    if !url.username().is_empty() {
        body["username"] = percent_decode_utf8_strict(url.username())
            .map_err(|_| "Invalid Mattermost bot name")?
            .into();
    }
    let mut failure = None;
    for channel in channels {
        if !channel.is_empty() {
            body["channel"] = channel.into();
        }
        if let Err(error) =
            send_http_post_with_client(&client, &target, "Mattermost", |req| req.json(&body)).await
        {
            failure = Some(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::redact_url_secrets;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn webhook_prefix_channels_and_partial_failure() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw = format!(
            "mmost://NZB%20Bot@{}/chat/MyToken?channels=one,two,one",
            socket.local_addr().unwrap()
        );
        for url in [
            &raw[..],
            "https://example.invalid/chat/hooks/MyToken",
            "mmosts://example.invalid/MyToken",
        ] {
            assert!(!redact_url_secrets(url).contains("MyToken"));
        }
        let server = tokio::spawn(async move {
            for (channel, status) in [("one", "403 Forbidden"), ("two", "200 OK")] {
                let mut stream = BufReader::new(socket.accept().await.unwrap().0);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim(), "POST /chat/hooks/MyToken HTTP/1.1");
                let mut n = 0;
                loop {
                    line.clear();
                    assert!(stream.read_line(&mut line).await.unwrap() > 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(len) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        n = len.trim().parse().unwrap();
                    }
                }
                let mut payload = vec![0; n];
                stream.read_exact(&mut payload).await.unwrap();
                let data: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(data["channel"], channel);
                assert_eq!(data["username"], "NZB Bot");
                assert_eq!(data["text"], "**完成**\nfile");
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let mut cfg = Config::default();
        cfg.proxy.no_proxy = vec!["*".into()];
        let error = send(&cfg, &Url::parse(&raw).unwrap(), "完成", "file")
            .await
            .unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(!error.contains("MyToken"));
        server.await.unwrap();
    }
}
