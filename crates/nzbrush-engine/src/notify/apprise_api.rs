//! Stateful Apprise API. Destination credentials remain on the Apprise server.
use super::{
    apprise_http_origin, percent_decode_utf8_strict, send_http_post_with_client, Config,
    NotifyEvent, Url,
};

pub(super) async fn send(
    cfg: &Config,
    url: &Url,
    event: NotifyEvent,
    title: &str,
    body: &str,
) -> Result<(), String> {
    let decode = |s: &str| {
        percent_decode_utf8_strict(s).map_err(|_| "Invalid Apprise API encoding".to_owned())
    };
    let (prefix, key) = url
        .path()
        .trim_end_matches('/')
        .rsplit_once('/')
        .ok_or("Missing Apprise configuration ID")?;
    let key = decode(key)?;
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        || matches!(key.as_str(), "." | "..")
    {
        return Err("Invalid Apprise configuration ID".into());
    }
    let mut legacy = false;
    let mut payload = serde_json::json!({"title":title,"body":body,"type":match event{
        NotifyEvent::Complete|NotifyEvent::QueueDone=>"success",
        NotifyEvent::Failed|NotifyEvent::Error|NotifyEvent::DiskFull=>"failure",
        NotifyEvent::Warning|NotifyEvent::QuotaReached|NotifyEvent::LoginFailed=>"warning",
        _=>"info"
    }});
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "v" | "version" if matches!(v.as_ref(), "1" | "2") => legacy = v == "1",
            "tag" if !v.is_empty() => payload["tag"] = serde_json::json!(v),
            _ => return Err("Unsupported Apprise API option".into()),
        }
    }
    let mut target = format!(
        "{}{prefix}/notify",
        apprise_http_origin(url, url.scheme(), "Apprise API")?
    );
    if legacy {
        target.push('/');
        target.push_str(&key);
    }
    let client = crate::http_client::build_http_client_no_redirect(&cfg.proxy, &target, 15)
        .map_err(|_| "Cannot initialize Apprise API client")?;
    let user = decode(url.username())?;
    let password = url.password().map(decode).transpose()?;
    send_http_post_with_client(&client, &target, "Apprise API", |mut req| {
        if !legacy {
            req = req.header("X-Apprise-Config-ID", key);
        }
        if !user.is_empty() || password.is_some() {
            req = req.basic_auth(user, password);
        }
        req.json(&payload)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn stateful_versions_and_redirects() {
        let mut cfg = Config::default();
        cfg.proxy.no_proxy = vec!["*".into()];
        for v in [1, 2] {
            let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!(
                "apprise://u:p@{}/api/secret?v={v}&tag=media",
                socket.local_addr().unwrap()
            ))
            .unwrap();
            let server = async {
                let (mut tcp, _) = socket.accept().await.unwrap();
                let mut data = Vec::new();
                loop {
                    let n = tcp.read_buf(&mut data).await.unwrap();
                    assert_ne!(n, 0);
                    if data.ends_with(b"}") {
                        break;
                    }
                }
                let msg = String::from_utf8(data).unwrap().to_lowercase();
                assert!(msg.starts_with(if v == 1 {
                    "post /api/notify/secret "
                } else {
                    "post /api/notify "
                }));
                assert_eq!(msg.contains("x-apprise-config-id: secret"), v == 2);
                assert!(
                    msg.contains("authorization: basic ")
                        && msg.contains("media")
                        && msg.contains("failure")
                );
                tcp.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            };
            let (result, ()) = tokio::join!(
                send(&cfg, &url, NotifyEvent::Failed, "title", "body"),
                server
            );
            let err = result.unwrap_err();
            assert!(err.contains("307") && !err.contains("secret"));
        }
    }
}
