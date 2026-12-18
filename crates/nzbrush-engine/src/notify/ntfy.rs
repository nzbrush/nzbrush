//! Apprise ntfy URL support. Public topics use HTTPS, private servers retain
//! the configured transport and never fall back to the public service.
use super::{apprise_http_origin, percent_decode_utf8_strict, send_http_post_with_client};
use crate::http_client::build_http_client_no_redirect;
use nzbrush_core::config::Config;
use url::Url;

enum Auth {
    Anonymous,
    Basic(String, String),
    Token(String),
}

fn decode(value: &str) -> Result<String, String> {
    percent_decode_utf8_strict(value)
        .ok()
        .filter(|s| !s.chars().any(char::is_control))
        .ok_or_else(|| "Invalid ntfy URL encoding".to_string())
}

fn parse(url: &Url) -> Result<(String, Vec<String>, Auth), String> {
    let mut method = None;
    let mut token = None;
    let mut cloud = None;
    for (key, val) in url.query_pairs() {
        match key.as_ref() {
            "auth" => method = Some(val.into_owned()),
            "token" => token = Some(val.into_owned()),
            "mode" if cloud.is_none() => cloud = Some(val == "cloud"),
            "mode" => return Err("Duplicate ntfy mode".into()),
            _ => {}
        }
    }
    let host = url.host_str().ok_or("Missing ntfy host")?;
    let (origin, path) = if url.path().is_empty() {
        // A bare topic is the only cloud shorthand. A trailing slash, port,
        // credentials or server address without a topic are configuration errors.
        if cloud != Some(true)
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || token.is_some()
            || host.eq_ignore_ascii_case("localhost")
            || host.eq_ignore_ascii_case("ntfy")
            || host.parse::<u64>().is_ok()
            || host.contains(['.', ':', '%'])
        {
            return Err("Missing ntfy topic: use host/topic or topic?mode=cloud".into());
        }
        ("https://ntfy.sh".to_owned(), host)
    } else {
        (
            apprise_http_origin(url, url.scheme(), "ntfy")?,
            url.path().trim_matches('/'),
        )
    };
    let mut topics = Vec::new();
    for part in path.split(['/', ',']) {
        let topic = decode(part)?;
        if topic.is_empty()
            || topic.len() > 64
            || !topic
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return Err("Invalid ntfy topic".into());
        }
        if !topics.contains(&topic) {
            topics.push(topic);
        }
    }
    let user = decode(url.username())?;
    let pass = url.password().map(decode).transpose()?;
    let auth = if let Some(token) = token {
        if !user.is_empty() || pass.is_some() || method.as_deref().is_some_and(|s| s != "token") {
            return Err("Ambiguous ntfy credentials".into());
        }
        Auth::Token(token)
    } else {
        match method.as_deref() {
            None if user.is_empty() && pass.is_none() => Auth::Anonymous,
            Some("token") if pass.is_none() => Auth::Token(user),
            None if pass.is_none() && user.starts_with("tk_") => Auth::Token(user),
            None | Some("basic") if !user.is_empty() && !user.contains(':') => {
                Auth::Basic(user, pass.unwrap_or_default())
            }
            _ => return Err("Invalid ntfy authentication".into()),
        }
    };
    if matches!(&auth, Auth::Token(t) if t.is_empty() || !t.bytes().all(|b|b.is_ascii_graphic())) {
        return Err("Invalid ntfy access token".into());
    }
    Ok((origin, topics, auth))
}

pub(super) async fn send(
    cfg: &Config,
    url: &Url,
    title: &str,
    message: &str,
) -> Result<(), String> {
    let (origin, topics, auth) = parse(url)?;
    let client = build_http_client_no_redirect(&cfg.proxy, &origin, 15)
        .map_err(|_| "Cannot initialize ntfy client".to_owned())?;
    let mut failure = None;
    for topic in topics {
        let target = format!("{origin}/{topic}");
        if let Err(err) = send_http_post_with_client(&client, &target, "ntfy", |req| {
            let req = match &auth {
                Auth::Anonymous => req,
                Auth::Basic(user, password) => req.basic_auth(user, Some(password)),
                Auth::Token(token) => req.bearer_auth(token),
            };
            req.header("Title", title).body(message.to_owned())
        })
        .await
        {
            failure = Some(err);
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::redact_url_secrets;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn cloud_shorthand_does_not_reinterpret_missing_private_topics() {
        for raw in ["ntfy://TopSecret?mode=cloud", "ntfys://ntfy.sh/TopSecret"] {
            let (origin, topics, _) = parse(&Url::parse(raw).unwrap()).unwrap();
            assert_eq!(origin, "https://ntfy.sh");
            assert_eq!(topics, ["TopSecret"]);
        }
        for raw in [
            "ntfy://internal",
            "ntfy://192.168.1.1?mode=cloud",
            "ntfy://localhost?mode=cloud",
            "ntfy://user:pass@internal",
            "ntfy://internal/",
            "ntfy://localhost",
            "ntfy://192.168.1.1",
            "ntfy://[::1]",
            "ntfys://internal:8443",
            "ntfy://ntfy.example",
            "ntfy://host?mode=private",
            "ntfy://host/topic/%2F",
            "ntfy://host/topic?token=",
        ] {
            assert!(parse(&Url::parse(raw).unwrap()).is_err(), "{raw}");
        }
        for raw in [
            "ntfy://TopSecret",
            "ntfy://tk_TopSecret@localhost/TopSecret",
            "ntfys://localhost/TopSecret?token=TopSecret",
        ] {
            assert!(!redact_url_secrets(raw).contains("TopSecret"));
        }
    }

    #[tokio::test]
    async fn private_topics_auth_partial_failure_and_no_redirect() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for (topic, auth, status) in [
                ("first", "Basic dXNlcjpwQHNz", "307 Temporary Redirect"),
                ("second", "Basic dXNlcjpwQHNz", "200 OK"),
                ("token", "Bearer tk_test", "200 OK"),
                ("custom", "Bearer secret", "200 OK"),
            ] {
                let (stream, _) = socket.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut headers = String::new();
                loop {
                    let mut line = String::new();
                    assert!(stream.read_line(&mut line).await.unwrap() > 0);
                    if line.trim().is_empty() {
                        break;
                    }
                    headers.push_str(&line);
                }
                assert!(headers.starts_with(&format!("POST /{topic} HTTP/1.1\r\n")));
                assert!(headers
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case(&format!("authorization: {auth}"))));
                let mut body = [0u8; 4];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"file");
                stream.write_all(format!("HTTP/1.1 {status}\r\nLocation: /unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            }
        });
        let mut cfg = Config::default();
        cfg.proxy.no_proxy = vec!["*".into()];
        let url = Url::parse(&format!("ntfy://user:p%40ss@{addr}/first/second/first")).unwrap();
        let err = send(&cfg, &url, "ready", "file").await.unwrap_err();
        assert_eq!(err, "ntfy returned HTTP 307 Temporary Redirect");
        for url in [
            format!("ntfy://tk%5Ftest@{addr}/token"),
            format!("ntfy://{addr}/custom?token=se%63ret"),
        ] {
            send(&cfg, &Url::parse(&url).unwrap(), "ready", "file")
                .await
                .unwrap();
        }
        server.await.unwrap();
    }
}
