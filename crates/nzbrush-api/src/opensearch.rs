//! OpenSearch description, so browsers can add the Web UI search as a search engine.

use crate::auth::{authority_host, resolve_client_access};
use crate::format::xml_escape;
use crate::ui::normalize_url_base;
use crate::ApiState;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use std::net::SocketAddr;

/// Marks requests that arrived on the built-in HTTPS listener.
#[derive(Clone, Copy, Debug)]
pub struct TlsRequest;

/// The address the browser used. The Host header has already passed the host whitelist;
/// the scheme comes from the listener, or from `X-Forwarded-Proto` of a trusted proxy.
fn browser_origin(
    tls: bool,
    peer_is_trusted_proxy: bool,
    headers: &HeaderMap,
    uri: &Uri,
) -> Option<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let authority = match (hosts.next(), hosts.next()) {
        (Some(v), None) => v.to_str().ok()?.trim().to_string(),
        (None, _) => uri.authority()?.as_str().to_string(),
        _ => return None,
    };
    authority_host(&authority)?;
    let forwarded_https = peer_is_trusted_proxy
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));
    let scheme = if tls || forwarded_https {
        "https"
    } else {
        "http"
    };
    Some(format!("{scheme}://{authority}"))
}

fn description(root: &str) -> String {
    let root = xml_escape(root);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
  <ShortName>NZBrush</ShortName>
  <Description>Search the indexers configured in NZBrush</Description>
  <InputEncoding>UTF-8</InputEncoding>
  <Url type="text/html" method="get" template="{root}/search?q={{searchTerms}}"/>
  <Url type="application/opensearchdescription+xml" rel="self" template="{root}/opensearch.xml"/>
</OpenSearchDescription>
"#
    )
}

/// `/opensearch.xml`: points the browser at `/search?q=`, which runs the search on load.
pub async fn description_handler(
    State(state): State<ApiState>,
    tls: Option<Extension<TlsRequest>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let cfg = state.engine.config_snapshot();
    let access = resolve_client_access(&cfg, peer.map(|c| c.0), &headers);
    let Some(origin) = browser_origin(tls.is_some(), access.peer_is_trusted_proxy, &headers, &uri)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let root = format!("{origin}{}", normalize_url_base(&cfg.url_base));
    (
        [
            (
                header::CONTENT_TYPE,
                "application/opensearchdescription+xml; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        description(&root),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn origin_uses_host_and_listener_scheme() {
        let uri = Uri::from_static("/opensearch.xml");
        let h = headers(&[("host", "nas.invalid:8080")]);
        assert_eq!(
            browser_origin(false, false, &h, &uri).as_deref(),
            Some("http://nas.invalid:8080")
        );
        assert_eq!(
            browser_origin(true, false, &h, &uri).as_deref(),
            Some("https://nas.invalid:8080")
        );
    }

    #[test]
    fn forwarded_proto_counts_only_from_a_trusted_proxy() {
        let uri = Uri::from_static("/opensearch.xml");
        let h = headers(&[("host", "nas.invalid"), ("x-forwarded-proto", "https")]);
        assert_eq!(
            browser_origin(false, false, &h, &uri).as_deref(),
            Some("http://nas.invalid")
        );
        assert_eq!(
            browser_origin(false, true, &h, &uri).as_deref(),
            Some("https://nas.invalid")
        );
    }

    #[test]
    fn malformed_or_repeated_host_is_rejected() {
        let uri = Uri::from_static("/opensearch.xml");
        for bad in ["nas.invalid/evil", "nas.invalid\"><x", "nas.invalid:0", ""] {
            let mut h = HeaderMap::new();
            h.insert("host", HeaderValue::from_str(bad).unwrap());
            assert!(browser_origin(false, false, &h, &uri).is_none(), "{bad}");
        }
        let h = headers(&[("host", "a.invalid"), ("host", "b.invalid")]);
        assert!(browser_origin(false, false, &h, &uri).is_none());
    }

    #[test]
    fn description_keeps_the_search_terms_placeholder_and_escapes_the_root() {
        let xml = description("http://nas.invalid/nz&b");
        assert!(xml.contains(r#"template="http://nas.invalid/nz&amp;b/search?q={searchTerms}""#));
        assert!(xml.contains("<ShortName>NZBrush</ShortName>"));
    }
}
