mod client;
mod nzb_fetch;
mod proxy;
#[cfg(test)]
mod tests;

pub use client::{
    build_http_client, build_http_client_no_redirect, ensure_rustls_crypto_provider,
    parse_retry_after_header, read_bounded_response_bytes, read_bounded_response_text,
    send_http_get_scheduled, send_http_get_with_redirects, FIXED_USER_AGENT,
};
pub(crate) use client::{feed_client, send_http_get_scheduled_detailed};
pub use nzb_fetch::{
    fetch_nzb_url, fetch_nzb_url_scheduled, fetch_nzb_url_scheduled_with_check, FetchedNzb,
    MAX_FETCH_NZB_BYTES,
};
pub(crate) use nzb_fetch::{has_nzb_or_container_ext, percent_decode_utf8_strict};
pub use proxy::{
    explain_http_proxy_route, select_effective_http_proxy_for_url, ProxyRouteExplanation,
};
