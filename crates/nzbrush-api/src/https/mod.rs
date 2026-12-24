//! HTTPS uses a separate port. The plaintext listener never serves the application.
mod acme;
mod dns;
mod settings;
pub(crate) use settings::handle;

use crate::{build_router_with_state, healthz_handler, ApiState};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Extension, Router,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use nzbrush_core::config::{secret_store::SecretStore, HttpsConfig, HttpsMode};
use parking_lot::Mutex;
use rustls::{
    pki_types::{ServerName, UnixTime},
    ServerConfig,
};
use serde::{Deserialize, Serialize};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

#[derive(Default)]
pub(crate) struct Runtime {
    pub(crate) listener: HttpsConfig,
    active: Mutex<Option<Certificate>>,
    challenge: Mutex<Option<(String, String)>>,
    error: Mutex<Option<&'static str>>,
    retry_at: Mutex<Option<i64>>,
    storage: Mutex<Option<Arc<SecretStore>>>,
}
impl Runtime {
    pub(crate) fn new(listener: HttpsConfig) -> Self {
        Self {
            listener,
            ..Default::default()
        }
    }
}
struct Certificate {
    tls: Arc<ServerConfig>,
    issuer: String,
    expires: i64,
    renew_at: i64,
}
#[derive(Serialize, Deserialize)]
struct Bundle {
    chain: String,
    key: String,
}
fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}
impl Bundle {
    fn parse(&self, domain: &str) -> Result<Certificate> {
        let certs =
            rustls_pemfile::certs(&mut self.chain.as_bytes()).collect::<io::Result<Vec<_>>>()?;
        let key =
            rustls_pemfile::private_key(&mut self.key.as_bytes())?.context("Missing PEM key")?;
        let leaf = certs.first().context("Missing PEM certificate")?;
        rustls::client::verify_server_name(
            &rustls::server::ParsedCertificate::try_from(leaf)?,
            &ServerName::try_from(domain)?,
        )?;
        let (_, x) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|_| anyhow::anyhow!("Invalid certificate"))?;
        let expires = x.validity().not_after.timestamp();
        let start = x.validity().not_before.timestamp();
        let ts = UnixTime::now().as_secs() as i64;
        ensure!(
            start <= ts && ts < expires,
            "Certificate outside validity period"
        );
        let issuer = x.issuer().to_string();
        let tls = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
        Ok(Certificate {
            tls: Arc::new(tls),
            issuer,
            expires,
            renew_at: expires - (expires - start) / 3,
        })
    }
}
async fn read_manual(c: &HttpsConfig) -> Result<Certificate> {
    async fn read(path: &str) -> Result<String> {
        use tokio::io::AsyncReadExt;
        let meta = tokio::fs::metadata(path).await?;
        ensure!(
            meta.is_file() && meta.len() <= 1024 * 1024,
            "Invalid PEM file"
        );
        let mut buf = String::new();
        tokio::fs::File::open(path)
            .await?
            .take(1024 * 1024)
            .read_to_string(&mut buf)
            .await?;
        Ok(buf)
    }
    let mut chain = read(&c.cert_path).await?;
    if !c.chain_path.trim().is_empty() {
        // A separate chain cannot supply a missing leaf. Check the PEMs
        // independently so an empty or malformed chain is never ignored.
        let extra = read(c.chain_path.trim()).await?;
        let leaf = rustls_pemfile::certs(&mut chain.as_bytes()).collect::<io::Result<Vec<_>>>()?;
        let intermediates =
            rustls_pemfile::certs(&mut extra.as_bytes()).collect::<io::Result<Vec<_>>>()?;
        ensure!(
            !leaf.is_empty() && !intermediates.is_empty(),
            "Missing PEM certificate"
        );
        let mut previous = leaf.last().unwrap();
        for issuer in &intermediates {
            let (_, child) = x509_parser::parse_x509_certificate(previous.as_ref())
                .map_err(|_| anyhow::anyhow!("Invalid certificate"))?;
            let (_, parent) = x509_parser::parse_x509_certificate(issuer.as_ref())
                .map_err(|_| anyhow::anyhow!("Invalid intermediate certificate"))?;
            ensure!(
                issuer != previous && child.issuer() == parent.subject(),
                "Invalid certificate chain order"
            );
            previous = issuer;
        }
        chain.push('\n');
        chain.push_str(&extra);
    }
    Bundle {
        chain,
        key: read(&c.key_path).await?,
    }
    .parse(&c.domain)
}
fn store(state: &ApiState) -> Result<Arc<SecretStore>> {
    let mut slot = state.aux.https.storage.lock();
    if let Some(s) = slot.as_ref() {
        return Ok(s.clone());
    }
    let storage = Arc::new(SecretStore::open(
        &state.engine.config_snapshot().admin_dir.join("https"),
    )?);
    *slot = Some(storage.clone());
    Ok(storage)
}

pub(super) fn retire_tokens(state: &ApiState) {
    if state
        .engine
        .config_snapshot()
        .admin_dir
        .join("https/secrets/credentials.json")
        .is_file()
        && store(state)
            .and_then(|s| Ok(s.retire_https_tokens(&state.aux.https.listener.token_id)?))
            .is_err()
    {
        tracing::warn!("Could not retire superseded HTTPS tokens");
    }
}

async fn challenge(State(state): State<ApiState>, Path(token): Path<String>) -> Response {
    match state.aux.https.challenge.lock().as_ref() {
        Some((expected, answer)) if token == *expected => answer.clone().into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}
fn plain_router(state: ApiState) -> Router {
    Router::new()
        .fallback(get(|State(state): State<ApiState>, uri: Uri| async move {
            let c = &state.aux.https.listener;
            if !c.redirect_http {
                return StatusCode::NOT_FOUND.into_response();
            }
            if state.aux.https.active.lock().is_none() {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let port = if c.port == 443 {
                String::new()
            } else {
                format!(":{}", c.port)
            };
            let path = uri.path_and_query().map_or("/", |p| p.as_str());
            if !path.starts_with('/') {
                return StatusCode::BAD_REQUEST.into_response();
            }
            Redirect::temporary(&format!("https://{}{port}{path}", c.domain)).into_response()
        }))
        .layer(axum::middleware::from_fn_with_state(
            state.engine.clone(),
            crate::auth::enforce_host,
        ))
        .route("/healthz", get(healthz_handler))
        .route("/.well-known/acme-challenge/:token", get(challenge))
        .with_state(state)
}
async fn secure_cookie(mut response: Response) -> Response {
    if let Some(v) = response.headers_mut().get_mut(header::SET_COOKIE) {
        if let Ok(raw) = v.to_str() {
            if !raw.to_ascii_lowercase().contains("; secure") {
                if let Ok(mut val) = format!("{raw}; Secure").parse::<axum::http::HeaderValue>() {
                    val.set_sensitive(true);
                    *v = val;
                }
            }
        }
    }
    response
}
pub(super) async fn start(
    state: ApiState,
    http: Vec<TcpListener>,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let addr = http[0].local_addr()?;
    let c = &state.aux.https.listener;
    c.validate(addr.port()).map_err(io::Error::other)?;
    let mut tls = if http.len() == 2 {
        crate::bind_loopbacks(c.port).await?
    } else {
        vec![TcpListener::bind(SocketAddr::new(addr.ip(), c.port)).await?]
    };
    let primary = tls.remove(0);
    let secondary = tls.pop();
    let cert = if c.mode == HttpsMode::Manual {
        Some(read_manual(c).await.map_err(io::Error::other)?)
    } else {
        let storage = store(&state).map_err(io::Error::other)?;
        storage
            .get_secret(&acme::cache_key(c))
            .map_err(io::Error::other)?
            .and_then(|v| serde_json::from_str::<Bundle>(&v).ok())
            .and_then(|b| b.parse(&c.domain).ok())
    };
    *state.aux.https.active.lock() = cert;
    tracing::info!(port=c.port,domain=%c.domain,"HTTPS listener bound");
    let handle = tokio::spawn(async move {
        let mut services = JoinSet::new();
        let router = plain_router(state.clone());
        for listener in http {
            let router = router.clone();
            services.spawn(async move {
                if let Err(e) = axum::serve(listener, router).await {
                    tracing::error!(error=%e,"HTTP redirect listener stopped")
                }
            });
        }
        services.spawn(maintain(state.clone()));
        let app = build_router_with_state(state.clone())
            .layer(axum::middleware::map_response(secure_cookie))
            .layer(Extension(crate::opensearch::TlsRequest));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = state.engine.wait_for_shutdown() => break,
                Some(out) = services.join_next() => {
                    tracing::error!(?out, "HTTPS background task exited");
                }
                Some(_) = connections.join_next() => {}
                incoming = async {
                    if let Some(other) = &secondary {
                        tokio::select! {
                            result = primary.accept() => result,
                            result = other.accept() => result,
                        }
                    } else {
                        primary.accept().await
                    }
                }, if connections.len() < 1024 => {
                    let Ok((socket, peer)) = incoming else {
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let Some(config) = state.aux.https.active.lock().as_ref().map(|a| a.tls.clone()) else {
                        continue;
                    };
                    connections.spawn(serve_tls(socket, peer, config, app.clone(), state.engine.clone()));
                }
            }
        }
        services.shutdown().await;
        let _ = timeout(Duration::from_secs(3), async {
            while connections.join_next().await.is_some() {}
        })
        .await;
    });
    Ok((addr, handle))
}

async fn serve_tls(
    socket: tokio::net::TcpStream,
    peer: SocketAddr,
    config: Arc<ServerConfig>,
    app: Router,
    engine: Arc<nzbrush_engine::engine::NzbEngine>,
) {
    let Ok(Ok(stream)) = timeout(
        Duration::from_secs(10),
        TlsAcceptor::from(config).accept(socket),
    )
    .await
    else {
        return;
    };
    let svc = TowerToHyperService::new(app.layer(Extension(ConnectInfo(peer))));
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(20));
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
    tokio::pin!(connection);
    tokio::select! {
        _ = &mut connection => {}
        _ = engine.wait_for_shutdown() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

async fn maintain(state: ApiState) {
    let c = &state.aux.https.listener;
    let rt = &state.aux.https;
    if c.mode == HttpsMode::Automatic && c.challenge == nzbrush_core::config::Challenge::Dns {
        if let Ok(storage) = store(&state) {
            if dns::cleanup(&storage, c).await.is_err() {
                tracing::warn!("Could not clean up previous DNS challenge");
            }
        }
    }
    let mut delay = 60u64;
    loop {
        let due = rt
            .active
            .lock()
            .as_ref()
            .map(|a| a.renew_at - now())
            .unwrap_or(0);
        if c.mode == HttpsMode::Manual || due > 0 {
            let wait = if c.mode == HttpsMode::Manual {
                60
            } else {
                due.min(21600) as u64
            };
            sleep(Duration::from_secs(wait)).await;
            if c.mode != HttpsMode::Manual {
                continue;
            }
        }
        let result = if c.mode == HttpsMode::Manual {
            read_manual(c).await
        } else {
            acme::issue(&state).await
        };
        match result {
            Ok(cert) => {
                *rt.active.lock() = Some(cert);
                *rt.error.lock() = None;
                *rt.retry_at.lock() = None;
                delay = 60;
            }
            Err(error) => {
                let message = if c.mode == HttpsMode::Manual {
                    "HTTPS certificate reload failed"
                } else {
                    error
                        .downcast_ref::<acme::Stage>()
                        .map_or("ACME issuance failed", |stage| stage.0)
                };
                if rt.error.lock().replace(message).is_none() {
                    tracing::warn!("{message}");
                    state.engine.notify_https_warning(message).await;
                }
                *rt.retry_at.lock() = Some(now() + delay as i64);
                if c.mode == HttpsMode::Automatic {
                    sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(21600);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
