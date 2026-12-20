use crate::protocol::{
    map_io_error, NntpError, NntpResult, NntpStreamReader, StatusLine, DEFAULT_READ_BUF_CAPACITY,
    TLS_READ_BUF_CAPACITY,
};
use crate::proxy::{connect_tcp_with_proxy, has_http_scheme_prefix, is_no_proxy};
use nzbrush_core::config::{redact_urls_in_text, ProxyConfig, ServerConfig, TlsVerifyLevel};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Read buffer capacity wrapping `TcpStream` underneath `tokio-rustls` so TLS record reads
/// coalesce into large 256 KiB socket reads instead of 4 KiB `read_tls` syscalls.
const TLS_TCP_READ_BUF_CAPACITY: usize = 256 * 1024;

/// Unified TCP or TLS stream for NNTP.
pub enum NntpTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<BufReader<TcpStream>>>),
}

impl AsyncRead for NntpTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for NntpTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Single authenticated NNTP connection supporting sliding-window pipelined `BODY` commands.
pub struct NntpConnection {
    transport: NntpTransport,
    reader: NntpStreamReader,
    write_buf: Vec<u8>,
    timeout: Duration,
    current_group: Option<String>,
    server_name: String,
    pool_generation: u64,
    last_status_received_at: Option<Instant>,
}

/// Install `aws-lc-rs` as the process-wide default [`rustls::crypto::CryptoProvider`] once.
///
/// Required because `reqwest` 0.12 with `rustls-tls-webpki-roots-no-provider` looks up
/// `CryptoProvider::get_default()` when building an HTTP client and panics (`"No provider set"`)
/// if no process-wide provider has been installed yet.
pub fn ensure_rustls_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

impl NntpConnection {
    pub(crate) fn response_bytes_received(&self) -> u64 {
        self.reader.bytes_received()
    }

    pub async fn connect(server: &ServerConfig, proxy: &ProxyConfig) -> NntpResult<Self> {
        Self::connect_with_tls_config(server, proxy, None).await
    }

    pub async fn connect_with_tls_config(
        server: &ServerConfig,
        proxy: &ProxyConfig,
        tls_config: Option<Arc<ClientConfig>>,
    ) -> NntpResult<Self> {
        ensure_rustls_crypto_provider();
        let connect_start = Instant::now();
        let timeout = Duration::from_secs(server.timeout_secs.max(1));
        let mut direct;
        let proxy = if server.use_proxy {
            proxy
        } else {
            direct = proxy.clone();
            direct.no_proxy = vec!["*".into()];
            &direct
        };
        let proxy_mode = proxy_mode_for(&server.host, proxy);
        let warn_fail = |reason: &dyn std::fmt::Display, msg: &'static str| {
            let safe_reason = redact_urls_in_text(&reason.to_string());
            tracing::warn!(
                component = "nntp",
                server = %server.name,
                host = %server.host,
                port = server.port,
                ssl = server.ssl,
                proxy_mode,
                latency_ms = connect_start.elapsed().as_millis() as u64,
                reason = %safe_reason,
                "{msg}"
            );
        };

        let tcp =
            connect_tcp_with_proxy(&server.host, server.port, server.ip_version, proxy, timeout)
                .await
                .inspect_err(|e| warn_fail(e, "NNTP TCP/proxy connect failed"))?;
        let _ = tcp.set_nodelay(true);

        let transport = if server.ssl {
            let tls_cfg = match tls_config {
                Some(cfg) => cfg,
                None => build_tls_client_config(server)
                    .inspect_err(|e| warn_fail(e, "NNTP TLS configuration failed"))?,
            };
            let connector = TlsConnector::from(tls_cfg);
            let sni = ServerName::try_from(server.host.clone()).map_err(|_| {
                let err = NntpError::Tls(format!("Invalid TLS server name: {}", server.host));
                warn_fail(&err, "NNTP TLS server name invalid");
                err
            })?;
            let buffered_tcp = BufReader::with_capacity(TLS_TCP_READ_BUF_CAPACITY, tcp);
            let tls_stream =
                match tokio::time::timeout(timeout, connector.connect(sni, buffered_tcp)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(e)) => {
                        let err = NntpError::Tls(format!("TLS handshake failed: {e}"));
                        warn_fail(&err, "NNTP TLS handshake failed");
                        return Err(err);
                    }
                    Err(_) => {
                        warn_fail(&"TLS handshake timeout", "NNTP TLS handshake timed out");
                        return Err(NntpError::Timeout);
                    }
                };
            NntpTransport::Tls(Box::new(tls_stream))
        } else {
            NntpTransport::Plain(tcp)
        };

        let reader_cap = match &transport {
            NntpTransport::Plain(_) => DEFAULT_READ_BUF_CAPACITY,
            NntpTransport::Tls(_) => TLS_READ_BUF_CAPACITY,
        };
        let mut conn = Self {
            transport,
            reader: NntpStreamReader::with_read_limit(reader_cap, proxy.article_read_kib),
            write_buf: Vec::with_capacity(16 * 1024),
            timeout,
            current_group: None,
            server_name: server.name.clone(),
            pool_generation: 0,
            last_status_received_at: None,
        };

        // Read NNTP greeting (200 or 201)
        let greeting = conn
            .read_status_timeout()
            .await
            .inspect_err(|e| warn_fail(e, "NNTP greeting read failed"))?;
        if greeting.code != 200 && greeting.code != 201 {
            let err = greeting.classify_error();
            tracing::warn!(
                component = "nntp",
                server = %server.name,
                host = %server.host,
                port = server.port,
                ssl = server.ssl,
                proxy_mode,
                code = greeting.code,
                reason = %greeting.message,
                classified = %err,
                "NNTP unexpected greeting banner"
            );
            return Err(err);
        }

        // Authenticate if username is configured
        if !server.username.is_empty() {
            conn.authenticate(&server.username, &server.password)
                .await?;
        }

        tracing::debug!(
            component = "nntp",
            server = %server.name,
            host = %server.host,
            port = server.port,
            ssl = server.ssl,
            proxy_mode,
            authenticated = !server.username.is_empty(),
            latency_ms = connect_start.elapsed().as_millis() as u64,
            "NNTP connection established"
        );

        Ok(conn)
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    pub fn current_group(&self) -> Option<&str> {
        self.current_group.as_deref()
    }

    pub(crate) fn pool_generation(&self) -> u64 {
        self.pool_generation
    }

    pub(crate) fn set_pool_generation(&mut self, generation: u64) {
        self.pool_generation = generation;
    }

    /// Timestamp captured immediately after the most recent `BODY` status line (`222`/`430`)
    /// arrived on this connection, prior to reading the multiline body payload.
    #[inline]
    pub(crate) fn last_status_received_at(&self) -> Option<Instant> {
        self.last_status_received_at
    }

    #[cfg(test)]
    pub(crate) fn reader_buffer_capacity(&self) -> usize {
        self.reader.buffer_capacity()
    }

    #[cfg(test)]
    pub(crate) fn tls_handshake_kind(&self) -> Option<rustls::HandshakeKind> {
        match &self.transport {
            NntpTransport::Plain(_) => None,
            NntpTransport::Tls(s) => s.get_ref().1.handshake_kind(),
        }
    }

    async fn send_auth_step(&mut self, stage: &'static str, cmd: &str) -> NntpResult<StatusLine> {
        if let Err(e) = self.write_all_timeout(cmd.as_bytes()).await {
            tracing::warn!(
                component = "nntp",
                server = %self.server_name,
                stage = %format_args!("{stage}_write"),
                reason = %e,
                "NNTP authentication I/O failed"
            );
            return Err(e);
        }
        self.read_status_timeout().await.inspect_err(|e| {
            tracing::warn!(
                component = "nntp",
                server = %self.server_name,
                stage = %format_args!("{stage}_read"),
                reason = %e,
                "NNTP authentication I/O failed"
            );
        })
    }

    fn fail_auth_status(&self, stage: &'static str, st: &StatusLine) -> NntpError {
        let err = st.classify_auth_error();
        tracing::warn!(
            component = "nntp",
            server = %self.server_name,
            stage,
            code = st.code,
            reason = %st.message,
            classified = %err,
            "NNTP authentication failed"
        );
        err
    }

    async fn authenticate(&mut self, user: &str, pass: &str) -> NntpResult<()> {
        let st = self
            .send_auth_step("user", &format!("AUTHINFO USER {user}\r\n"))
            .await?;
        match st.code {
            281 => return Ok(()),
            381 => {}
            _ => return Err(self.fail_auth_status("user", &st)),
        }

        let st2 = self
            .send_auth_step("pass", &format!("AUTHINFO PASS {pass}\r\n"))
            .await?;
        match st2.code {
            281 => Ok(()),
            _ => Err(self.fail_auth_status("pass", &st2)),
        }
    }

    pub async fn ensure_group(&mut self, group: &str) -> NntpResult<()> {
        if self.current_group.as_deref() == Some(group) {
            return Ok(());
        }
        let cmd = format!("GROUP {group}\r\n");
        self.write_all_timeout(cmd.as_bytes()).await?;
        let st = self.read_status_timeout().await?;
        if st.code == 211 {
            self.current_group = Some(group.to_string());
            Ok(())
        } else {
            let err = st.classify_error();
            tracing::trace!(
                component = "nntp",
                server = %self.server_name,
                group = %group,
                code = st.code,
                reason = %st.message,
                "NNTP GROUP command rejected"
            );
            Err(err)
        }
    }

    /// Execute `STAT <message-id>` for pre-check availability.
    pub async fn stat_article(&mut self, bracketed_id: &str) -> NntpResult<bool> {
        let cmd = format!("STAT {bracketed_id}\r\n");
        self.write_all_timeout(cmd.as_bytes()).await?;
        match self.read_fast_status_timeout(&[223, 430]).await? {
            Ok(223) => Ok(true),
            Ok(430) => Ok(false),
            Ok(_) => unreachable!(),
            Err(st) => Err(st.classify_error()),
        }
    }

    /// Queue a `BODY <bracketed_id>\r\n` command into the batched write buffer without flushing yet.
    pub fn queue_body_command(&mut self, bracketed_id: &str) {
        self.write_buf.extend_from_slice(b"BODY ");
        self.write_buf.extend_from_slice(bracketed_id.as_bytes());
        self.write_buf.extend_from_slice(b"\r\n");
    }

    /// Clear any unsent commands from the write buffer.
    pub fn clear_queued_commands(&mut self) {
        self.write_buf.clear();
    }

    /// Flush all queued commands to the socket in a single batched write.
    pub async fn flush_commands(&mut self) -> NntpResult<()> {
        if self.write_buf.is_empty() {
            return Ok(());
        }
        let res = tokio::time::timeout(self.timeout, async {
            self.transport.write_all(&self.write_buf).await?;
            self.transport.flush().await
        })
        .await
        .map_err(|_| NntpError::Timeout)
        .and_then(|r| r.map_err(map_io_error));
        self.write_buf.clear();
        res
    }

    async fn read_body_status(&mut self) -> Result<(), (NntpError, bool)> {
        self.last_status_received_at = None;
        match self.read_fast_status_timeout(&[222, 430]).await {
            Ok(Ok(222)) => {
                self.last_status_received_at = Some(Instant::now());
                Ok(())
            }
            Ok(Ok(430)) => {
                self.last_status_received_at = Some(Instant::now());
                Err((NntpError::ArticleNotFound, true))
            }
            Ok(Ok(_)) => unreachable!(),
            Ok(Err(st)) => {
                let err = st.classify_error();
                let healthy = !err.breaks_connection();
                Err((err, healthy))
            }
            Err(e) => Err((e, false)),
        }
    }

    fn finish_body_read<T>(
        &self,
        start_wire: u64,
        outcome: Result<NntpResult<T>, (NntpError, bool)>,
    ) -> (NntpResult<T>, u64, bool) {
        let wire = self.reader.bytes_consumed().saturating_sub(start_wire);
        match outcome {
            Ok(Ok(val)) => (Ok(val), wire, true),
            Ok(Err(e)) => (Err(e), wire, false),
            Err((e, healthy)) => (Err(e), wire, healthy),
        }
    }

    pub(crate) async fn begin_body_response(&mut self) -> (u64, Result<(), (NntpError, bool)>) {
        let start_wire = self.reader.bytes_consumed();
        let status = self.read_body_status().await;
        (start_wire, status)
    }

    /// Non-consumingly peek the upcoming article body's `=ybegin` / `=ypart` decoded payload byte
    /// length before allocating a body buffer or reserving a decode memory permit.
    pub async fn peek_yenc_payload_len_hint(&mut self) -> NntpResult<Option<usize>> {
        tokio::time::timeout(
            self.timeout,
            self.reader.peek_yenc_payload_len_hint(&mut self.transport),
        )
        .await
        .map_err(|_| NntpError::Timeout)?
    }

    pub(crate) fn finish_body_status_error<T>(
        &self,
        start_wire: u64,
        err_pair: (NntpError, bool),
    ) -> (NntpResult<T>, u64, bool) {
        self.finish_body_read(start_wire, Err(err_pair))
    }

    pub(crate) async fn finish_raw_body_payload(
        &mut self,
        start_wire: u64,
        expected_bytes: usize,
    ) -> (NntpResult<Vec<u8>>, u64, bool) {
        let res = self.read_body_timeout_with_hint(expected_bytes).await;
        self.finish_body_read(start_wire, Ok(res))
    }

    #[allow(clippy::type_complexity)]
    pub(crate) async fn finish_yenc_body_payload(
        &mut self,
        start_wire: u64,
        expected_bytes: usize,
    ) -> (
        NntpResult<(
            usize,
            nzbrush_core::error::Result<nzbrush_core::yenc::YencFrame>,
        )>,
        u64,
        bool,
    ) {
        let res = self.read_yenc_body_timeout_with_hint(expected_bytes).await;
        self.finish_body_read(start_wire, Ok(res))
    }

    /// Read a single in-flight `BODY` response from the connection.
    ///
    /// Returns `(outcome, wire_bytes, healthy)`:
    /// - `222` + complete body => `(Ok(body), wire_bytes, true)`
    /// - `430` => `(Err(NntpError::ArticleNotFound), wire_bytes, true)`
    /// - Connection-breaking error (`503`, transient `502`, `400`, protocol error, EOF, timeout,
    ///   quota/auth) => `(Err(err), wire_bytes, false)` — caller must drop the connection and
    ///   handle any remaining unconfirmed in-flight pipeline slots.
    pub async fn read_body_response(
        &mut self,
        expected_bytes: usize,
    ) -> (NntpResult<Vec<u8>>, u64, bool) {
        let (start_wire, status) = self.begin_body_response().await;
        match status {
            Ok(()) => {
                self.finish_raw_body_payload(start_wire, expected_bytes)
                    .await
            }
            Err(err_pair) => self.finish_body_status_error(start_wire, err_pair),
        }
    }

    /// Read a single in-flight `BODY` response and incrementally yEnc-decode directly from the
    /// socket read buffer (zero intermediate unstuffed article buffer).
    #[allow(clippy::type_complexity)]
    pub async fn read_yenc_body_response(
        &mut self,
        expected_bytes: usize,
    ) -> (
        NntpResult<(
            usize,
            nzbrush_core::error::Result<nzbrush_core::yenc::YencFrame>,
        )>,
        u64,
        bool,
    ) {
        let (start_wire, status) = self.begin_body_response().await;
        match status {
            Ok(()) => {
                self.finish_yenc_body_payload(start_wire, expected_bytes)
                    .await
            }
            Err(err_pair) => self.finish_body_status_error(start_wire, err_pair),
        }
    }

    pub async fn quit(mut self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.transport.write_all(b"QUIT\r\n"),
        )
        .await;
        let _ = self.transport.shutdown().await;
    }

    async fn write_all_timeout(&mut self, data: &[u8]) -> NntpResult<()> {
        tokio::time::timeout(self.timeout, async {
            self.transport.write_all(data).await?;
            self.transport.flush().await
        })
        .await
        .map_err(|_| NntpError::Timeout)?
        .map_err(map_io_error)
    }

    async fn read_status_timeout(&mut self) -> NntpResult<StatusLine> {
        tokio::time::timeout(self.timeout, self.reader.read_status(&mut self.transport))
            .await
            .map_err(|_| NntpError::Timeout)?
    }

    async fn read_fast_status_timeout(
        &mut self,
        fast_codes: &[u16],
    ) -> NntpResult<Result<u16, StatusLine>> {
        tokio::time::timeout(
            self.timeout,
            self.reader
                .read_fast_status(&mut self.transport, fast_codes),
        )
        .await
        .map_err(|_| NntpError::Timeout)?
    }

    async fn read_body_timeout_with_hint(&mut self, expected_bytes: usize) -> NntpResult<Vec<u8>> {
        tokio::time::timeout(
            self.timeout,
            self.reader
                .read_multiline_body_with_hint(&mut self.transport, expected_bytes),
        )
        .await
        .map_err(|_| NntpError::Timeout)?
    }

    async fn read_yenc_body_timeout_with_hint(
        &mut self,
        expected_bytes: usize,
    ) -> NntpResult<(
        usize,
        nzbrush_core::error::Result<nzbrush_core::yenc::YencFrame>,
    )> {
        tokio::time::timeout(
            self.timeout,
            self.reader
                .read_multiline_yenc_with_hint(&mut self.transport, expected_bytes),
        )
        .await
        .map_err(|_| NntpError::Timeout)?
    }
}

pub(crate) fn proxy_mode_for(target_host: &str, proxy: &ProxyConfig) -> &'static str {
    if !is_no_proxy(target_host, &proxy.no_proxy) {
        if let Some(ref socks_url) = proxy.socks5_url {
            let trimmed = socks_url.trim();
            if !trimmed.is_empty() && !has_http_scheme_prefix(trimmed) {
                return "socks5";
            }
        }
        if proxy.nntp_http_connect_proxy().is_some() {
            return "http_connect";
        }
    }
    "direct"
}

fn normalize_cipher_token(s: &str) -> String {
    let up = s.trim().to_ascii_uppercase().replace('-', "_");
    up.strip_prefix("TLS13_")
        .or_else(|| up.strip_prefix("TLS12_"))
        .or_else(|| up.strip_prefix("TLS_"))
        .unwrap_or(&up)
        .to_string()
}

/// Build a shareable [`rustls::ClientConfig`] for an NNTP server configuration.
///
/// Sharing the returned `Arc<ClientConfig>` across pooled connections and reconnects avoids
/// rebuilding `RootCertStore` on each connect and shares rustls's default in-memory TLS 1.3
/// session-ticket store (`Resumption::in_memory_sessions(256)`).
pub fn build_tls_client_config(server: &ServerConfig) -> NntpResult<Arc<ClientConfig>> {
    build_tls_config(server).map(Arc::new)
}

fn build_tls_config(server: &ServerConfig) -> NntpResult<ClientConfig> {
    ensure_rustls_crypto_provider();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();

    // Apply optional custom `ssl_ciphers` filter (colon or comma separated)
    if !server.ssl_ciphers.trim().is_empty() {
        let wanted: Vec<String> = server
            .ssl_ciphers
            .split([':', ',', ';'])
            .map(normalize_cipher_token)
            .filter(|s| !s.is_empty())
            .collect();
        let filtered: Vec<_> = provider
            .cipher_suites
            .iter()
            .copied()
            .filter(|cs| {
                let name = normalize_cipher_token(&format!("{:?}", cs.suite()));
                wanted.iter().any(|w| name == *w || name.contains(w))
            })
            .collect();
        if filtered.is_empty() {
            return Err(NntpError::Tls(format!(
                "No supported TLS cipher suites matched ssl_ciphers='{}'",
                server.ssl_ciphers
            )));
        }
        provider.cipher_suites = filtered;
    }

    let provider = Arc::new(provider);

    // Distinct protocol version policy: Strict (3) enforces TLS 1.3 only; others allow TLS 1.2 + 1.3
    let builder = if server.ssl_verify == TlsVerifyLevel::Strict {
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| NntpError::Tls(e.to_string()))?
    } else {
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| NntpError::Tls(e.to_string()))?
    };

    if server.ssl_verify == TlsVerifyLevel::Disabled {
        let cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth();
        return Ok(cfg);
    }

    let mut root_store = RootCertStore::empty();
    if let Some(ref pem) = server.custom_ca_pem {
        let mut cursor = std::io::Cursor::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut cursor) {
            let der = cert.map_err(|e| NntpError::Tls(format!("Invalid custom CA PEM: {e}")))?;
            root_store
                .add(der)
                .map_err(|e| NntpError::Tls(format!("Failed adding custom CA: {e}")))?;
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    if server.ssl_verify == TlsVerifyLevel::Minimal {
        // Minimal (1): verify certificate chain against CA/roots, ignore hostname mismatch!
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            provider,
        )
        .build()
        .map_err(|e| NntpError::Tls(format!("Failed building verifier: {e}")))?;
        let cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(MinimalCertVerifier { inner }))
            .with_no_client_auth();
        return Ok(cfg);
    }

    let cfg = builder
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(cfg)
}

/// Verifier for `TlsVerifyLevel::Minimal`: enforces valid CA chain but allows hostname mismatch.
#[derive(Debug)]
struct MinimalCertVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl ServerCertVerifier for MinimalCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => Ok(v),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
