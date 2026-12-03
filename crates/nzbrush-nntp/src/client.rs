use crate::protocol::{NntpError, NntpResult, NntpStreamReader};
use crate::proxy::connect_tcp_with_proxy;
use nzbrush_core::config::{ProxyConfig, ServerConfig, TlsVerifyLevel};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Unified TCP or TLS stream for NNTP.
pub enum NntpTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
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

/// Single authenticated NNTP connection supporting pipelined `BODY` commands.
pub struct NntpConnection {
    transport: NntpTransport,
    reader: NntpStreamReader,
    timeout: Duration,
    current_group: Option<String>,
    server_name: String,
}

impl NntpConnection {
    pub async fn connect(server: &ServerConfig, proxy: &ProxyConfig) -> NntpResult<Self> {
        let timeout = Duration::from_secs(server.timeout_secs.max(1));
        let tcp = connect_tcp_with_proxy(
            &server.host,
            server.port,
            server.ip_version,
            proxy,
            timeout,
        )
        .await?;

        let transport = if server.ssl {
            let tls_cfg = build_tls_config(server)?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(server.host.clone())
                .map_err(|_| NntpError::Tls(format!("Invalid TLS server name: {}", server.host)))?;
            let tls_stream = tokio::time::timeout(timeout, connector.connect(sni, tcp))
                .await
                .map_err(|_| NntpError::Timeout)?
                .map_err(|e| NntpError::Tls(format!("TLS handshake failed: {e}")))?;
            NntpTransport::Tls(Box::new(tls_stream))
        } else {
            NntpTransport::Plain(tcp)
        };

        let mut conn = Self {
            transport,
            reader: NntpStreamReader::new(),
            timeout,
            current_group: None,
            server_name: server.name.clone(),
        };

        // Read NNTP greeting (200 or 201)
        let greeting = conn.read_status_timeout().await?;
        if greeting.code != 200 && greeting.code != 201 {
            return Err(greeting.classify_error());
        }

        // Authenticate if username is configured
        if !server.username.is_empty() {
            conn.authenticate(&server.username, &server.password).await?;
        }

        Ok(conn)
    }

    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    async fn authenticate(&mut self, user: &str, pass: &str) -> NntpResult<()> {
        let cmd = format!("AUTHINFO USER {user}\r\n");
        self.write_all_timeout(cmd.as_bytes()).await?;
        let st = self.read_status_timeout().await?;
        match st.code {
            281 => return Ok(()),
            381 => {}
            _ => return Err(st.classify_error()),
        }

        let cmd_pass = format!("AUTHINFO PASS {pass}\r\n");
        self.write_all_timeout(cmd_pass.as_bytes()).await?;
        let st2 = self.read_status_timeout().await?;
        match st2.code {
            281 => Ok(()),
            _ => Err(st2.classify_error()),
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
            Err(st.classify_error())
        }
    }

    /// Execute `STAT <message-id>` for pre-check availability.
    pub async fn stat_article(&mut self, bracketed_id: &str) -> NntpResult<bool> {
        let cmd = format!("STAT {bracketed_id}\r\n");
        self.write_all_timeout(cmd.as_bytes()).await?;
        let st = self.read_status_timeout().await?;
        match st.code {
            223 => Ok(true),
            430 => Ok(false),
            _ => Err(st.classify_error()),
        }
    }

    /// Fetch a batch of articles using NNTP pipelining (`BODY <id>`), strictly correlating
    /// FIFO responses to their requested Message-IDs.
    ///
    /// Returns a vector of results matching `bracketed_ids` in exact order, plus a `bool`
    /// indicating whether the connection remains healthy and reusable (`true`) or must be
    /// discarded/reconnected (`false`).
    pub async fn fetch_bodies_pipelined(
        &mut self,
        bracketed_ids: &[String],
    ) -> (Vec<NntpResult<Vec<u8>>>, bool) {
        if bracketed_ids.is_empty() {
            return (Vec::new(), true);
        }

        // Build pipelined write buffer
        let mut req_buf = Vec::with_capacity(bracketed_ids.len() * 64);
        for id in bracketed_ids {
            req_buf.extend_from_slice(b"BODY ");
            req_buf.extend_from_slice(id.as_bytes());
            req_buf.extend_from_slice(b"\r\n");
        }

        if let Err(e) = self.write_all_timeout(&req_buf).await {
            let errs = (0..bracketed_ids.len()).map(|_| Err(e.clone())).collect();
            return (errs, false);
        }

        let mut results = Vec::with_capacity(bracketed_ids.len());
        let mut healthy = true;

        for idx in 0..bracketed_ids.len() {
            match self.read_status_timeout().await {
                Ok(st) => match st.code {
                    222 => match self.read_body_timeout().await {
                        Ok(body) => results.push(Ok(body)),
                        Err(e) => {
                            // Mid-body truncation/disconnect: discard partial body and abort remaining pipeline slots!
                            healthy = false;
                            results.push(Err(e.clone()));
                            for _ in (idx + 1)..bracketed_ids.len() {
                                results.push(Err(NntpError::ConnectionClosed));
                            }
                            break;
                        }
                    },
                    430 => {
                        // Missing article: connection stays completely healthy and in sync!
                        results.push(Err(NntpError::ArticleNotFound));
                    }
                    _ => {
                        let err = st.classify_error();
                        // Fatal or connection-level error (quota/auth/service unavailable)
                        if matches!(
                            err,
                            NntpError::ConnectionClosed
                                | NntpError::QuotaExceeded(_)
                                | NntpError::AuthFailed(_)
                        ) {
                            healthy = false;
                            results.push(Err(err.clone()));
                            for _ in (idx + 1)..bracketed_ids.len() {
                                results.push(Err(err.clone()));
                            }
                            break;
                        } else {
                            results.push(Err(err));
                        }
                    }
                },
                Err(e) => {
                    healthy = false;
                    results.push(Err(e.clone()));
                    for _ in (idx + 1)..bracketed_ids.len() {
                        results.push(Err(NntpError::ConnectionClosed));
                    }
                    break;
                }
            }
        }

        (results, healthy)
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
        .map_err(|_| NntpError::ConnectionClosed)
    }

    async fn read_status_timeout(&mut self) -> NntpResult<crate::protocol::StatusLine> {
        tokio::time::timeout(self.timeout, self.reader.read_status(&mut self.transport))
            .await
            .map_err(|_| NntpError::Timeout)?
    }

    async fn read_body_timeout(&mut self) -> NntpResult<Vec<u8>> {
        tokio::time::timeout(
            self.timeout,
            self.reader.read_multiline_body(&mut self.transport),
        )
        .await
        .map_err(|_| NntpError::Timeout)?
    }
}

fn normalize_cipher_token(s: &str) -> String {
    let up = s.trim().to_ascii_uppercase().replace('-', "_");
    up.strip_prefix("TLS13_")
        .or_else(|| up.strip_prefix("TLS12_"))
        .or_else(|| up.strip_prefix("TLS_"))
        .unwrap_or(&up)
        .to_string()
}

fn build_tls_config(server: &ServerConfig) -> NntpResult<ClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider();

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

    let cfg = builder.with_root_certificates(root_store).with_no_client_auth();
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
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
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
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
