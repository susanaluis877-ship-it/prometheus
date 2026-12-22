use crate::dialer::ProtectedDialer;
use crate::reality::{connect_reality, RealityClientConfig};
use crate::vision::VisionStream;
use crate::{BoxedStream, OutboundHandler};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use core_config::{TargetAddr, VlessTransport};
use core_dns::DnsEngine;
use futures::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;
use uuid::Uuid;

/// Protobuf Addons bytes for `flow = "xtls-rprx-vision"`: field 1 (string) = "xtls-rprx-vision"
pub const VISION_ADDON_BYTES: &[u8] = b"\x0a\x10xtls-rprx-vision";

pub struct VlessOutbound {
    pub name: String,
    pub server: TargetAddr,
    pub uuid: Uuid,
    pub transport: VlessTransport,
    pub flow: Option<String>,
    pub sni: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub skip_cert_verify: bool,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
}

impl VlessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server_host: String,
        server_port: u16,
        uuid: Uuid,
        transport: VlessTransport,
        flow: Option<String>,
        sni: Option<String>,
        reality_public_key: Option<String>,
        reality_short_id: Option<String>,
        ws_path: Option<String>,
        ws_host: Option<String>,
        skip_cert_verify: bool,
        dialer: Arc<ProtectedDialer>,
        dns: Arc<DnsEngine>,
    ) -> Self {
        let server = match server_host.parse() {
            Ok(ip) => TargetAddr::Ip(ip, server_port),
            Err(_) => TargetAddr::Domain(server_host, server_port),
        };
        Self {
            name,
            server,
            uuid,
            transport,
            flow,
            sni,
            reality_public_key,
            reality_short_id,
            ws_path,
            ws_host,
            skip_cert_verify,
            dialer,
            dns,
        }
    }

    fn effective_sni(&self) -> String {
        self.sni
            .clone()
            .unwrap_or_else(|| self.server.host_str())
    }

    fn is_vision(&self) -> bool {
        self.flow
            .as_deref()
            .map(|f| f.eq_ignore_ascii_case("xtls-rprx-vision"))
            .unwrap_or(false)
    }

    async fn wrap_transport_stream<S>(&self, raw: S) -> Result<Box<dyn crate::VisionTransportStream>>
    where
        S: crate::VisionTransportStream + 'static,
    {
        match self.transport {
            VlessTransport::Tcp => Ok(Box::new(raw)),
            VlessTransport::Tls => {
                let tls_stream =
                    wrap_standard_tls(raw, &self.effective_sni(), self.skip_cert_verify).await?;
                Ok(Box::new(tls_stream))
            }
            VlessTransport::Reality => {
                let pbk = self
                    .reality_public_key
                    .clone()
                    .ok_or_else(|| anyhow!("REALITY 节点 '{}' 未配置 pbk", self.name))?;
                let r_cfg = RealityClientConfig {
                    server_name: self.effective_sni(),
                    public_key_b64: pbk,
                    short_id_hex: self.reality_short_id.clone(),
                    alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                };
                let reality_stream = connect_reality(raw, &r_cfg)
                    .await
                    .with_context(|| format!("VLESS REALITY 节点 '{}' 握手失败", self.name))?;
                Ok(Box::new(reality_stream))
            }
            VlessTransport::Ws => {
                let ws = wrap_websocket(
                    Box::new(raw),
                    self.ws_host.as_deref(),
                    self.ws_path.as_deref(),
                    &self.effective_sni(),
                )
                .await?;
                Ok(Box::new(ws))
            }
            VlessTransport::WsTls => {
                let tls =
                    wrap_standard_tls(raw, &self.effective_sni(), self.skip_cert_verify).await?;
                let ws = wrap_websocket(
                    Box::new(tls),
                    self.ws_host.as_deref(),
                    self.ws_path.as_deref(),
                    &self.effective_sni(),
                )
                .await?;
                Ok(Box::new(ws))
            }
        }
    }

    fn finish_vless_handshake(
        &self,
        transport_stream: Box<dyn crate::VisionTransportStream>,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let use_vision = self.is_vision();
        let req_header = encode_vless_request_header(self.uuid, 0x01, target, use_vision)?;
        let vless_stream = VlessClientStream::new(transport_stream, req_header);

        if use_vision {
            Ok(Box::new(VisionStream::new(vless_stream, self.uuid)))
        } else {
            Ok(Box::new(vless_stream))
        }
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> &'static str {
        "vless"
    }

    fn server_addr(&self) -> Option<&TargetAddr> {
        Some(&self.server)
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let max_attempts = if self.transport == VlessTransport::Reality {
            2
        } else {
            1
        };
        let mut last_err = None;
        for attempt in 0..max_attempts {
            let tcp = self
                .dialer
                .dial_tcp_target(&self.server, &self.dns)
                .await
                .with_context(|| format!("连接 VLESS 节点 '{}' TCP 失败", self.name))?;
            let wrap_res = if self.transport == VlessTransport::Reality && attempt + 1 < max_attempts
            {
                // Bound first REALITY handshake attempt to 5.5s so a stalled server camouflage
                // mirror (typically closing with `early eof` at ~5.0s) gets one transparent retry
                // well inside the engine's 12s overall connect budget.
                match tokio::time::timeout(
                    std::time::Duration::from_millis(5500),
                    self.wrap_transport_stream(tcp),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(anyhow!(
                        "VLESS REALITY 节点 '{}' 握手失败: 等待 ServerHello 超时",
                        self.name
                    )),
                }
            } else {
                self.wrap_transport_stream(tcp).await
            };

            match wrap_res {
                Ok(transport_stream) => {
                    return self.finish_vless_handshake(transport_stream, target);
                }
                Err(err) => {
                    if attempt + 1 < max_attempts && is_retryable_reality_handshake_error(&err) {
                        tracing::debug!(
                            "VLESS REALITY 节点 '{}' 握手遇瞬时中断，自动重试一次: {:#}",
                            self.name,
                            err
                        );
                        last_err = Some(err);
                        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("连接 VLESS 节点 '{}' 失败", self.name)))
    }

    async fn connect_tcp_over_stream(
        &self,
        stream: BoxedStream,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let transport_stream = self.wrap_transport_stream(stream).await?;
        self.finish_vless_handshake(transport_stream, target)
    }
}

/// Encodes the VLESS v0 request header (`[0x00, UUID(16B), addons_len, addons..., cmd, port(2B BE), atyp, addr]`).
/// Note: VLESS address types are `0x01` = IPv4, `0x02` = Domain, `0x03` = IPv6!
pub fn encode_vless_request_header(
    uuid: Uuid,
    command: u8,
    target: &TargetAddr,
    vision_flow: bool,
) -> Result<Vec<u8>> {
    let addons = if vision_flow && command == 0x01 {
        VISION_ADDON_BYTES
    } else {
        &[]
    };
    let mut buf = Vec::with_capacity(32 + addons.len());
    buf.push(0x00); // VLESS v0
    buf.extend_from_slice(uuid.as_bytes());
    buf.push(addons.len() as u8);
    buf.extend_from_slice(addons);
    buf.push(command);
    buf.extend_from_slice(&target.port().to_be_bytes());

    match target {
        TargetAddr::Ip(IpAddr::V4(v4), _) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        TargetAddr::Domain(domain, _) => {
            let db = domain.as_bytes();
            if db.len() > 255 {
                bail!("VLESS 目标域名超过 255 字节");
            }
            buf.push(0x02); // VLESS Domain = 0x02!
            buf.push(db.len() as u8);
            buf.extend_from_slice(db);
        }
        TargetAddr::Ip(IpAddr::V6(v6), _) => {
            buf.push(0x03); // VLESS IPv6 = 0x03!
            buf.extend_from_slice(&v6.octets());
        }
    }

    Ok(buf)
}

/// Wraps an underlying transport stream with VLESS v0 0-RTT request header coalescing
/// and transparent response header (`[0x00, addons_len, addons...]`) stripping.
pub struct VlessClientStream<S> {
    inner: S,
    pending_req_hdr: Option<Vec<u8>>,
    write_coalesce_buf: BytesMut,
    resp_hdr_parsed: bool,
    resp_parse_buf: BytesMut,
}

impl<S> VlessClientStream<S> {
    pub fn new(inner: S, req_header: Vec<u8>) -> Self {
        Self {
            inner,
            pending_req_hdr: Some(req_header),
            write_coalesce_buf: BytesMut::new(),
            resp_hdr_parsed: false,
            resp_parse_buf: BytesMut::with_capacity(64),
        }
    }
}

impl<S: crate::VisionTransportStream> crate::VisionTransportStream for VlessClientStream<S> {
    fn switch_read_to_direct_raw(&mut self) {
        self.inner.switch_read_to_direct_raw();
    }
}

impl crate::VisionTransportStream for WsByteStream {}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if this.resp_hdr_parsed {
            if !this.resp_parse_buf.is_empty() {
                let n = this.resp_parse_buf.len().min(buf.remaining());
                buf.put_slice(&this.resp_parse_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            if this.resp_parse_buf.len() >= 2 {
                let ver = this.resp_parse_buf[0];
                if ver != 0x00 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("无效的 VLESS 响应头版本: 0x{:02x}", ver),
                    )));
                }
                let addons_len = this.resp_parse_buf[1] as usize;
                if this.resp_parse_buf.len() >= 2 + addons_len {
                    this.resp_parse_buf.advance(2 + addons_len);
                    this.resp_hdr_parsed = true;
                    if !this.resp_parse_buf.is_empty() {
                        let n = this.resp_parse_buf.len().min(buf.remaining());
                        buf.put_slice(&this.resp_parse_buf.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        // If the client never sent any payload (e.g. Chromium/Electron speculative
                        // TCP preconnect closed after idle timeout), the VLESS request header was
                        // never even transmitted — treat remote EOF as a clean close instead of a
                        // false-positive UUID/header error.
                        if this.pending_req_hdr.is_some() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VLESS 服务端在返回响应头前断开连接（目标无响应/拒绝或 UUID 不匹配）",
                        )));
                    }
                    this.resp_parse_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        while !this.write_coalesce_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_coalesce_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_coalesce_buf.advance(n),
            }
        }

        if let Some(hdr) = this.pending_req_hdr.take() {
            this.write_coalesce_buf.extend_from_slice(&hdr);
            this.write_coalesce_buf.extend_from_slice(buf);
            while !this.write_coalesce_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_coalesce_buf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VLESS write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.write_coalesce_buf.advance(n),
                }
            }
            return Poll::Ready(Ok(buf.len()));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_coalesce_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_coalesce_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_coalesce_buf.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ============================================================================
// Standard TLS (`tokio-rustls`) & WebSocket (`tokio-tungstenite`) Adapters
// ============================================================================

pub(crate) async fn wrap_standard_tls<S>(
    stream: S,
    sni: &str,
    skip_verify: bool,
) -> Result<tokio_rustls::client::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = if skip_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| anyhow!("无效的 TLS SNI 域名: {}", sni))?;
    Ok(connector.connect(server_name, stream).await?)
}

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

pub(crate) async fn wrap_websocket(
    stream: BoxedStream,
    ws_host: Option<&str>,
    ws_path: Option<&str>,
    fallback_host: &str,
) -> Result<WsByteStream> {
    let path = ws_path.unwrap_or("/");
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    };
    let host = ws_host.unwrap_or(fallback_host);
    let uri = format!("ws://{}{}", host, path);
    let mut req = uri.into_client_request()?;
    req.headers_mut().insert("Host", host.parse()?);

    let (ws_stream, _) = tokio_tungstenite::client_async(req, stream)
        .await
        .context("VLESS WebSocket 握手失败")?;
    Ok(WsByteStream {
        ws: ws_stream,
        read_buf: BytesMut::new(),
    })
}

pub struct WsByteStream {
    ws: WebSocketStream<BoxedStream>,
    read_buf: BytesMut,
}

impl AsyncRead for WsByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let n = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match this.ws.poll_next_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    WsMessage::Binary(b) => this.read_buf.extend_from_slice(&b),
                    WsMessage::Close(_) => return Poll::Ready(Ok(())),
                    _ => continue,
                },
            }
        }
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.ws.poll_ready_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Ready(Ok(())) => {
                this.ws
                    .start_send_unpin(WsMessage::Binary(buf.to_vec()))
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                let _ = this.ws.poll_flush_unpin(cx);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .ws
            .poll_flush_unpin(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .ws
            .poll_close_unpin(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

/// Returns true only for transient transport/mirror-drop failures during the initial REALITY
/// ServerHello handshake (when zero application bytes have been sent), never for permanent
/// authentication or configuration errors (`pbk`/`sid`/`sni` mismatch).
fn is_retryable_reality_handshake_error(err: &anyhow::Error) -> bool {
    let full = format!("{:#}", err);
    if full.contains("HMAC 校验不匹配")
        || full.contains("未协商 TLS 1.3")
        || full.contains("未配置 pbk")
        || full.contains("解码失败")
        || full.contains("长度必须为")
        || full.contains("CertificateVerify")
        || full.contains("Finished 校验失败")
        || full.contains("不支持的 TLS 1.3")
    {
        return false;
    }
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            if matches!(
                io_err.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::TimedOut
            ) {
                return true;
            }
        }
    }
    let low = full.to_ascii_lowercase();
    low.contains("early eof")
        || full.contains("等待 ServerHello 超时")
        || full.contains("读取 ServerHello 记录头失败")
        || low.contains("connection reset")
        || low.contains("broken pipe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_retryable_reality_handshake_error() {
        let eof_err: anyhow::Error = io::Error::new(io::ErrorKind::UnexpectedEof, "early eof")
            .into();
        let wrapped = eof_err
            .context("读取 ServerHello 记录头失败")
            .context("VLESS REALITY 节点 'test' 握手失败");
        assert!(is_retryable_reality_handshake_error(&wrapped));

        let timeout_err = anyhow!("VLESS REALITY 节点 'test' 握手失败: 等待 ServerHello 超时");
        assert!(is_retryable_reality_handshake_error(&timeout_err));

        let bad_hmac = anyhow!(
            "VLESS REALITY 节点 'test' 握手失败: REALITY 服务端证书 HMAC 校验不匹配 (pbk/sid/sni)"
        );
        assert!(!is_retryable_reality_handshake_error(&bad_hmac));

        let non_tls13 = anyhow!("VLESS REALITY 节点 'test' 握手失败: 服务端未协商 TLS 1.3");
        assert!(!is_retryable_reality_handshake_error(&non_tls13));
    }

    #[tokio::test]
    async fn test_vless_idle_preconnect_eof_is_clean_close_not_uuid_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Case 1: Client never sends any bytes (idle speculative preconnect) and remote closes
        // after idle timeout -> `VlessClientStream` must return clean EOF `Ok(0)`, NOT an error.
        let (client_side, server_side) = tokio::io::duplex(256);
        drop(server_side);
        let mut vless_idle = VlessClientStream::new(client_side, vec![0u8; 24]);
        let mut buf = [0u8; 32];
        let n = vless_idle.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);

        // Case 2: Client DID transmit payload (consuming `pending_req_hdr`), then remote closes
        // before sending the 2-byte VLESS response header -> must still report `UnexpectedEof`.
        let (client_side2, mut server_side2) = tokio::io::duplex(256);
        let mut vless_sent = VlessClientStream::new(client_side2, vec![0u8; 24]);
        vless_sent.write_all(b"hello").await.unwrap();
        vless_sent.flush().await.unwrap();
        let mut drained = [0u8; 64];
        let _ = server_side2.read(&mut drained).await.unwrap();
        drop(server_side2);
        let err = vless_sent.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
