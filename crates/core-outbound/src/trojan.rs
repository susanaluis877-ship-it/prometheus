//! Trojan outbound protocol implementation (TLS + optional WebSocket + 0-RTT header coalescing).
//!
//! Wire format per Trojan specification:
//! `[hex_lower(SHA224(password))(56B), "\r\n"(2B), cmd(1B=0x01), socks5_atyp_addr, port(2B BE), "\r\n"(2B), payload...]`

use crate::dialer::ProtectedDialer;
use crate::vless::{wrap_standard_tls, wrap_websocket};
use crate::{BoxedStream, OutboundHandler};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use core_config::TargetAddr;
use core_dns::DnsEngine;
use sha2::{Digest, Sha224};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct TrojanOutbound {
    pub name: String,
    pub server: TargetAddr,
    password_hash_hex: [u8; 56],
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
}

impl TrojanOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        server_host: String,
        server_port: u16,
        password: &str,
        sni: Option<String>,
        skip_cert_verify: bool,
        ws_path: Option<String>,
        ws_host: Option<String>,
        dialer: Arc<ProtectedDialer>,
        dns: Arc<DnsEngine>,
    ) -> Self {
        let server = match server_host.parse() {
            Ok(ip) => TargetAddr::Ip(ip, server_port),
            Err(_) => TargetAddr::Domain(server_host, server_port),
        };
        let digest = Sha224::digest(password.as_bytes());
        let hex_str = hex::encode(digest);
        let mut password_hash_hex = [0u8; 56];
        password_hash_hex.copy_from_slice(hex_str.as_bytes());

        Self {
            name,
            server,
            password_hash_hex,
            sni,
            skip_cert_verify,
            ws_path,
            ws_host,
            dialer,
            dns,
        }
    }

    fn effective_sni(&self) -> String {
        self.sni
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.server.host_str())
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> &'static str {
        "trojan"
    }

    fn server_addr(&self) -> Option<&TargetAddr> {
        Some(&self.server)
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let tcp = self
            .dialer
            .dial_tcp_target(&self.server, &self.dns)
            .await
            .with_context(|| format!("连接 Trojan 节点 '{}' TCP 失败", self.name))?;
        self.connect_tcp_over_stream(Box::new(tcp), target).await
    }

    async fn connect_tcp_over_stream(
        &self,
        stream: BoxedStream,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let sni = self.effective_sni();
        let tls_stream = wrap_standard_tls(stream, &sni, self.skip_cert_verify)
            .await
            .with_context(|| format!("Trojan 节点 '{}' TLS 握手失败", self.name))?;

        let req_hdr = encode_trojan_request_header(&self.password_hash_hex, 0x01, target)?;

        if let Some(ref path) = self.ws_path {
            let ws = wrap_websocket(
                Box::new(tls_stream),
                self.ws_host.as_deref(),
                Some(path.as_str()),
                &sni,
            )
            .await?;
            Ok(Box::new(TrojanClientStream::new(ws, req_hdr)))
        } else {
            Ok(Box::new(TrojanClientStream::new(tls_stream, req_hdr)))
        }
    }
}

pub fn encode_trojan_request_header(
    password_hash_hex: &[u8; 56],
    command: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(password_hash_hex);
    buf.extend_from_slice(b"\r\n");
    buf.push(command);

    match target {
        TargetAddr::Ip(IpAddr::V4(v4), _) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        TargetAddr::Domain(domain, _) => {
            let db = domain.as_bytes();
            if db.len() > 255 {
                bail!("Trojan 目标域名超过 255 字节");
            }
            buf.push(0x03); // SOCKS5 / Trojan Domain = 0x03
            buf.push(db.len() as u8);
            buf.extend_from_slice(db);
        }
        TargetAddr::Ip(IpAddr::V6(v6), _) => {
            buf.push(0x04); // SOCKS5 / Trojan IPv6 = 0x04
            buf.extend_from_slice(&v6.octets());
        }
    }

    buf.extend_from_slice(&target.port().to_be_bytes());
    buf.extend_from_slice(b"\r\n");
    Ok(buf)
}

pub struct TrojanClientStream<S> {
    inner: S,
    pending_req_hdr: Option<Vec<u8>>,
    write_coalesce_buf: BytesMut,
}

impl<S> TrojanClientStream<S> {
    pub fn new(inner: S, req_hdr: Vec<u8>) -> Self {
        Self {
            inner,
            pending_req_hdr: Some(req_hdr),
            write_coalesce_buf: BytesMut::new(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TrojanClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TrojanClientStream<S> {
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
                        "Trojan write zero",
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
                            "Trojan write zero",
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
        if let Some(hdr) = this.pending_req_hdr.take() {
            this.write_coalesce_buf.extend_from_slice(&hdr);
        }
        while !this.write_coalesce_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_coalesce_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Trojan flush zero",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trojan_header_encoding() {
        let digest = Sha224::digest(b"secret123");
        let hex_str = hex::encode(digest);
        let mut hash_arr = [0u8; 56];
        hash_arr.copy_from_slice(hex_str.as_bytes());

        let hdr = encode_trojan_request_header(
            &hash_arr,
            0x01,
            &TargetAddr::Domain("example.com".to_string(), 443),
        )
        .unwrap();

        assert_eq!(&hdr[..56], hex_str.as_bytes());
        assert_eq!(&hdr[56..58], b"\r\n");
        assert_eq!(hdr[58], 0x01); // CONNECT
        assert_eq!(hdr[59], 0x03); // Domain ATYP
        assert_eq!(hdr[60], 11); // "example.com".len()
        assert_eq!(&hdr[61..72], b"example.com");
        assert_eq!(&hdr[72..74], &443u16.to_be_bytes());
        assert_eq!(&hdr[74..76], b"\r\n");
    }
}
