use crate::InboundDispatcher;
use anyhow::{anyhow, bail, Context, Result};
use bytes::BytesMut;
use core_config::TargetAddr;
use socket2::{SockRef, TcpKeepalive};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub struct MixedInboundHandle {
    listen_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MixedInboundHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Signals the accept loop to stop and awaits its termination so the underlying
    /// `TcpListener` file descriptor is guaranteed closed before rebinding the same port.
    pub async fn stop_and_wait(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for MixedInboundHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// Starts a single-port Mixed HTTP/HTTPS CONNECT + SOCKS5 inbound listener.
pub async fn start_mixed_inbound(
    bind_addr: &str,
    port: u16,
    dispatcher: Arc<dyn InboundDispatcher>,
) -> Result<MixedInboundHandle> {
    let listener = TcpListener::bind((bind_addr, port))
        .await
        .with_context(|| format!("无法监听混合代理端口 {}:{}", bind_addr, port))?;
    let local_addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = watch::channel(false);

    info!("Mixed Inbound (HTTP + SOCKS5) 正在监听 {}", local_addr);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        info!("Mixed Inbound 已停止监听 {}", local_addr);
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            configure_inbound_tcp_socket(&stream);
                            let disp = dispatcher.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_mixed_client(stream, peer_addr, disp).await {
                                    debug!("Mixed 客户端处理结束 ({}): {:#}", peer_addr, err);
                                }
                            });
                        }
                        Err(err) => {
                            warn!("Mixed Inbound accept 错误: {}", err);
                        }
                    }
                }
            }
        }
    });

    Ok(MixedInboundHandle {
        listen_addr: local_addr,
        stop_tx,
        task: Some(task),
    })
}

fn configure_inbound_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "freebsd"
    ))]
    let ka = ka.with_retries(3);
    let _ = SockRef::from(stream).set_tcp_keepalive(&ka);
}

async fn handle_mixed_client(
    stream: TcpStream,
    peer_addr: SocketAddr,
    dispatcher: Arc<dyn InboundDispatcher>,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(15), stream.peek(&mut first))
        .await
        .context("Mixed Inbound 读取首字节超时")??;
    if n == 0 {
        return Ok(());
    }

    match first[0] {
        0x05 => handle_socks5_inbound(stream, peer_addr, dispatcher).await,
        _ => handle_http_inbound(stream, peer_addr, dispatcher).await,
    }
}

async fn handle_socks5_inbound(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    dispatcher: Arc<dyn InboundDispatcher>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let target = tokio::time::timeout(Duration::from_secs(15), async {
        let mut ver_nmethods = [0u8; 2];
        stream.read_exact(&mut ver_nmethods).await?;
        if ver_nmethods[0] != 0x05 {
            bail!("非 SOCKS5 协议版本");
        }
        let mut methods = vec![0u8; ver_nmethods[1] as usize];
        stream.read_exact(&mut methods).await?;

        // Reply NO AUTH REQUIRED (0x00)
        stream.write_all(&[0x05, 0x00]).await?;
        stream.flush().await?;

        let mut req_head = [0u8; 4];
        stream.read_exact(&mut req_head).await?;
        if req_head[0] != 0x05 {
            bail!("SOCKS5 请求头版本错误");
        }
        if req_head[1] != 0x01 {
            // Unsupported command (only CONNECT 0x01 in Mixed TCP listener)
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = stream.flush().await;
            bail!("暂不支持 SOCKS5 命令 0x{:02x}", req_head[1]);
        }

        let parsed = match req_head[3] {
            0x01 => {
                let mut ip_port = [0u8; 6];
                stream.read_exact(&mut ip_port).await?;
                let ip = Ipv4Addr::new(ip_port[0], ip_port[1], ip_port[2], ip_port[3]);
                let port = u16::from_be_bytes([ip_port[4], ip_port[5]]);
                TargetAddr::Ip(IpAddr::V4(ip), port)
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                stream.read_exact(&mut dlen).await?;
                let mut domain_port = vec![0u8; dlen[0] as usize + 2];
                stream.read_exact(&mut domain_port).await?;
                let d_end = dlen[0] as usize;
                let domain = String::from_utf8_lossy(&domain_port[..d_end]).into_owned();
                let port = u16::from_be_bytes([domain_port[d_end], domain_port[d_end + 1]]);
                TargetAddr::Domain(domain, port)
            }
            0x04 => {
                let mut ip6_port = [0u8; 18];
                stream.read_exact(&mut ip6_port).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&ip6_port[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([ip6_port[16], ip6_port[17]]);
                TargetAddr::Ip(IpAddr::V6(ip), port)
            }
            atyp => bail!("未知 SOCKS5 地址类型: 0x{:02x}", atyp),
        };
        Ok::<TargetAddr, anyhow::Error>(parsed)
    })
    .await
    .context("SOCKS5 握手读取超时")??;

    // Note: SOCKS5 CONNECT reply `[0x05, 0x00, ...]` is written by `dispatcher.dispatch_tcp`
    // AFTER the outbound connection succeeds (or an RFC 1928 error code is returned on failure).
    dispatcher
        .dispatch_tcp("SOCKS5", Box::new(stream), peer_addr, target)
        .await
}

async fn handle_http_inbound(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    dispatcher: Arc<dyn InboundDispatcher>,
) -> Result<()> {
    // Read HTTP header block up to \r\n\r\n (bounded by 15s header timeout)
    let mut buf = BytesMut::with_capacity(2048);
    let hdr_end = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(pos) = find_double_crlf(&buf) {
                return Ok::<Option<usize>, anyhow::Error>(Some(pos + 4));
            }
            if buf.len() > 32 * 1024 {
                bail!("HTTP 代理请求头超过 32KB 上限");
            }
            let mut chunk = [0u8; 2048];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .context("HTTP 代理读取请求头超时")??;

    let Some(hdr_end) = hdr_end else {
        return Ok(());
    };

    let header_bytes = buf.split_to(hdr_end);
    let leftover_body = buf;
    let header_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("空的 HTTP 请求行"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow!("缺少 HTTP Method"))?;
    let raw_target = parts.next().ok_or_else(|| anyhow!("缺少 HTTP URI"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority_target(raw_target, 443)?;
        // Pass `stream` directly by value (zero `dup()` FD cloning!) and let `dispatch_tcp`
        // emit `HTTP/1.1 200 Connection Established` ONLY after upstream `connect_tcp` succeeds
        // (or `502 Bad Gateway` / `403 Forbidden` on failure).
        let wrapped = PrefixedStream::new(stream, leftover_body);
        dispatcher
            .dispatch_tcp("HTTP-CONNECT", Box::new(wrapped), peer_addr, target)
            .await
    } else {
        // Plain HTTP proxy request: e.g. `GET http://example.com:8080/hello?x=1 HTTP/1.1`
        let (target, relative_path) = parse_plain_http_proxy_uri(raw_target, &header_str)?;
        let mut rewritten = String::with_capacity(header_bytes.len());
        rewritten.push_str(&format!("{} {} {}\r\n", method, relative_path, version));
        for line in lines {
            if line.is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");

        let mut initial = BytesMut::from(rewritten.as_bytes());
        initial.extend_from_slice(&leftover_body);
        let wrapped = PrefixedStream::new(stream, initial);
        dispatcher
            .dispatch_tcp("HTTP", Box::new(wrapped), peer_addr, target)
            .await
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_authority_target(authority: &str, default_port: u16) -> Result<TargetAddr> {
    if let Ok(sa) = authority.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa.ip(), sa.port()));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            let clean_host = host.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = clean_host.parse::<IpAddr>() {
                return Ok(TargetAddr::Ip(ip, port));
            }
            return Ok(TargetAddr::Domain(clean_host.to_string(), port));
        }
    }
    let clean = authority.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(ip, default_port))
    } else {
        Ok(TargetAddr::Domain(clean.to_string(), default_port))
    }
}

fn parse_plain_http_proxy_uri(raw_uri: &str, full_headers: &str) -> Result<(TargetAddr, String)> {
    if raw_uri.starts_with("http://") || raw_uri.starts_with("https://") {
        let parsed = url::Url::parse(raw_uri).context("无效的 HTTP 代理绝对 URL")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("URL 缺少主机名"))?
            .trim_matches(|c| c == '[' || c == ']');
        let port = parsed.port_or_known_default().unwrap_or(80);
        let target = if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(ip, port)
        } else {
            TargetAddr::Domain(host.to_string(), port)
        };
        let mut rel = parsed.path().to_string();
        if rel.is_empty() {
            rel.push('/');
        }
        if let Some(q) = parsed.query() {
            rel.push('?');
            rel.push_str(q);
        }
        Ok((target, rel))
    } else {
        // Fallback to Host header
        let host_val = full_headers
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("host") {
                    Some(v.trim())
                } else {
                    None
                }
            })
            .ok_or_else(|| anyhow!("HTTP 请求缺少 Host 头"))?;
        let target = parse_authority_target(host_val, 80)?;
        Ok((target, raw_uri.to_string()))
    }
}

pub struct PrefixedStream<S> {
    inner: S,
    prefix: BytesMut,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: BytesMut) -> Self {
        Self { inner, prefix }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_proxy_parsers_accept_underscore_domains() {
        let t1 = parse_authority_target("svc_agent.corp.example:4252", 443).unwrap();
        assert_eq!(
            t1,
            TargetAddr::Domain("svc_agent.corp.example".to_string(), 4252)
        );

        let (t2, rel) = parse_plain_http_proxy_uri(
            "http://svc_agent.corp.example:8080/health?ok=1",
            "Host: svc_agent.corp.example:8080\r\n",
        )
        .unwrap();
        assert_eq!(
            t2,
            TargetAddr::Domain("svc_agent.corp.example".to_string(), 8080)
        );
        assert_eq!(rel, "/health?ok=1");
    }
}
