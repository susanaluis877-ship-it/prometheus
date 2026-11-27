use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use core_config::TargetAddr;
use core_dns::{DnsEngine, ProtectedUdpExchange};
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tracing::debug;
use url::Url;

#[derive(Debug, Clone)]
pub struct PhysicalInterface {
    pub name: String,
    pub index: u32,
    pub gateway: Option<IpAddr>,
}

/// Outbound dialer that binds every outgoing TCP/UDP socket to the primary physical
/// network interface (`IP_BOUND_IF` / `IPV6_BOUND_IF` on macOS) and tracks in-flight
/// ephemeral `(src_port, dst_port)` tuples to guarantee zero routing loops.
pub struct ProtectedDialer {
    bound_iface: RwLock<Option<PhysicalInterface>>,
    recent_outbound_flows: Mutex<HashMap<(u16, u16), Instant>>,
    connect_timeout: Duration,
    doh_tls_connector: TlsConnector,
}

impl ProtectedDialer {
    pub fn new() -> Self {
        let detected = detect_macos_default_interface();
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        Self {
            bound_iface: RwLock::new(detected),
            recent_outbound_flows: Mutex::new(HashMap::with_capacity(128)),
            connect_timeout: Duration::from_secs(10),
            doh_tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        }
    }

    pub fn refresh_physical_interface(&self) -> Option<PhysicalInterface> {
        let detected = detect_macos_default_interface();
        if detected.is_some() {
            *self.bound_iface.write() = detected.clone();
        }
        self.bound_iface.read().clone()
    }

    pub fn set_physical_interface(&self, iface: Option<PhysicalInterface>) {
        *self.bound_iface.write() = iface;
    }

    pub fn current_interface(&self) -> Option<PhysicalInterface> {
        self.bound_iface.read().clone()
    }

    /// Returns `true` if `(src_port, dst_port)` matches an outbound TCP socket initiated by
    /// `ProtectedDialer` itself within the recent handshake window (O(1) self-loop detector).
    pub fn is_own_outbound_flow(&self, src_port: u16, dst_port: u16) -> bool {
        if src_port == 0 {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.recent_outbound_flows.lock();
        if let Some(&ts) = guard.get(&(src_port, dst_port)) {
            if now.saturating_duration_since(ts) <= Duration::from_secs(12) {
                return true;
            }
            guard.remove(&(src_port, dst_port));
        }
        false
    }

    fn record_outbound_flow(&self, local_port: u16, remote_port: u16) {
        if local_port == 0 {
            return;
        }
        let now = Instant::now();
        let mut guard = self.recent_outbound_flows.lock();
        if guard.len() >= 512 {
            guard.retain(|_, ts| now.saturating_duration_since(*ts) <= Duration::from_secs(12));
        }
        guard.insert((local_port, remote_port), now);
    }

    pub async fn dial_tcp_addr(&self, addr: SocketAddr) -> Result<TcpStream> {
        let is_loopback = addr.ip().is_loopback();
        let mut iface = if !is_loopback {
            let cur = self.bound_iface.read().clone();
            if cur.is_some() {
                cur
            } else {
                self.refresh_physical_interface()
            }
        } else {
            None
        };

        match self
            .dial_tcp_addr_with_iface(addr, iface.as_ref().map(|i| i.index))
            .await
        {
            Ok(s) => Ok(s),
            Err(first_err) if !is_loopback => {
                // If physical interface changed (e.g. Wi-Fi -> Hotspot/Ethernet), refresh and retry once
                let prev_idx = iface.take().map(|i| i.index);
                if let Some(fresh) = self.refresh_physical_interface() {
                    if Some(fresh.index) != prev_idx {
                        if let Ok(s) = self
                            .dial_tcp_addr_with_iface(addr, Some(fresh.index))
                            .await
                        {
                            return Ok(s);
                        }
                    }
                }
                Err(first_err)
            }
            Err(e) => Err(e),
        }
    }

    async fn dial_tcp_addr_with_iface(
        &self,
        addr: SocketAddr,
        iface_index: Option<u32>,
    ) -> Result<TcpStream> {
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
            .context("创建出站 TCP Socket 失败")?;

        if !addr.ip().is_loopback() {
            if let Some(idx) = iface_index {
                bind_socket_to_interface(&socket, idx, addr.is_ipv6())?;
            }
        }

        socket.set_nodelay(true)?;
        socket.set_nonblocking(true)?;

        match socket.connect(&addr.into()) {
            Ok(()) => {}
            Err(err)
                if err.raw_os_error() == Some(libc::EINPROGRESS)
                    || err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => {
                return Err(err).with_context(|| format!("连接目标地址失败: {}", addr));
            }
        }

        if !addr.ip().is_loopback() {
            if let Ok(local_sa) = socket.local_addr() {
                if let Some(sa) = local_sa.as_socket() {
                    self.record_outbound_flow(sa.port(), addr.port());
                }
            }
        }

        let std_stream: std::net::TcpStream = socket.into();
        let stream = TcpStream::from_std(std_stream)?;
        tokio::time::timeout(self.connect_timeout, stream.writable())
            .await
            .with_context(|| format!("连接目标超时: {}", addr))??;

        if let Some(err) = stream.take_error()? {
            return Err(err).with_context(|| format!("TCP 握手失败: {}", addr));
        }

        debug!("ProtectedDialer 已建立 TCP 连接 -> {}", addr);
        Ok(stream)
    }

    pub async fn dial_tcp_target(
        &self,
        target: &TargetAddr,
        dns: &DnsEngine,
    ) -> Result<TcpStream> {
        let addr = match target {
            TargetAddr::Ip(ip, port) => SocketAddr::new(*ip, *port),
            TargetAddr::Domain(host, port) => {
                let ip = dns.resolve_real_ip(host).await?;
                SocketAddr::new(ip, *port)
            }
        };
        self.dial_tcp_addr(addr).await
    }

    pub fn bind_udp_socket(&self, ipv6: bool, for_loopback: bool) -> Result<UdpSocket> {
        let (domain, local_addr) = if ipv6 {
            (
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            )
        } else {
            (
                Domain::IPV4,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
        };

        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if !for_loopback {
            let iface = {
                let cur = self.bound_iface.read().clone();
                if cur.is_some() {
                    cur
                } else {
                    self.refresh_physical_interface()
                }
            };
            if let Some(ref iface) = iface {
                bind_socket_to_interface(&socket, iface.index, ipv6)?;
            }
        }
        socket.bind(&local_addr.into())?;
        socket.set_nonblocking(true)?;
        let std_udp: std::net::UdpSocket = socket.into();
        Ok(UdpSocket::from_std(std_udp)?)
    }
}

impl Default for ProtectedDialer {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ProtectedUdpExchange for ProtectedDialer {
    async fn exchange_udp(&self, server: SocketAddr, packet: &[u8]) -> Result<Vec<u8>> {
        let udp = self.bind_udp_socket(server.is_ipv6(), server.ip().is_loopback())?;
        udp.send_to(packet, server).await?;
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_millis(800), udp.recv_from(&mut buf))
            .await
            .context("上游 DNS UDP 响应超时")??;
        buf.truncate(n);
        Ok(buf)
    }

    async fn exchange_doh(
        &self,
        doh_url: &str,
        bootstrap_ip: Option<IpAddr>,
        packet: &[u8],
    ) -> Result<Vec<u8>> {
        let parsed = Url::parse(doh_url).context("无效的 DoH URL")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("DoH URL 缺少主机名"))?
            .to_string();
        let port = parsed.port().unwrap_or(443);
        let target_ip = match bootstrap_ip {
            Some(ip) => ip,
            None => host
                .parse::<IpAddr>()
                .context("DoH 服务器需要 bootstrap IP")?,
        };

        let tcp = tokio::time::timeout(
            Duration::from_secs(3),
            self.dial_tcp_addr(SocketAddr::new(target_ip, port)),
        )
        .await
        .map_err(|_| anyhow!("连接 DoH 服务器超时: {}", host))??;

        let sni = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("无效的 DoH SNI: {}", host))?;
        let mut tls = tokio::time::timeout(
            Duration::from_secs(3),
            self.doh_tls_connector.connect(sni, tcp),
        )
        .await
        .map_err(|_| anyhow!("DoH TLS 握手超时: {}", host))??;

        let b64_q = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(packet);
        let path = if parsed.path().is_empty() {
            "/dns-query"
        } else {
            parsed.path()
        };
        let req = format!(
            "GET {}?dns={} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n",
            path, b64_q, host
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(1024);
        tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut raw))
            .await
            .map_err(|_| anyhow!("读取 DoH 响应超时"))??;

        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("无效的 DoH HTTP 响应头"))?;
        let hdr_text = std::str::from_utf8(&raw[..sep]).unwrap_or("");
        if !hdr_text.starts_with("HTTP/1.1 200") && !hdr_text.starts_with("HTTP/1.0 200") {
            bail!(
                "DoH 返回非 200 状态: {}",
                hdr_text.lines().next().unwrap_or("")
            );
        }
        let body = &raw[sep + 4..];
        if hdr_text.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            decode_simple_chunked(body)
        } else {
            Ok(body.to_vec())
        }
    }
}

fn decode_simple_chunked(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = std::str::from_utf8(&input[..pos])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(sz) = usize::from_str_radix(sz_str, 16) else {
            break;
        };
        input = &input[pos + 2..];
        if sz == 0 || input.len() < sz {
            break;
        }
        out.extend_from_slice(&input[..sz]);
        input = &input[sz..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn bind_socket_to_interface(socket: &Socket, if_index: u32, is_ipv6: bool) -> io::Result<()> {
    if let Some(idx) = NonZeroU32::new(if_index) {
        if is_ipv6 {
            socket.bind_device_by_index_v6(Some(idx))?;
        } else {
            socket.bind_device_by_index_v4(Some(idx))?;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn bind_socket_to_interface(_socket: &Socket, _if_index: u32, _is_ipv6: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_virtual_tunnel_iface(name: &str) -> bool {
    let n = name.trim();
    n.is_empty()
        || n.starts_with("utun")
        || n.starts_with("lo")
        || n.starts_with("gif")
        || n.starts_with("stf")
        || n.starts_with("awdl")
        || n.starts_with("llw")
        || n.starts_with("ap")
        || n.starts_with("ipsec")
        || n.starts_with("ppp")
}

#[cfg(target_os = "macos")]
fn build_physical_iface(name: String, gateway: Option<IpAddr>) -> Option<PhysicalInterface> {
    let c_name = CString::new(name.as_str()).ok()?;
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return None;
    }
    Some(PhysicalInterface {
        name,
        index: idx,
        gateway,
    })
}

/// Detects the active non-utun physical default route interface (e.g. `en0`) on macOS,
/// including fallback to scoped physical `default` routes in `netstat -rn -f inet` when
/// another `utun` (such as Surge Enhanced Mode or Prometheus TUN) overrides `route get default`.
pub fn detect_macos_default_interface() -> Option<PhysicalInterface> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("route").args(["-n", "get", "default"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut iface_name: Option<String> = None;
            let mut gateway: Option<IpAddr> = None;
            for line in stdout.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("interface:") {
                    iface_name = Some(rest.trim().to_string());
                } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
                    gateway = rest.trim().parse().ok();
                }
            }
            if let Some(name) = iface_name.filter(|n| !is_virtual_tunnel_iface(n)) {
                if let Some(phys) = build_physical_iface(name, gateway) {
                    return Some(phys);
                }
            }
        }

        // Fallback: inspect IPv4 routing table for interface-scoped physical `default` route (`default <gw> UGSc... en0`)
        if let Ok(ns_out) = Command::new("netstat").args(["-rn", "-f", "inet"]).output() {
            let text = String::from_utf8_lossy(&ns_out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && (cols[0] == "default" || cols[0] == "0.0.0.0") {
                    let gw_str = cols[1];
                    let flags = cols[2];
                    let netif = cols[3];
                    if flags.contains('U') && !is_virtual_tunnel_iface(netif) {
                        let gw_ip = gw_str.parse::<IpAddr>().ok();
                        if let Some(phys) = build_physical_iface(netif.to_string(), gw_ip) {
                            return Some(phys);
                        }
                    }
                }
            }
        }

        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub fn as_udp_exchange(dialer: &Arc<ProtectedDialer>) -> Arc<dyn ProtectedUdpExchange> {
    dialer.clone()
}
