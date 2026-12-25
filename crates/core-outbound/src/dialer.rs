use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use core_config::TargetAddr;
use core_dns::{DnsEngine, ProtectedUdpExchange};
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "macos")]
use std::num::NonZeroU32;
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(target_os = "macos")]
use std::sync::OnceLock;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tracing::debug;
#[cfg(target_os = "macos")]
use tracing::warn;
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
    tun_active: AtomicBool,
    own_tun_if_index: AtomicU32,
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
            tun_active: AtomicBool::new(false),
            own_tun_if_index: AtomicU32::new(0),
            recent_outbound_flows: Mutex::new(HashMap::with_capacity(128)),
            // Cellular (5G/LTE) SYN retransmits on iOS occur at 0s/1s/3s/7s; an 8s budget survives
            // transient mobile packet loss while still fitting inside the 12s upstream connect cap.
            #[cfg(target_os = "ios")]
            connect_timeout: Duration::from_secs(8),
            #[cfg(not(target_os = "ios"))]
            connect_timeout: Duration::from_secs(5),
            doh_tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        }
    }

    pub fn set_tun_active(&self, active: bool) {
        self.tun_active.store(active, Ordering::Relaxed);
        if !active {
            self.own_tun_if_index.store(0, Ordering::Relaxed);
        }
    }

    pub fn set_own_tun_interface(&self, if_name: Option<&str>) {
        #[cfg(unix)]
        {
            let idx = if_name
                .and_then(|n| CString::new(n).ok())
                .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                .unwrap_or(0);
            self.own_tun_if_index.store(idx, Ordering::Relaxed);
        }
        #[cfg(not(unix))]
        {
            let _ = if_name;
            self.own_tun_if_index.store(0, Ordering::Relaxed);
        }
    }

    pub fn is_tun_active(&self) -> bool {
        self.tun_active.load(Ordering::Relaxed)
    }

    /// Detects if macOS's kernel routing table explicitly routes `addr` to a different non-Prometheus
    /// interface (e.g. a corporate VPN / Zero-Trust `utun` carrying private subnets or host routes).
    /// Returns `Some(if_index)` ONLY when `route_idx != 0 && route_idx != own_tun_if_index &&
    /// route_idx != phys_idx && route_idx != lo0`, guaranteeing zero loop into Prometheus's own TUN!
    fn resolve_non_prometheus_vpn_if_index(
        &self,
        addr: SocketAddr,
        phys_idx: Option<u32>,
    ) -> Option<u32> {
        let IpAddr::V4(v4) = addr.ip() else {
            return None;
        };
        if v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
            return None;
        }
        let route_idx = lookup_macos_route_if_index(v4)?;
        if route_idx == 0 {
            return None;
        }
        let own_tun = self.own_tun_if_index.load(Ordering::Relaxed);
        if own_tun != 0 && route_idx == own_tun {
            return None;
        }
        if phys_idx == Some(route_idx) {
            return None;
        }
        if is_loopback_if_index(route_idx) {
            return None;
        }
        Some(route_idx)
    }

    /// Returns the primary physical interface's current IPv4 address via zero-subprocess `getifaddrs`.
    /// Used by bidirectional relay to detect when a Wi-Fi roam / DHCP renewal invalidates in-flight tunnels.
    pub fn current_bound_ipv4(&self) -> Option<Ipv4Addr> {
        let pref = self.bound_iface.read().as_ref().map(|i| i.name.clone());
        detect_active_interface_ipv4(pref.as_deref())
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

        // Respect explicit corporate VPN / ZTNA routes (e.g. `10/8 -> utunX` where `utunX != own_tun`)
        // so office & remote VPN intranet traffic flows cleanly through the corporate tunnel!
        if !is_loopback {
            if let Some(vpn_if_idx) =
                self.resolve_non_prometheus_vpn_if_index(addr, iface.as_ref().map(|i| i.index))
            {
                if let Ok(s) = self
                    .dial_tcp_addr_with_explicit_if_index(addr, vpn_if_idx)
                    .await
                {
                    return Ok(s);
                }
            }
        }

        match self
            .dial_tcp_addr_with_iface(addr, iface.as_ref())
            .await
        {
            Ok(s) => Ok(s),
            Err(first_err) if !is_loopback => {
                // Physical interface may have flapped, renewed DHCP IP on the SAME `en0` index,
                // switched (e.g. Wi-Fi <-> Ethernet/Hotspot), or lost its `-ifscope` routes after `configd` update.
                let prev_idx = iface.take().map(|i| i.index);
                if let Some(fresh) = self.refresh_physical_interface() {
                    if self.is_tun_active() {
                        ensure_macos_ifscope_routes(&fresh.name, fresh.gateway);
                    }
                    if Some(fresh.index) == prev_idx {
                        // Brief settle pause when the same `en0` just reassociated / renewed IP
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                    match self.dial_tcp_addr_with_iface(addr, Some(&fresh)).await {
                        Ok(s) => return Ok(s),
                        Err(second_err)
                            if self.is_tun_active() && is_transient_route_flap_error(&second_err) =>
                        {
                            // macOS `configd` asynchronously rebuilds `enX` routes for ~200-350ms right
                            // after `networksetup -setv6off` / interface handoff; settle once more and
                            // re-verify `-ifscope` routes so startup traffic never hits `os error 65`.
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            if let Some(settled) = self.refresh_physical_interface() {
                                ensure_macos_ifscope_routes(&settled.name, settled.gateway);
                                if let Ok(s) = self
                                    .dial_tcp_addr_with_iface(addr, Some(&settled))
                                    .await
                                {
                                    return Ok(s);
                                }
                            }
                        }
                        Err(_) => {}
                    }
                }
                // On iOS cellular/Wi-Fi handoff, BSD sockets have no `IP_BOUND_IF` binding, so a
                // transient route-flap errno (`ENETUNREACH` / `EHOSTUNREACH` / `ENETDOWN` / `ECONNABORTED`)
                // recovers cleanly after a brief settle pause without waiting for app-level retries.
                #[cfg(target_os = "ios")]
                if is_transient_route_flap_error(&first_err) {
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    if let Ok(s) = self.dial_tcp_addr_with_iface(addr, None).await {
                        return Ok(s);
                    }
                }
                // If Prometheus's own TUN is NOT active, fall back once to unbound kernel routing
                // so transient `IP_BOUND_IF` `ENETDOWN` during interface handoff never blocks traffic.
                #[cfg(not(target_os = "ios"))]
                if !self.is_tun_active() {
                    if let Ok(s) = self.dial_tcp_addr_with_iface(addr, None).await {
                        return Ok(s);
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
        iface: Option<&PhysicalInterface>,
    ) -> Result<TcpStream> {
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
            .context("创建出站 TCP Socket 失败")?;

        let mut recorded_pre_connect = false;
        if !addr.ip().is_loopback() {
            if let Some(phys) = iface {
                bind_socket_to_interface(&socket, phys.index, addr.is_ipv6())?;
                if addr.is_ipv4() {
                    if let Some(src_v4) = detect_active_interface_ipv4(Some(&phys.name)) {
                        let bind_sa = SocketAddr::new(IpAddr::V4(src_v4), 0);
                        if socket.bind(&bind_sa.into()).is_ok() {
                            if let Ok(local_sa) = socket.local_addr() {
                                if let Some(sa) = local_sa.as_socket() {
                                    self.record_outbound_flow(sa.port(), addr.port());
                                    recorded_pre_connect = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        socket.set_nodelay(true)?;
        // Enable aggressive TCP Keepalive (15s idle, 10s interval, 3 retries -> ~45s dead-peer detection)
        // so long-silent LLM thinking / SSE tunnels keep NAT mappings alive and detect silent blackholes.
        let keepalive = TcpKeepalive::new()
            .with_time(Duration::from_secs(15))
            .with_interval(Duration::from_secs(10));
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "freebsd"
        ))]
        let keepalive = keepalive.with_retries(3);
        let _ = socket.set_tcp_keepalive(&keepalive);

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

        if !addr.ip().is_loopback() && !recorded_pre_connect {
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

    /// Dials a destination bound via `IP_BOUND_IF` to an explicit non-Prometheus interface index
    /// (such as a corporate VPN `utun`) without forcing the physical Wi-Fi source IPv4.
    async fn dial_tcp_addr_with_explicit_if_index(
        &self,
        addr: SocketAddr,
        if_index: u32,
    ) -> Result<TcpStream> {
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
            .context("创建 VPN 出站 TCP Socket 失败")?;
        bind_socket_to_interface(&socket, if_index, addr.is_ipv6())?;
        socket.set_nodelay(true)?;
        let keepalive = TcpKeepalive::new()
            .with_time(Duration::from_secs(15))
            .with_interval(Duration::from_secs(10));
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "freebsd"
        ))]
        let keepalive = keepalive.with_retries(3);
        let _ = socket.set_tcp_keepalive(&keepalive);
        socket.set_nonblocking(true)?;

        match socket.connect(&addr.into()) {
            Ok(()) => {}
            Err(err)
                if err.raw_os_error() == Some(libc::EINPROGRESS)
                    || err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => {
                return Err(err).with_context(|| format!("经由 VPN 接口连接目标失败: {}", addr));
            }
        }
        if let Ok(local_sa) = socket.local_addr() {
            if let Some(sa) = local_sa.as_socket() {
                self.record_outbound_flow(sa.port(), addr.port());
            }
        }
        let std_stream: std::net::TcpStream = socket.into();
        let stream = TcpStream::from_std(std_stream)?;
        tokio::time::timeout(self.connect_timeout, stream.writable())
            .await
            .with_context(|| format!("经由 VPN 接口连接目标超时: {}", addr))??;
        if let Some(err) = stream.take_error()? {
            return Err(err).with_context(|| format!("经由 VPN 接口 TCP 握手失败: {}", addr));
        }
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

    /// Dials a `DIRECT` target using `resolve_direct_ip` (preferring real system/DHCP/VPN DNS
    /// for split-horizon corporate domains with automatic fallback to public DNS/DoH).
    pub async fn dial_tcp_direct_target(
        &self,
        target: &TargetAddr,
        dns: &DnsEngine,
    ) -> Result<TcpStream> {
        let addr = match target {
            TargetAddr::Ip(ip, port) => SocketAddr::new(*ip, *port),
            TargetAddr::Domain(host, port) => {
                let ip = dns.resolve_direct_ip(host).await?;
                SocketAddr::new(ip, *port)
            }
        };
        self.dial_tcp_addr(addr).await
    }

    pub fn bind_udp_socket_for_target(&self, target: SocketAddr) -> Result<UdpSocket> {
        if !target.ip().is_loopback() {
            let phys_idx = self.bound_iface.read().as_ref().map(|i| i.index);
            if let Some(vpn_idx) = self.resolve_non_prometheus_vpn_if_index(target, phys_idx) {
                let domain = if target.is_ipv6() {
                    Domain::IPV6
                } else {
                    Domain::IPV4
                };
                let local_addr = if target.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
                if bind_socket_to_interface(&socket, vpn_idx, target.is_ipv6()).is_ok()
                    && socket.bind(&local_addr.into()).is_ok()
                {
                    socket.set_nonblocking(true)?;
                    let std_udp: std::net::UdpSocket = socket.into();
                    return Ok(UdpSocket::from_std(std_udp)?);
                }
            }
        }
        self.bind_udp_socket(target.is_ipv6(), target.ip().is_loopback())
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
        let mut bound_specific_v4 = false;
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
                if !ipv6 {
                    if let Some(src_v4) = detect_active_interface_ipv4(Some(&iface.name)) {
                        let bind_sa = SocketAddr::new(IpAddr::V4(src_v4), 0);
                        if socket.bind(&bind_sa.into()).is_ok() {
                            bound_specific_v4 = true;
                        }
                    }
                }
            }
        }
        if !bound_specific_v4 {
            socket.bind(&local_addr.into())?;
        }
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
        let udp = match self.bind_udp_socket_for_target(server) {
            Ok(u) => u,
            Err(e) => {
                if !server.ip().is_loopback() {
                    if let Some(fresh) = self.refresh_physical_interface() {
                        if self.is_tun_active() {
                            ensure_macos_ifscope_routes(&fresh.name, fresh.gateway);
                        }
                    }
                    self.bind_udp_socket_for_target(server).or(Err(e))?
                } else {
                    return Err(e);
                }
            }
        };
        if let Err(send_err) = udp.send_to(packet, server).await {
            if !server.ip().is_loopback() && self.is_tun_active() {
                if let Some(fresh) = self.refresh_physical_interface() {
                    ensure_macos_ifscope_routes(&fresh.name, fresh.gateway);
                }
                let retry_udp = self.bind_udp_socket_for_target(server)?;
                retry_udp.send_to(packet, server).await.or(Err(send_err))?;
                let mut buf = vec![0u8; 4096];
                let (n, _) =
                    tokio::time::timeout(Duration::from_millis(800), retry_udp.recv_from(&mut buf))
                        .await
                        .context("上游 DNS UDP 响应超时")??;
                buf.truncate(n);
                return Ok(buf);
            }
            return Err(send_err.into());
        }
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
                let gw = gateway.or_else(|| lookup_interface_gateway_v4(&name));
                if let Some(phys) = build_physical_iface(name, gw) {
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
                        let gw_ip = gw_str
                            .parse::<IpAddr>()
                            .ok()
                            .or_else(|| lookup_interface_gateway_v4(netif));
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

#[cfg(target_os = "macos")]
fn lookup_interface_gateway_v4(iface_name: &str) -> Option<IpAddr> {
    if let Ok(out) = Command::new("route")
        .args(["-n", "get", "-ifscope", iface_name, "default"])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("gateway:") {
                if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                    return Some(ip);
                }
            }
        }
    }
    if let Ok(ns_out) = Command::new("netstat").args(["-rn", "-f", "inet"]).output() {
        let text = String::from_utf8_lossy(&ns_out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4
                && (cols[0] == "default" || cols[0] == "0.0.0.0")
                && cols[3] == iface_name
            {
                if let Ok(ip) = cols[1].parse::<IpAddr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// macOS `/sbin/route` frequently exits with status code `0` even when writing to the kernel
/// routing socket fails (e.g. `route: writing to routing socket: not in table` or `File exists`).
/// Inspecting stderr/stdout ensures failed `add`/`change` calls never masquerade as success.
pub fn route_output_has_error(stderr: &str, stdout: &str) -> bool {
    for text in [stderr, stdout] {
        for line in text.lines() {
            let lower = line.trim().to_ascii_lowercase();
            if lower.starts_with("route:")
                || lower.contains("writing to routing socket:")
                || lower.contains("not in table")
                || lower.contains("file exists")
                || lower.contains("bad address")
                || lower.contains("bad value")
                || lower.contains("must be root")
                || lower.contains("network is unreachable")
                || lower.contains("invalid argument")
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn route_cmd_succeeded(output: &std::process::Output) -> bool {
    if !output.status.success() {
        return false;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    !route_output_has_error(&stderr, &stdout)
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_ifscope_routes(
    netstat_out: &str,
    iface_name: &str,
) -> HashMap<&'static str, Vec<String>> {
    let mut found: HashMap<&'static str, Vec<String>> = HashMap::new();
    let mut in_ipv4 = false;
    for line in netstat_out.lines() {
        let trimmed = line.trim();
        if trimmed == "Internet:" {
            in_ipv4 = true;
            continue;
        }
        if trimmed.starts_with("Internet6:") {
            break;
        }
        if !in_ipv4 || trimmed.is_empty() || trimmed.starts_with("Destination") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = match cols[0] {
            "default" => "default",
            "0/1" | "0.0.0.0/1" => "0.0.0.0/1",
            "128.0/1" | "128.0.0.0/1" => "128.0.0.0/1",
            _ => continue,
        };
        let gw = cols[1];
        let flags = cols[2];
        let netif = cols[3];
        if netif == iface_name && flags.contains('U') && flags.contains('I') {
            found.entry(dest).or_default().push(gw.to_string());
        }
    }
    found
}

#[cfg(any(target_os = "macos", test))]
fn macos_ifscope_gateway_matches(existing_gw: &str, desired_gw_v4: Option<&str>) -> bool {
    match desired_gw_v4 {
        Some(gw) => existing_gw == gw,
        None => existing_gw.starts_with("link#"),
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_ifscope_route_matches(
    iface_name: &str,
    dest: &str,
    desired_gw_v4: Option<&str>,
) -> bool {
    let Ok(out) = Command::new("route")
        .args(["-n", "get", "-ifscope", iface_name, dest])
        .output()
    else {
        return false;
    };
    if !route_cmd_succeeded(&out) {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut iface_ok = false;
    let mut flags_ok = false;
    let mut gw_ok = desired_gw_v4.is_none();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("interface:") {
            iface_ok = v.trim() == iface_name;
        } else if let Some(v) = trimmed.strip_prefix("flags:") {
            flags_ok = v.contains("UP") && v.contains("IFSCOPE");
        } else if let Some(v) = trimmed.strip_prefix("gateway:") {
            if let Some(gw) = desired_gw_v4 {
                gw_ok = v.trim() == gw;
            }
        }
    }
    iface_ok && flags_ok && gw_ok
}

/// Ensures macOS `RTF_IFSCOPE` (`-ifscope`) routes exist on `iface_name` for `default`, `0.0.0.0/1`,
/// and `128.0.0.0/1` so `IP_BOUND_IF` sockets never fail with `Errno 51: Network is unreachable`
/// when unscoped `/1` TUN split routes are active in the XNU radix table.
///
/// Crucially, macOS XNU permits `route -n add -net -ifscope <if> 0.0.0.0/1 <gw>` and `default`
/// to succeed repeatedly (inserting duplicate multipath `UGScIg` entries), so we inspect
/// `netstat -rn -f inet` first under a global lock, skip already-valid routes (zero mutation),
/// and prune any leftover duplicates without ever dropping the last valid entry.
pub fn ensure_macos_ifscope_routes(iface_name: &str, gateway: Option<IpAddr>) {
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } != 0 || iface_name.trim().is_empty() {
            return;
        }
        static IFSCOPE_ROUTE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _lock = IFSCOPE_ROUTE_LOCK.get_or_init(|| Mutex::new(())).lock();

        let gw_v4 = gateway
            .or_else(|| lookup_interface_gateway_v4(iface_name))
            .and_then(|ip| match ip {
                IpAddr::V4(v4) => Some(v4.to_string()),
                IpAddr::V6(_) => None,
            });

        let existing_table = Command::new("netstat")
            .args(["-rn", "-f", "inet"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_macos_ifscope_routes(&String::from_utf8_lossy(&o.stdout), iface_name));

        for dest in ["default", "0.0.0.0/1", "128.0.0.0/1"] {
            let run_route = |verb: &str, target_gw: Option<&str>| -> std::io::Result<std::process::Output> {
                if let Some(gw) = target_gw {
                    Command::new("route")
                        .args(["-n", verb, "-net", "-ifscope", iface_name, dest, gw])
                        .output()
                } else {
                    Command::new("route")
                        .args([
                            "-n",
                            verb,
                            "-net",
                            "-ifscope",
                            iface_name,
                            dest,
                            "-interface",
                            iface_name,
                        ])
                        .output()
                }
            };

            if let Some(ref table) = existing_table {
                let entries = table.get(dest).map(Vec::as_slice).unwrap_or(&[]);
                let mut matching_count = 0usize;
                let mut mismatched_gws: Vec<&str> = Vec::new();
                for gw in entries {
                    if macos_ifscope_gateway_matches(gw, gw_v4.as_deref()) {
                        matching_count += 1;
                    } else {
                        mismatched_gws.push(gw.as_str());
                    }
                }

                // Fast path: exact single matching `-ifscope` route already present -> zero mutation!
                if matching_count == 1 && mismatched_gws.is_empty() {
                    continue;
                }

                // Duplicate matching entries exist -> keep 1 valid entry active at all times and prune extras.
                if matching_count > 1 {
                    let extras = (matching_count - 1).min(256);
                    for _ in 0..extras {
                        let ok = run_route("delete", gw_v4.as_deref())
                            .map(|o| route_cmd_succeeded(&o))
                            .unwrap_or(false);
                        if !ok {
                            break;
                        }
                    }
                }

                // Remove any stale mismatched-gateway entries after ensuring a valid route exists.
                if !mismatched_gws.is_empty() {
                    let mut installed = matching_count > 0;
                    if !installed {
                        // Prefer atomic `change` in-place when replacing a stale route.
                        if run_route("change", gw_v4.as_deref())
                            .map(|o| route_cmd_succeeded(&o))
                            .unwrap_or(false)
                        {
                            installed = true;
                            // One mismatched entry was replaced in-place; delete any remaining stale ones.
                            for stale_gw in mismatched_gws.iter().skip(1).take(256) {
                                let arg = if stale_gw.starts_with("link#") {
                                    None
                                } else {
                                    Some(*stale_gw)
                                };
                                let _ = run_route("delete", arg);
                            }
                        } else {
                            for stale_gw in mismatched_gws.iter().take(256) {
                                let arg = if stale_gw.starts_with("link#") {
                                    None
                                } else {
                                    Some(*stale_gw)
                                };
                                let _ = run_route("delete", arg);
                            }
                        }
                    } else {
                        for stale_gw in mismatched_gws.iter().take(256) {
                            let arg = if stale_gw.starts_with("link#") {
                                None
                            } else {
                                Some(*stale_gw)
                            };
                            let _ = run_route("delete", arg);
                        }
                    }

                    if installed
                        && probe_macos_ifscope_route_matches(iface_name, dest, gw_v4.as_deref())
                    {
                        continue;
                    }
                } else if matching_count >= 1
                    && probe_macos_ifscope_route_matches(iface_name, dest, gw_v4.as_deref())
                {
                    continue;
                }
            } else if probe_macos_ifscope_route_matches(iface_name, dest, gw_v4.as_deref()) {
                // `netstat` unavailable fallback: `route -n get -ifscope` confirmed route already exists.
                continue;
            }

            // Missing route: `add` first, fall back to `change`, then `delete + add`.
            let add_ok = run_route("add", gw_v4.as_deref())
                .map(|o| route_cmd_succeeded(&o))
                .unwrap_or(false);
            if add_ok {
                continue;
            }
            let change_ok = run_route("change", gw_v4.as_deref())
                .map(|o| route_cmd_succeeded(&o))
                .unwrap_or(false);
            if change_ok {
                continue;
            }
            let _ = Command::new("route")
                .args(["-n", "delete", "-net", "-ifscope", iface_name, dest])
                .output();
            match run_route("add", gw_v4.as_deref()) {
                Ok(out) if route_cmd_succeeded(&out) => {}
                Ok(out) => {
                    let err_txt = String::from_utf8_lossy(&out.stderr);
                    let out_txt = String::from_utf8_lossy(&out.stdout);
                    warn!(
                        "设置物理网卡 {} 的 -ifscope 路由 {} (gw={:?}) 失败: stderr='{}' stdout='{}'",
                        iface_name,
                        dest,
                        gw_v4,
                        err_txt.trim(),
                        out_txt.trim()
                    );
                }
                Err(e) => {
                    warn!(
                        "执行 route 设置 {} 的 -ifscope 路由 {} 失败: {}",
                        iface_name, dest, e
                    );
                }
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (iface_name, gateway);
    }
}

fn is_transient_route_flap_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            if let Some(code) = io_err.raw_os_error() {
                if matches!(
                    code,
                    libc::EHOSTUNREACH
                        | libc::ENETUNREACH
                        | libc::ENETDOWN
                        | libc::EADDRNOTAVAIL
                        | libc::ECONNABORTED
                ) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn as_udp_exchange(dialer: &Arc<ProtectedDialer>) -> Arc<dyn ProtectedUdpExchange> {
    dialer.clone()
}

/// Checks via zero-subprocess `getifaddrs` whether `expected_ip` is still assigned to an `IFF_UP`
/// interface on this host. Returns `false` immediately when Wi-Fi disconnects or renews to a different IP.
pub fn host_still_owns_ipv4(expected_ip: Ipv4Addr) -> bool {
    if expected_ip.is_loopback() || expected_ip.is_unspecified() {
        return true;
    }
    #[cfg(unix)]
    {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
            return true;
        }
        let mut found = false;
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags as i32;
            // Require both IFF_UP and IFF_RUNNING so link-down Wi-Fi disassociation is caught immediately
            if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_RUNNING) == 0 {
                continue;
            }
            if ifa.ifa_addr.is_null() {
                continue;
            }
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if ip == expected_ip {
                    found = true;
                    break;
                }
            }
        }
        unsafe {
            libc::freeifaddrs(addrs);
        }
        found
    }
    #[cfg(not(unix))]
    {
        let _ = expected_ip;
        true
    }
}

fn detect_active_interface_ipv4(preferred_iface: Option<&str>) -> Option<Ipv4Addr> {
    #[cfg(unix)]
    {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
            return None;
        }
        let mut preferred_match: Option<Ipv4Addr> = None;
        let mut en_match: Option<Ipv4Addr> = None;
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags as i32;
            if (flags & libc::IFF_UP) == 0
                || (flags & libc::IFF_RUNNING) == 0
                || (flags & libc::IFF_LOOPBACK) != 0
            {
                continue;
            }
            if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
                continue;
            }
            if (unsafe { (*ifa.ifa_addr).sa_family } as i32) != libc::AF_INET {
                continue;
            }
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_str()
                .unwrap_or("");
            if name.starts_with("utun")
                || name.starts_with("lo")
                || name.starts_with("awdl")
                || name.starts_with("llw")
                || name.starts_with("bridge")
            {
                continue;
            }
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
                continue;
            }
            if preferred_iface == Some(name) {
                preferred_match = Some(ip);
                break;
            }
            if name.starts_with("en") && en_match.is_none() {
                en_match = Some(ip);
            }
        }
        unsafe {
            libc::freeifaddrs(addrs);
        }
        preferred_match.or(en_match)
    }
    #[cfg(not(unix))]
    {
        let _ = preferred_iface;
        None
    }
}

fn is_loopback_if_index(if_index: u32) -> bool {
    #[cfg(unix)]
    {
        if if_index == 0 {
            return false;
        }
        let lo = CString::new("lo0").ok().map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) });
        lo == Some(if_index)
    }
    #[cfg(not(unix))]
    {
        let _ = if_index;
        false
    }
}

/// Zero-subprocess macOS kernel routing table lookup (`PF_ROUTE` `RTM_GET`) returning the
/// egress `if_index` that macOS would choose for `dst_v4`.
pub fn lookup_macos_route_if_index(dst_v4: Ipv4Addr) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        static RTM_SEQ: AtomicI32 = AtomicI32::new(1);
        const RTM_VERSION: u8 = 5;
        const RTM_GET: u8 = 4;
        const RTA_DST: i32 = 0x1;

        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }

        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
        if fd < 0 {
            return None;
        }
        let _guard = FdGuard(fd);

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 150_000,
        };
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let pid = std::process::id() as i32;
        let seq = RTM_SEQ.fetch_add(1, Ordering::Relaxed);

        // macOS `rt_msghdr` (92 bytes) + `sockaddr_in` (16 bytes) = 108 bytes
        let mut msg = [0u8; 108];
        let msg_len = msg.len() as u16;
        msg[0..2].copy_from_slice(&msg_len.to_ne_bytes());
        msg[2] = RTM_VERSION;
        msg[3] = RTM_GET;
        msg[12..16].copy_from_slice(&RTA_DST.to_ne_bytes());
        msg[16..20].copy_from_slice(&pid.to_ne_bytes());
        msg[20..24].copy_from_slice(&seq.to_ne_bytes());
        // `sockaddr_in` at offset 92
        msg[92] = 16; // sin_len
        msg[93] = libc::AF_INET as u8; // sin_family
        msg[96..100].copy_from_slice(&dst_v4.octets());

        let sent = unsafe {
            libc::write(fd, msg.as_ptr() as *const libc::c_void, msg.len())
        };
        if sent != msg.len() as isize {
            return None;
        }

        let mut reply = [0u8; 2048];
        for _ in 0..8 {
            let n = unsafe {
                libc::read(fd, reply.as_mut_ptr() as *mut libc::c_void, reply.len())
            };
            if n < 24 {
                return None;
            }
            let r_type = reply[3];
            let r_pid = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
            let r_seq = i32::from_ne_bytes([reply[20], reply[21], reply[22], reply[23]]);
            if r_type == RTM_GET && r_pid == pid && r_seq == seq {
                let r_errno = i32::from_ne_bytes([reply[24], reply[25], reply[26], reply[27]]);
                if r_errno != 0 {
                    return None;
                }
                let idx = u16::from_ne_bytes([reply[4], reply[5]]) as u32;
                return if idx > 0 { Some(idx) } else { None };
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dst_v4;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_route_output_error_detection_handles_macos_zero_exit_failures() {
        assert!(route_output_has_error(
            "route: writing to routing socket: not in table\n",
            ""
        ));
        assert!(route_output_has_error(
            "route: writing to routing socket: File exists\n",
            "add net 0.0.0.0: gateway 192.168.1.2: File exists\n"
        ));
        assert!(route_output_has_error("route: bad address: invalid\n", ""));
        assert!(!route_output_has_error(
            "",
            "add net 0.0.0.0: gateway 192.168.1.2 scope en1\n"
        ));
        assert!(!route_output_has_error(
            "",
            "change net 128.0.0.0: gateway 192.168.1.2 scope en1\n"
        ));
    }

    #[test]
    fn test_parse_macos_ifscope_routes_counts_duplicates_and_ignores_unscoped() {
        let sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                link#30            UScg                utun4
default            192.168.1.2        UGScg                 en1
0/1                192.168.1.2        UGScIg                en1
default            192.168.1.2        UGScIg                en1
0/1                192.168.1.2        UGScIg                en1
default            192.168.1.2        UGScIg                en1
128.0/1            link#30            USc                 utun4
128.0/1            192.168.1.2        UGScI                 en1
128.0/1            10.0.0.1           UGScI                 en0

Internet6:
default            fe80::1%en1        UGcg                  en1
";
        let routes = parse_macos_ifscope_routes(sample, "en1");
        assert_eq!(
            routes.get("default").map(Vec::as_slice),
            Some(&["192.168.1.2".to_string(), "192.168.1.2".to_string()][..])
        );
        assert_eq!(
            routes.get("0.0.0.0/1").map(Vec::as_slice),
            Some(&["192.168.1.2".to_string(), "192.168.1.2".to_string()][..])
        );
        assert_eq!(
            routes.get("128.0.0.0/1").map(Vec::as_slice),
            Some(&["192.168.1.2".to_string()][..])
        );
        assert!(macos_ifscope_gateway_matches("192.168.1.2", Some("192.168.1.2")));
        assert!(!macos_ifscope_gateway_matches("10.0.0.1", Some("192.168.1.2")));
        assert!(macos_ifscope_gateway_matches("link#14", None));
        assert!(!macos_ifscope_gateway_matches("192.168.1.2", None));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_pf_route_rtm_get_lookup() {
        // Pure read-only kernel routing query (does not touch any interface or active TUN)
        let lo_idx = lookup_macos_route_if_index(Ipv4Addr::LOCALHOST).expect("route to 127.0.0.1");
        assert!(lo_idx > 0);
        assert!(is_loopback_if_index(lo_idx));

        // Verify real macOS `/sbin/route` zero-exit `not in table` error is caught by `route_cmd_succeeded`
        let out = Command::new("route")
            .args(["-n", "get", "-ifscope", "lo0", "198.51.100.1"])
            .output()
            .expect("invoke macOS route get");
        assert!(!route_cmd_succeeded(&out));
    }
}
