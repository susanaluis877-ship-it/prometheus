use anyhow::{anyhow, bail, Context, Result};
use core_outbound::dialer::{
    detect_macos_default_interface, ensure_macos_ifscope_routes, route_output_has_error,
    PhysicalInterface,
};
use ipnet::Ipv4Net;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use tracing::{info, warn};

/// Real host/DHCP/VPN DNS servers & search domains discovered from macOS `ipconfig`, `scutil --dns`,
/// and pre-TUN `saved_dns` (strictly excluding Prometheus Fake-IP `198.18.0.0/15` & loopback).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemDnsDiscovery {
    pub servers: Vec<SocketAddr>,
    pub search_domains: Vec<String>,
    pub scoped_domain_servers: Vec<(String, Vec<SocketAddr>)>,
}

const BYPASS_DOMAINS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.local",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
];

/// Standard RFC1918 LAN prefixes bypassed around the macOS TUN `/1` catch-all routes via the
/// physical gateway (`route -n add -net <cidr> <gw>`, never `route change`).
///
/// - Prevents macOS background LAN/BLE-AirPlay probes (e.g. `AirPlayXPCHelper` probing cached
///   `192.168.x.x:7000` peers from other Wi-Fi networks) from entering `utun` and polluting
///   Activity logs with 10s timeouts.
/// - Keeps local LAN devices directly on the kernel stack with zero TUN overhead, while more
///   specific local `/24`, VM `bridge100`, or corporate VPN routes always win via longest-prefix
///   match and are never overwritten.
/// - Intentionally omits `10.0.0.0/8` so corporate split-tunnel VPNs dynamically attaching `10/8`
///   never collide with our LAN bypass.
const TUN_LAN_BYPASS_CIDRS: &[&str] = &["192.168.0.0/16", "172.16.0.0/12"];

#[derive(Debug, Clone)]
struct SavedDnsState {
    service: String,
    servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreviousIpv6Mode {
    Automatic,
    LinkLocal,
    Manual {
        address: String,
        prefix_len: String,
        router: String,
    },
    Off,
}

#[derive(Debug, Clone)]
struct SavedIpv6Entry {
    service: String,
    mode: PreviousIpv6Mode,
}

#[derive(Debug, Clone)]
struct ActiveTunRouteState {
    tun_if_name: String,
    fake_ip_cidr: String,
    fake_dns_ip: String,
    phys_if_name: Option<String>,
    phys_gateway: Option<Ipv4Addr>,
    added_bypass_ips: HashSet<Ipv4Addr>,
    added_bypass_nets: Vec<String>,
}

pub struct MacosNetManager {
    active_proxy_service: Mutex<Option<String>>,
    saved_dns: Mutex<Option<SavedDnsState>>,
    saved_ipv6: Mutex<Vec<SavedIpv6Entry>>,
    tun_routes: Mutex<Option<ActiveTunRouteState>>,
}

impl MacosNetManager {
    pub fn new() -> Self {
        Self {
            active_proxy_service: Mutex::new(None),
            saved_dns: Mutex::new(None),
            saved_ipv6: Mutex::new(Vec::new()),
            tun_routes: Mutex::new(None),
        }
    }

    pub fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    /// Crash-recovery guard: if a previous run crashed (`kill -9`) leaving macOS DNS pointed
    /// at our Fake-IP DNS server (`198.18.0.2`), automatically restore DHCP DNS (`Empty`) and IPv6.
    pub fn recover_stale_dns(&self, fake_dns_ip: &str) {
        if let Ok((service, _)) = detect_active_network_service() {
            if let Ok(current) = get_current_dns_servers(&service) {
                if current.len() == 1 && current[0] == fake_dns_ip {
                    warn!(
                        "检测到上次异常退出的残留 DNS ({})，正在恢复 '{}' 的 DNS 与 IPv6 为自动获取...",
                        fake_dns_ip, service
                    );
                    let _ = run_cmd("networksetup", &["-setdnsservers", &service, "Empty"]);
                    let _ = run_cmd("networksetup", &["-setv6automatic", &service]);
                    flush_macos_dns_cache();
                }
            }
        }
    }

    pub fn enable_system_proxy(&self, host: &str, port: u16) -> Result<String> {
        let (service, _) = detect_active_network_service()?;
        let port_str = port.to_string();

        run_cmd("networksetup", &["-setwebproxy", &service, host, &port_str])?;
        run_cmd("networksetup", &["-setwebproxystate", &service, "on"])?;

        run_cmd(
            "networksetup",
            &["-setsecurewebproxy", &service, host, &port_str],
        )?;
        run_cmd("networksetup", &["-setsecurewebproxystate", &service, "on"])?;

        run_cmd(
            "networksetup",
            &["-setsocksfirewallproxy", &service, host, &port_str],
        )?;
        run_cmd(
            "networksetup",
            &["-setsocksfirewallproxystate", &service, "on"],
        )?;

        let mut bypass_args = vec!["-setproxybypassdomains", service.as_str()];
        bypass_args.extend_from_slice(BYPASS_DOMAINS);
        let _ = run_cmd("networksetup", &bypass_args);

        *self.active_proxy_service.lock() = Some(service.clone());
        info!(
            "已启用 macOS 系统代理 (服务: '{}', 地址: {}:{})",
            service, host, port
        );
        Ok(service)
    }

    pub fn disable_system_proxy(&self) -> Result<()> {
        let service = self
            .active_proxy_service
            .lock()
            .take()
            .or_else(|| detect_active_network_service().ok().map(|(s, _)| s));

        if let Some(svc) = service {
            let _ = run_cmd("networksetup", &["-setwebproxystate", &svc, "off"]);
            let _ = run_cmd("networksetup", &["-setsecurewebproxystate", &svc, "off"]);
            let _ = run_cmd("networksetup", &["-setsocksfirewallproxystate", &svc, "off"]);
            info!("已关闭 macOS 系统代理 (服务: '{}')", svc);
        }
        Ok(())
    }

    pub fn setup_tun_routes_and_dns(
        &self,
        tun_if_name: &str,
        fake_ip_cidr: &str,
        fake_dns_ip: &str,
        phys_if: Option<&PhysicalInterface>,
        bypass_ips: &[Ipv4Addr],
    ) -> Result<()> {
        if !Self::is_root() {
            bail!("配置 macOS TUN 路由表需要 root 管理员权限");
        }

        let resolved_phys = phys_if.cloned().or_else(detect_macos_default_interface);
        let preferred_dev = resolved_phys.as_ref().map(|p| p.name.as_str());
        let (service, device) = detect_active_network_service_for_device(preferred_dev)?;
        let phys_name = resolved_phys
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or(device);
        let phys_gw_v4 = resolved_phys
            .as_ref()
            .and_then(|p| p.gateway)
            .and_then(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .or_else(|| detect_service_router_ipv4(&service));

        let prev_servers = get_current_dns_servers(&service).unwrap_or_default();
        *self.saved_dns.lock() = Some(SavedDnsState {
            service: service.clone(),
            servers: prev_servers,
        });

        // 1. Disable IPv6 on active network service(s) & update SystemConfiguration DNS FIRST
        //    so `configd` finishes all service reconfigurations before we attach kernel routes,
        //    preventing native ISP IPv6 from bypassing the IPv4 Fake-IP TUN stack!
        let disabled_v6 = disable_ipv6_for_tun(&service);
        let disabled_v6_count = disabled_v6.len();
        *self.saved_ipv6.lock() = disabled_v6;

        run_cmd("networksetup", &["-setdnsservers", &service, fake_dns_ip])?;

        // 2. Ensure `RTF_IFSCOPE` (`-ifscope`) routes exist on the physical interface (`default`,
        //    `0.0.0.0/1`, `128.0.0.0/1`) so `ProtectedDialer` sockets bound with `IP_BOUND_IF`
        //    never fail with `Errno 51: Network is unreachable` when `/1` TUN routes are active.
        ensure_macos_ifscope_routes(&phys_name, phys_gw_v4.map(IpAddr::V4));

        // 3. Install explicit `/32` direct gateway host bypass routes for configured IPv4 proxy
        //    nodes & bootstrap DNS servers, plus RFC1918 LAN bypass prefixes (`192.168.0.0/16`,
        //    `172.16.0.0/12`) so upstream proxy traffic can never loop and macOS LAN/AirPlay
        //    probes bypass `utun` without overwriting any existing VPN/VM routes.
        let fake_net: Option<Ipv4Net> = fake_ip_cidr.parse().ok();
        let mut added_bypass_ips = HashSet::new();
        let mut added_bypass_nets = Vec::new();
        if let Some(gw_v4) = phys_gw_v4 {
            let gw_str = gw_v4.to_string();
            for &ip in bypass_ips {
                if is_eligible_public_bypass_ipv4(ip, fake_net) {
                    let ip_str = ip.to_string();
                    if run_cmd("route", &["-n", "add", "-host", &ip_str, &gw_str]).is_ok() {
                        added_bypass_ips.insert(ip);
                    }
                }
            }
            for &cidr in TUN_LAN_BYPASS_CIDRS {
                if is_eligible_lan_bypass_cidr(cidr, fake_net) {
                    // Strictly `add` (never `change`) so existing VPN / VM routes are untouched.
                    if run_cmd("route", &["-n", "add", "-net", cidr, &gw_str]).is_ok() {
                        added_bypass_nets.push(cidr.to_string());
                    }
                }
            }
        }

        // 4. Attach unscoped TUN split routes (`0.0.0.0/1`, `128.0.0.0/1`, Fake-IP CIDR & DNS host)
        for cidr in ["0.0.0.0/1", "128.0.0.0/1", fake_ip_cidr] {
            if run_cmd("route", &["-n", "add", "-net", cidr, "-interface", tun_if_name]).is_err() {
                if let Err(e) =
                    run_cmd("route", &["-n", "change", "-net", cidr, "-interface", tun_if_name])
                {
                    warn!("挂载 TUN 网段路由 {} -> {} 失败: {:#}", cidr, tun_if_name, e);
                }
            }
        }
        if run_cmd(
            "route",
            &["-n", "add", "-host", fake_dns_ip, "-interface", tun_if_name],
        )
        .is_err()
        {
            let _ = run_cmd(
                "route",
                &[
                    "-n",
                    "change",
                    "-host",
                    fake_dns_ip,
                    "-interface",
                    tun_if_name,
                ],
            );
        }

        // Re-verify `-ifscope` routes once more after all route mutations complete
        ensure_macos_ifscope_routes(&phys_name, phys_gw_v4.map(IpAddr::V4));
        flush_macos_dns_cache();

        info!(
            "TUN 路由与 Fake-IP DNS ({}) 已就绪: TUN={}, 物理出口={} (网关={:?}, 节点直连旁路={} 条, 局域网旁路={} 条, 已关闭 IPv6 服务={} 个, 主服务='{}')",
            fake_dns_ip,
            tun_if_name,
            phys_name,
            phys_gw_v4,
            added_bypass_ips.len(),
            added_bypass_nets.len(),
            disabled_v6_count,
            service
        );

        *self.tun_routes.lock() = Some(ActiveTunRouteState {
            tun_if_name: tun_if_name.to_string(),
            fake_ip_cidr: fake_ip_cidr.to_string(),
            fake_dns_ip: fake_dns_ip.to_string(),
            phys_if_name: Some(phys_name),
            phys_gateway: phys_gw_v4,
            added_bypass_ips,
            added_bypass_nets,
        });

        Ok(())
    }

    /// Rebinds active TUN direct bypass routes (host `/32` bypasses, RFC1918 LAN bypasses, and
    /// `-ifscope` routes) whenever the host roams to a different Wi-Fi / gateway while TUN stays on.
    pub fn rebind_tun_gateway_if_changed(&self, phys_if: Option<&PhysicalInterface>) {
        if !Self::is_root() {
            return;
        }
        let mut guard = self.tun_routes.lock();
        let Some(ref mut state) = *guard else {
            return;
        };
        let resolved_phys = phys_if.cloned().or_else(detect_macos_default_interface);
        let new_if_name = resolved_phys.as_ref().map(|p| p.name.clone());
        let new_gw_v4 = resolved_phys
            .as_ref()
            .and_then(|p| p.gateway)
            .and_then(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            });
        let Some(new_gw) = new_gw_v4 else {
            return;
        };
        if state.phys_gateway == Some(new_gw) && state.phys_if_name == new_if_name {
            return;
        }

        if let Some(old_gw) = state.phys_gateway {
            let old_gw_str = old_gw.to_string();
            for ip in &state.added_bypass_ips {
                let ip_str = ip.to_string();
                let _ = run_cmd("route", &["-n", "delete", "-host", &ip_str, &old_gw_str]);
            }
            for cidr in &state.added_bypass_nets {
                let _ = run_cmd("route", &["-n", "delete", "-net", cidr, &old_gw_str]);
            }
            if let Some(ref old_if) = state.phys_if_name {
                for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                    let _ = run_cmd(
                        "route",
                        &["-n", "delete", "-net", "-ifscope", old_if, split, &old_gw_str],
                    );
                }
            }
        }

        let fake_net: Option<Ipv4Net> = state.fake_ip_cidr.parse().ok();
        let new_gw_str = new_gw.to_string();
        let prev_ips: Vec<Ipv4Addr> = state.added_bypass_ips.drain().collect();
        for ip in prev_ips {
            if is_eligible_public_bypass_ipv4(ip, fake_net) {
                let ip_str = ip.to_string();
                if run_cmd("route", &["-n", "add", "-host", &ip_str, &new_gw_str]).is_ok() {
                    state.added_bypass_ips.insert(ip);
                }
            }
        }
        state.added_bypass_nets.clear();
        for &cidr in TUN_LAN_BYPASS_CIDRS {
            if is_eligible_lan_bypass_cidr(cidr, fake_net)
                && run_cmd("route", &["-n", "add", "-net", cidr, &new_gw_str]).is_ok()
            {
                state.added_bypass_nets.push(cidr.to_string());
            }
        }

        if let Some(ref if_name) = new_if_name {
            ensure_macos_ifscope_routes(if_name, Some(IpAddr::V4(new_gw)));
        }
        info!(
            "检测到物理网络网关切换 ({:?} -> {}), 已刷新 TUN 旁路路由 (节点={} 条, 局域网={} 条)",
            state.phys_gateway,
            new_gw,
            state.added_bypass_ips.len(),
            state.added_bypass_nets.len()
        );
        state.phys_if_name = new_if_name;
        state.phys_gateway = Some(new_gw);
    }

    /// Synchronizes `/32` direct gateway bypass routes when nodes or subscriptions are added/updated
    /// while TUN mode is already active.
    pub fn sync_tun_bypass_ips(&self, bypass_ips: &[Ipv4Addr]) {
        if !Self::is_root() {
            return;
        }
        let mut guard = self.tun_routes.lock();
        let Some(ref mut state) = *guard else {
            return;
        };
        if let Some(ref phys_name) = state.phys_if_name {
            ensure_macos_ifscope_routes(phys_name, state.phys_gateway.map(IpAddr::V4));
        }
        let Some(gw_v4) = state.phys_gateway else {
            return;
        };
        let fake_net: Option<Ipv4Net> = state.fake_ip_cidr.parse().ok();
        let gw_str = gw_v4.to_string();
        for &ip in bypass_ips {
            if !state.added_bypass_ips.contains(&ip) && is_eligible_public_bypass_ipv4(ip, fake_net)
            {
                let ip_str = ip.to_string();
                if run_cmd("route", &["-n", "add", "-host", &ip_str, &gw_str]).is_ok() {
                    state.added_bypass_ips.insert(ip);
                }
            }
        }
    }

    pub fn teardown_tun_routes_and_dns(&self) {
        if let Some(state) = self.tun_routes.lock().take() {
            let _ = run_cmd(
                "route",
                &[
                    "-n",
                    "delete",
                    "-host",
                    &state.fake_dns_ip,
                    "-interface",
                    &state.tun_if_name,
                ],
            );
            for cidr in ["0.0.0.0/1", "128.0.0.0/1", state.fake_ip_cidr.as_str()] {
                let _ = run_cmd(
                    "route",
                    &["-n", "delete", "-net", cidr, "-interface", &state.tun_if_name],
                );
            }

            if let Some(gw_v4) = state.phys_gateway {
                let gw_str = gw_v4.to_string();
                for ip in &state.added_bypass_ips {
                    let ip_str = ip.to_string();
                    let _ = run_cmd("route", &["-n", "delete", "-host", &ip_str, &gw_str]);
                }
                for cidr in &state.added_bypass_nets {
                    let _ = run_cmd("route", &["-n", "delete", "-net", cidr, &gw_str]);
                }
                if let Some(ref phys_name) = state.phys_if_name {
                    for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                        let _ = run_cmd(
                            "route",
                            &["-n", "delete", "-net", "-ifscope", phys_name, split, &gw_str],
                        );
                    }
                }
            } else if let Some(ref phys_name) = state.phys_if_name {
                for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                    let _ = run_cmd(
                        "route",
                        &[
                            "-n",
                            "delete",
                            "-net",
                            "-ifscope",
                            phys_name,
                            split,
                            "-interface",
                            phys_name,
                        ],
                    );
                }
            }
        }

        self.restore_tun_dns();
        self.restore_tun_ipv6();
    }

    pub fn restore_tun_ipv6(&self) {
        let entries: Vec<SavedIpv6Entry> = self.saved_ipv6.lock().drain(..).collect();
        for entry in entries {
            let res = match entry.mode {
                PreviousIpv6Mode::Automatic => {
                    run_cmd("networksetup", &["-setv6automatic", &entry.service])
                }
                PreviousIpv6Mode::LinkLocal => {
                    run_cmd("networksetup", &["-setv6LinkLocal", &entry.service])
                }
                PreviousIpv6Mode::Manual {
                    ref address,
                    ref prefix_len,
                    ref router,
                } => run_cmd(
                    "networksetup",
                    &[
                        "-setv6manual",
                        &entry.service,
                        address,
                        prefix_len,
                        router,
                    ],
                ),
                PreviousIpv6Mode::Off => Ok(()),
            };
            if let Err(e) = res {
                warn!("恢复网络服务 '{}' 的 IPv6 配置失败: {:#}", entry.service, e);
            } else {
                info!(
                    "已恢复 macOS 网络服务 '{}' 的原始 IPv6 模式 ({:?})",
                    entry.service, entry.mode
                );
            }
        }
    }

    /// Read-only discovery of the host's real non-Fake-IP DNS servers (pre-TUN manual DNS,
    /// active physical interface DHCP `domain_name_server` / `domain_name`, and non-mDNS
    /// `scutil --dns` resolvers including corporate VPN split-DNS).
    pub fn discover_system_dns(
        &self,
        phys_if: Option<&str>,
        fake_net: Option<Ipv4Net>,
    ) -> SystemDnsDiscovery {
        let mut out = SystemDnsDiscovery::default();
        let mut seen_servers: HashSet<SocketAddr> = HashSet::new();
        let mut seen_domains: HashSet<String> = HashSet::new();

        let push_server = |sa: SocketAddr, list: &mut Vec<SocketAddr>, seen: &mut HashSet<SocketAddr>| {
            if is_usable_system_dns_ip(sa.ip(), fake_net) && seen.insert(sa) {
                list.push(sa);
            }
        };
        let push_domain = |raw: &str, list: &mut Vec<String>, seen: &mut HashSet<String>| {
            let norm = raw
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !norm.is_empty() && norm != "local" && seen.insert(norm.clone()) {
                list.push(norm);
            }
        };

        // 1. Pre-TUN saved manual DNS servers (if user had explicit DNS set before TUN took over)
        if let Some(ref saved) = *self.saved_dns.lock() {
            for s in &saved.servers {
                if let Ok(ip) = s.trim().parse::<IpAddr>() {
                    push_server(SocketAddr::new(ip, 53), &mut out.servers, &mut seen_servers);
                }
            }
        }

        // 2. Active physical interface DHCP packet (`ipconfig getpacket <en0>`):
        //    Preserves corporate DHCP DNS and `domain_name` search suffix
        //    EVEN WHILE Prometheus TUN has replaced SystemConfiguration DNS with `198.18.0.2`!
        let mut candidate_ifaces = Vec::new();
        if let Some(p) = phys_if.map(str::trim).filter(|s| !s.is_empty()) {
            candidate_ifaces.push(p.to_string());
        } else if let Some(p) = detect_macos_default_interface() {
            candidate_ifaces.push(p.name);
        }
        if !candidate_ifaces.iter().any(|i| i == "en0") {
            candidate_ifaces.push("en0".to_string());
        }
        for iface in &candidate_ifaces {
            if let Ok(cmd_out) = Command::new("ipconfig").args(["getpacket", iface]).output() {
                if cmd_out.status.success() {
                    let txt = String::from_utf8_lossy(&cmd_out.stdout);
                    let (dhcp_servers, dhcp_domains) = parse_ipconfig_dhcp_packet(&txt, fake_net);
                    let had_any = !dhcp_servers.is_empty() || !dhcp_domains.is_empty();
                    for sa in dhcp_servers {
                        push_server(sa, &mut out.servers, &mut seen_servers);
                    }
                    for d in dhcp_domains {
                        push_domain(&d, &mut out.search_domains, &mut seen_domains);
                    }
                    if had_any {
                        break;
                    }
                }
            }
        }

        // 3. `scutil --dns` (captures corporate VPN domain-scoped split-DNS & search domains)
        if let Ok(cmd_out) = Command::new("scutil").arg("--dns").output() {
            if cmd_out.status.success() {
                let txt = String::from_utf8_lossy(&cmd_out.stdout);
                let parsed = parse_scutil_dns_output(&txt, fake_net);
                for sa in parsed.servers {
                    push_server(sa, &mut out.servers, &mut seen_servers);
                }
                for d in parsed.search_domains {
                    push_domain(&d, &mut out.search_domains, &mut seen_domains);
                }
                for (dom, srvs) in parsed.scoped_domain_servers {
                    if !srvs.is_empty() {
                        push_domain(&dom, &mut out.search_domains, &mut seen_domains);
                        if !out.scoped_domain_servers.iter().any(|(d, _)| d == &dom) {
                            out.scoped_domain_servers.push((dom, srvs));
                        }
                    }
                }
            }
        }

        out
    }

    pub fn restore_tun_dns(&self) {
        if let Some(saved) = self.saved_dns.lock().take() {
            if saved.servers.is_empty() {
                let _ = run_cmd("networksetup", &["-setdnsservers", &saved.service, "Empty"]);
            } else {
                let mut args = vec!["-setdnsservers", saved.service.as_str()];
                let refs: Vec<&str> = saved.servers.iter().map(|s| s.as_str()).collect();
                args.extend_from_slice(&refs);
                let _ = run_cmd("networksetup", &args);
            }
            flush_macos_dns_cache();
            info!("已恢复 macOS 网络服务 '{}' 的原始 DNS 配置", saved.service);
        }
    }
}

impl Default for MacosNetManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Detects the active LAN IPv4 address via POSIX `getifaddrs` with zero subprocesses.
/// Prefers `preferred_iface` (e.g. `en0`), then falls back to `en*` and other active non-virtual interfaces.
pub fn detect_lan_ipv4(preferred_iface: Option<&str>) -> Option<Ipv4Addr> {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return None;
    }

    let mut preferred_match: Option<Ipv4Addr> = None;
    let mut en_match: Option<Ipv4Addr> = None;
    let mut fallback_match: Option<Ipv4Addr> = None;

    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
            continue;
        }
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let sa_family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        if sa_family != libc::AF_INET {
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
            || name.starts_with("anpi")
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
        } else if fallback_match.is_none() {
            fallback_match = Some(ip);
        }
    }

    unsafe {
        libc::freeifaddrs(addrs);
    }

    preferred_match.or(en_match).or(fallback_match)
}

/// Maps the active default-route interface (e.g. `en0`) to its macOS Network Service name (e.g. `"Wi-Fi"`).
pub fn detect_active_network_service() -> Result<(String, String)> {
    detect_active_network_service_for_device(None)
}

pub fn detect_active_network_service_for_device(
    preferred_device: Option<&str>,
) -> Result<(String, String)> {
    let device = if let Some(dev) = preferred_device.filter(|d| !d.trim().is_empty() && !d.starts_with("utun")) {
        dev.trim().to_string()
    } else if let Some(phys) = detect_macos_default_interface() {
        phys.name
    } else {
        let route_out = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .context("执行 route -n get default 失败")?;
        let route_str = String::from_utf8_lossy(&route_out.stdout);
        route_str
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface:"))
            .map(|s| s.trim().to_string())
            .filter(|d| !d.starts_with("utun"))
            .unwrap_or_else(|| "en0".to_string())
    };

    let ns_out = Command::new("networksetup")
        .arg("-listnetworkserviceorder")
        .output()
        .context("执行 networksetup -listnetworkserviceorder 失败")?;
    let ns_str = String::from_utf8_lossy(&ns_out.stdout);

    // Format of `-listnetworkserviceorder`:
    // (1) Wi-Fi
    // (Hardware Port: Wi-Fi, Device: en0)
    let mut last_service: Option<String> = None;
    for line in ns_str.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('(') && !trimmed.starts_with("(Hardware Port:") {
            if let Some((_, rest)) = trimmed.split_once(')') {
                let svc = rest.trim().trim_start_matches('*').trim();
                if !svc.is_empty() {
                    last_service = Some(svc.to_string());
                }
            }
        } else if trimmed.starts_with("(Hardware Port:") {
            let needle = format!("Device: {})", device);
            let needle_comma = format!("Device: {},", device);
            if trimmed.contains(&needle) || trimmed.contains(&needle_comma) {
                if let Some(svc) = last_service {
                    return Ok((svc, device));
                }
            }
        }
    }

    // Fallback to "Wi-Fi" if present
    Ok(("Wi-Fi".to_string(), device))
}

fn detect_service_router_ipv4(service: &str) -> Option<Ipv4Addr> {
    let out = Command::new("networksetup")
        .args(["-getinfo", service])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Router:") {
            if let Ok(v4) = rest.trim().parse::<Ipv4Addr>() {
                if !v4.is_unspecified() && !v4.is_loopback() {
                    return Some(v4);
                }
            }
        }
    }
    None
}

fn parse_networksetup_ipv6_mode(info_text: &str) -> (PreviousIpv6Mode, bool) {
    let mut mode_label: Option<String> = None;
    let mut v6_addr: Option<String> = None;
    let mut v6_prefix: Option<String> = None;
    let mut v6_router: Option<String> = None;

    for line in info_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("IPv6:") {
            mode_label = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("IPv6 IP address:") {
            let v = rest.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                v6_addr = Some(v.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("IPv6 Prefix Length:") {
            let v = rest.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                v6_prefix = Some(v.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("IPv6 Router:") {
            let v = rest.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                v6_router = Some(v.to_string());
            }
        }
    }

    let has_active_v6 = v6_addr.is_some() || v6_router.is_some();
    let mode = match mode_label.as_deref().map(|s| s.to_ascii_lowercase()) {
        Some(ref s) if s == "off" => PreviousIpv6Mode::Off,
        Some(ref s) if s.contains("link") => PreviousIpv6Mode::LinkLocal,
        Some(ref s) if s.contains("manual") => {
            if let (Some(address), Some(prefix_len), Some(router)) = (v6_addr, v6_prefix, v6_router)
            {
                PreviousIpv6Mode::Manual {
                    address,
                    prefix_len,
                    router,
                }
            } else {
                PreviousIpv6Mode::Automatic
            }
        }
        None => {
            if let (Some(address), Some(prefix_len), Some(router)) = (v6_addr, v6_prefix, v6_router)
            {
                PreviousIpv6Mode::Manual {
                    address,
                    prefix_len,
                    router,
                }
            } else {
                PreviousIpv6Mode::Automatic
            }
        }
        _ => PreviousIpv6Mode::Automatic,
    };

    (mode, has_active_v6)
}

/// Disables IPv6 on `primary_service` (and any secondary enabled service that currently holds an
/// active IPv6 address/router) and returns their previous modes so `restore_tun_ipv6` restores
/// only the services Prometheus actually modified.
fn disable_ipv6_for_tun(primary_service: &str) -> Vec<SavedIpv6Entry> {
    let mut candidate_services = vec![primary_service.to_string()];
    if let Ok(out) = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty()
                || s.starts_with('*')
                || s.starts_with("An asterisk")
                || s == primary_service
            {
                continue;
            }
            candidate_services.push(s.to_string());
        }
    }

    let mut saved = Vec::new();
    for svc in candidate_services {
        let Ok(info_out) = Command::new("networksetup")
            .args(["-getinfo", &svc])
            .output()
        else {
            continue;
        };
        if !info_out.status.success() {
            continue;
        }
        let info_txt = String::from_utf8_lossy(&info_out.stdout);
        let (prev_mode, has_active_v6) = parse_networksetup_ipv6_mode(&info_txt);
        if prev_mode == PreviousIpv6Mode::Off {
            continue;
        }
        if svc != primary_service && !has_active_v6 {
            continue;
        }
        match run_cmd("networksetup", &["-setv6off", &svc]) {
            Ok(()) => {
                info!("TUN 模式已临时关闭网络服务 '{}' 的 IPv6 (原模式: {:?})", svc, prev_mode);
                saved.push(SavedIpv6Entry {
                    service: svc,
                    mode: prev_mode,
                });
            }
            Err(e) => {
                warn!("关闭网络服务 '{}' 的 IPv6 失败: {:#}", svc, e);
            }
        }
    }
    saved
}

fn is_eligible_public_bypass_ipv4(ip: Ipv4Addr, fake_net: Option<Ipv4Net>) -> bool {
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
    {
        return false;
    }
    if let Some(net) = fake_net {
        if net.contains(&ip) {
            return false;
        }
    }
    true
}

fn is_eligible_lan_bypass_cidr(cidr: &str, fake_net: Option<Ipv4Net>) -> bool {
    let Ok(net) = cidr.parse::<Ipv4Net>() else {
        return false;
    };
    if let Some(fnet) = fake_net {
        if net.contains(&fnet.network()) || fnet.contains(&net.network()) {
            return false;
        }
    }
    true
}

fn get_current_dns_servers(service: &str) -> Result<Vec<String>> {
    let out = Command::new("networksetup")
        .args(["-getdnsservers", service])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("There aren't any DNS Servers") {
        return Ok(Vec::new());
    }
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

fn flush_macos_dns_cache() {
    let _ = Command::new("dscacheutil").arg("-flushcache").output();
    let _ = Command::new("killall")
        .args(["-HUP", "mDNSResponder"])
        .output();
}

fn is_usable_system_dns_ip(ip: IpAddr, fake_net: Option<Ipv4Net>) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_link_local()
            {
                return false;
            }
            if let Some(net) = fake_net {
                if net.contains(&v4) {
                    return false;
                }
            }
            true
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

fn parse_ipconfig_dhcp_packet(
    text: &str,
    fake_net: Option<Ipv4Net>,
) -> (Vec<SocketAddr>, Vec<String>) {
    let mut servers = Vec::new();
    let mut domains = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("domain_name_server") {
            if let Some((_, val)) = rest.split_once(':') {
                let inner = val.trim().trim_matches(|c| c == '{' || c == '}');
                for token in inner.split(',') {
                    if let Ok(ip) = token.trim().parse::<IpAddr>() {
                        if is_usable_system_dns_ip(ip, fake_net) {
                            let sa = SocketAddr::new(ip, 53);
                            if !servers.contains(&sa) {
                                servers.push(sa);
                            }
                        }
                    }
                }
            }
        } else if trimmed.starts_with("domain_name ")
            || trimmed.starts_with("domain_name(")
            || trimmed.starts_with("domain_search")
        {
            if let Some((_, val)) = trimmed.split_once(':') {
                let inner = val.trim().trim_matches(|c| c == '{' || c == '}');
                for token in inner.split(',') {
                    let dom = token
                        .trim()
                        .trim_matches('"')
                        .trim_start_matches('.')
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if !dom.is_empty() && !domains.contains(&dom) {
                        domains.push(dom);
                    }
                }
            }
        }
    }
    (servers, domains)
}

fn parse_scutil_dns_output(text: &str, fake_net: Option<Ipv4Net>) -> SystemDnsDiscovery {
    let mut out = SystemDnsDiscovery::default();
    let mut seen_servers: HashSet<SocketAddr> = HashSet::new();
    let mut seen_domains: HashSet<String> = HashSet::new();

    let flush_block = |is_mdns: bool,
                       domain: &mut Option<String>,
                       search: &mut Vec<String>,
                       srvs: &mut Vec<SocketAddr>,
                       out: &mut SystemDnsDiscovery,
                       seen_s: &mut HashSet<SocketAddr>,
                       seen_d: &mut HashSet<String>| {
        if !is_mdns {
            for s in search.drain(..) {
                if !s.is_empty() && s != "local" && seen_d.insert(s.clone()) {
                    out.search_domains.push(s);
                }
            }
            if let Some(dom) = domain.take() {
                if !dom.is_empty()
                    && !dom.ends_with(".arpa")
                    && dom != "local"
                    && !srvs.is_empty()
                {
                    if seen_d.insert(dom.clone()) {
                        out.search_domains.push(dom.clone());
                    }
                    if !out.scoped_domain_servers.iter().any(|(d, _)| d == &dom) {
                        out.scoped_domain_servers.push((dom, srvs.clone()));
                    }
                }
            } else {
                for &sa in srvs.iter() {
                    if seen_s.insert(sa) {
                        out.servers.push(sa);
                    }
                }
            }
        } else {
            domain.take();
            search.clear();
        }
        srvs.clear();
    };

    let mut cur_mdns = false;
    let mut cur_domain: Option<String> = None;
    let mut cur_search: Vec<String> = Vec::new();
    let mut cur_servers: Vec<SocketAddr> = Vec::new();

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("resolver #") || t.starts_with("DNS configuration") {
            flush_block(
                cur_mdns,
                &mut cur_domain,
                &mut cur_search,
                &mut cur_servers,
                &mut out,
                &mut seen_servers,
                &mut seen_domains,
            );
            cur_mdns = false;
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key == "options" && val.to_ascii_lowercase().contains("mdns") {
                cur_mdns = true;
            } else if key == "domain" {
                let d = val
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !d.is_empty() {
                    cur_domain = Some(d);
                }
            } else if key.starts_with("search domain[") {
                let d = val
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !d.is_empty() {
                    cur_search.push(d);
                }
            } else if key.starts_with("nameserver[") {
                // Handle optional `%ifname` scope suffix on link-local IPv6
                let clean_ip = val.split('%').next().unwrap_or(val).trim();
                if let Ok(ip) = clean_ip.parse::<IpAddr>() {
                    if is_usable_system_dns_ip(ip, fake_net) {
                        let sa = SocketAddr::new(ip, 53);
                        if !cur_servers.contains(&sa) {
                            cur_servers.push(sa);
                        }
                    }
                }
            }
        }
    }
    flush_block(
        cur_mdns,
        &mut cur_domain,
        &mut cur_search,
        &mut cur_servers,
        &mut out,
        &mut seen_servers,
        &mut seen_domains,
    );

    out
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("执行命令失败: {} {:?}", bin, args))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let route_err = bin == "route" && route_output_has_error(&stderr, &stdout);
    if !output.status.success() || route_err {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(anyhow!(
            "命令 `{} {}` 退出码 {:?}: {}",
            bin,
            args.join(" "),
            output.status.code(),
            detail
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_bypass_ipv4_filter() {
        let fake_net: Option<Ipv4Net> = Some("198.18.0.0/15".parse().unwrap());
        assert!(is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(203, 0, 113, 41),
            fake_net
        ));
        assert!(is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(223, 5, 5, 5),
            fake_net
        ));
        assert!(!is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(127, 0, 0, 1),
            fake_net
        ));
        assert!(!is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(192, 168, 1, 1),
            fake_net
        ));
        assert!(!is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            fake_net
        ));
        assert!(!is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(198, 18, 0, 2),
            fake_net
        ));
        assert!(!is_eligible_public_bypass_ipv4(
            Ipv4Addr::new(198, 19, 12, 34),
            fake_net
        ));
    }

    #[test]
    fn test_lan_bypass_cidr_eligibility_avoids_fake_ip_overlap() {
        let default_fake: Option<Ipv4Net> = Some("198.18.0.0/15".parse().unwrap());
        assert!(is_eligible_lan_bypass_cidr("192.168.0.0/16", default_fake));
        assert!(is_eligible_lan_bypass_cidr("172.16.0.0/12", default_fake));
        assert!(!is_eligible_lan_bypass_cidr("not-a-cidr", default_fake));

        // If user customized Fake-IP inside 192.168.0.0/16, must NOT bypass 192.168.0.0/16!
        let overlapping_fake: Option<Ipv4Net> = Some("192.168.250.0/24".parse().unwrap());
        assert!(!is_eligible_lan_bypass_cidr(
            "192.168.0.0/16",
            overlapping_fake
        ));
        assert!(is_eligible_lan_bypass_cidr(
            "172.16.0.0/12",
            overlapping_fake
        ));
    }

    #[test]
    fn test_parse_networksetup_ipv6_modes() {
        let auto_txt = "\
DHCP Configuration
IP address: 192.168.1.30
Subnet mask: 255.255.255.0
Router: 192.168.1.1
IPv6: Automatic
IPv6 IP address: 240e:3b0:1234::5
IPv6 Router: fe80::1
";
        assert_eq!(
            parse_networksetup_ipv6_mode(auto_txt),
            (PreviousIpv6Mode::Automatic, true)
        );

        let off_txt = "DHCP Configuration\nIP address: 192.168.1.30\nIPv6: Off\n";
        assert_eq!(
            parse_networksetup_ipv6_mode(off_txt),
            (PreviousIpv6Mode::Off, false)
        );

        let ll_txt = "DHCP Configuration\nIPv6: LinkLocal\nIPv6 IP address: none\n";
        assert_eq!(
            parse_networksetup_ipv6_mode(ll_txt),
            (PreviousIpv6Mode::LinkLocal, false)
        );

        let manual_txt = "\
Manual Configuration
IPv6: Manual
IPv6 IP address: 2001:db8::10
IPv6 Prefix Length: 64
IPv6 Router: 2001:db8::1
";
        assert_eq!(
            parse_networksetup_ipv6_mode(manual_txt),
            (
                PreviousIpv6Mode::Manual {
                    address: "2001:db8::10".to_string(),
                    prefix_len: "64".to_string(),
                    router: "2001:db8::1".to_string(),
                },
                true
            )
        );
    }

    #[test]
    fn test_parse_ipconfig_dhcp_packet_and_scutil_dns() {
        let fake_net: Option<Ipv4Net> = Some("198.18.0.0/15".parse().unwrap());
        let dhcp_sample = "\
yiaddr = 10.10.1.42
router (ip_mult): {10.10.1.1}
domain_name_server (ip_mult): {10.0.0.53, 10.0.0.54, 198.18.0.2}
domain_name (string): corp.example
";
        let (srvs, doms) = parse_ipconfig_dhcp_packet(dhcp_sample, fake_net);
        assert_eq!(
            srvs,
            vec![
                "10.0.0.53:53".parse::<SocketAddr>().unwrap(),
                "10.0.0.54:53".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(doms, vec!["corp.example".to_string()]);

        let scutil_sample = "\
DNS configuration

resolver #1
  search domain[0] : corp.example
  nameserver[0] : 198.18.0.2
  flags    : Request A records

resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 10.0.0.53

resolver #3
  domain   : corp.example.com
  nameserver[0] : 10.10.0.2
  nameserver[1] : 10.10.0.3
";
        let parsed = parse_scutil_dns_output(scutil_sample, fake_net);
        assert!(parsed.servers.is_empty(), "Fake-IP 198.18.0.2 must be filtered out");
        assert!(parsed.search_domains.contains(&"corp.example".to_string()));
        assert!(parsed
            .search_domains
            .contains(&"corp.example.com".to_string()));
        assert_eq!(parsed.scoped_domain_servers.len(), 1);
        assert_eq!(parsed.scoped_domain_servers[0].0, "corp.example.com");
        assert_eq!(
            parsed.scoped_domain_servers[0].1,
            vec![
                "10.10.0.2:53".parse::<SocketAddr>().unwrap(),
                "10.10.0.3:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }
}
