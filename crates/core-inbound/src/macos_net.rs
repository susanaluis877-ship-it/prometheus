use anyhow::{anyhow, bail, Context, Result};
use core_outbound::dialer::{
    detect_macos_default_interface, ensure_macos_ifscope_routes, PhysicalInterface,
};
use ipnet::Ipv4Net;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use tracing::{info, warn};

const BYPASS_DOMAINS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.local",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
];

#[derive(Debug, Clone)]
struct SavedDnsState {
    service: String,
    servers: Vec<String>,
}

#[derive(Debug, Clone)]
struct ActiveTunRouteState {
    tun_if_name: String,
    fake_ip_cidr: String,
    fake_dns_ip: String,
    phys_if_name: Option<String>,
    phys_gateway: Option<Ipv4Addr>,
    added_bypass_ips: HashSet<Ipv4Addr>,
}

pub struct MacosNetManager {
    active_proxy_service: Mutex<Option<String>>,
    saved_dns: Mutex<Option<SavedDnsState>>,
    tun_routes: Mutex<Option<ActiveTunRouteState>>,
}

impl MacosNetManager {
    pub fn new() -> Self {
        Self {
            active_proxy_service: Mutex::new(None),
            saved_dns: Mutex::new(None),
            tun_routes: Mutex::new(None),
        }
    }

    pub fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    /// Crash-recovery guard: if a previous run crashed (`kill -9`) leaving macOS DNS pointed
    /// at our Fake-IP DNS server (`198.18.0.2`), automatically restore DHCP DNS (`Empty`).
    pub fn recover_stale_dns(&self, fake_dns_ip: &str) {
        if let Ok((service, _)) = detect_active_network_service() {
            if let Ok(current) = get_current_dns_servers(&service) {
                if current.len() == 1 && current[0] == fake_dns_ip {
                    warn!(
                        "检测到上次异常退出的残留 DNS ({})，正在恢复 '{}' 为自动获取...",
                        fake_dns_ip, service
                    );
                    let _ = run_cmd("networksetup", &["-setdnsservers", &service, "Empty"]);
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

        // 1. Update SystemConfiguration DNS FIRST so `configd` finishes touching `<service>`
        //    before we attach `-ifscope` and split-tunnel kernel routes!
        run_cmd("networksetup", &["-setdnsservers", &service, fake_dns_ip])?;

        // 2. Ensure `RTF_IFSCOPE` (`-ifscope`) routes exist on the physical interface (`default`,
        //    `0.0.0.0/1`, `128.0.0.0/1`) so `ProtectedDialer` sockets bound with `IP_BOUND_IF`
        //    never fail with `Errno 51: Network is unreachable` when `/1` TUN routes are active.
        ensure_macos_ifscope_routes(&phys_name, phys_gw_v4.map(IpAddr::V4));

        // 3. Install explicit `/32` direct gateway host bypass routes for configured IPv4 proxy
        //    nodes & bootstrap DNS servers so upstream proxy traffic can never loop into `utun`.
        let fake_net: Option<Ipv4Net> = fake_ip_cidr.parse().ok();
        let mut added_bypass_ips = HashSet::new();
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
            "TUN 路由与 Fake-IP DNS ({}) 已就绪: TUN={}, 物理出口={} (网关={:?}, 节点直连旁路={} 条, 网络服务='{}')",
            fake_dns_ip,
            tun_if_name,
            phys_name,
            phys_gw_v4,
            added_bypass_ips.len(),
            service
        );

        *self.tun_routes.lock() = Some(ActiveTunRouteState {
            tun_if_name: tun_if_name.to_string(),
            fake_ip_cidr: fake_ip_cidr.to_string(),
            fake_dns_ip: fake_dns_ip.to_string(),
            phys_if_name: Some(phys_name),
            phys_gateway: phys_gw_v4,
            added_bypass_ips,
        });

        Ok(())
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

fn run_cmd(bin: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("执行命令失败: {} {:?}", bin, args))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "命令 `{} {}` 退出码 {:?}: {}",
            bin,
            args.join(" "),
            output.status.code(),
            stderr.trim()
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
            Ipv4Addr::new(23, 246, 152, 41),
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
}
