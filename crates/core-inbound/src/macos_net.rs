use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use std::ffi::CStr;
use std::net::Ipv4Addr;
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

pub struct MacosNetManager {
    active_proxy_service: Mutex<Option<String>>,
    saved_dns: Mutex<Option<SavedDnsState>>,
}

impl MacosNetManager {
    pub fn new() -> Self {
        Self {
            active_proxy_service: Mutex::new(None),
            saved_dns: Mutex::new(None),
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
    ) -> Result<()> {
        if !Self::is_root() {
            bail!("配置 macOS TUN 路由表需要 root 管理员权限");
        }

        let (service, _) = detect_active_network_service()?;
        let prev_servers = get_current_dns_servers(&service).unwrap_or_default();
        *self.saved_dns.lock() = Some(SavedDnsState {
            service: service.clone(),
            servers: prev_servers,
        });

        // Attach split routes (`0.0.0.0/1` & `128.0.0.0/1` override `0.0.0.0/0` via LPM
        // without deleting the original default route on `en0`, and keep local LAN /24 intact!)
        for cidr in ["0.0.0.0/1", "128.0.0.0/1", fake_ip_cidr] {
            let _ = run_cmd("route", &["-n", "add", "-net", cidr, "-interface", tun_if_name]);
        }

        run_cmd("networksetup", &["-setdnsservers", &service, fake_dns_ip])?;
        flush_macos_dns_cache();
        info!(
            "TUN 路由与 Fake-IP DNS ({}) 已挂载到接口 {} (网络服务: '{}')",
            fake_dns_ip, tun_if_name, service
        );
        Ok(())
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
    let route_out = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .context("执行 route -n get default 失败")?;
    let route_str = String::from_utf8_lossy(&route_out.stdout);
    let device = route_str
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(|s| s.trim().to_string())
        .filter(|d| !d.starts_with("utun"))
        .unwrap_or_else(|| "en0".to_string());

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
