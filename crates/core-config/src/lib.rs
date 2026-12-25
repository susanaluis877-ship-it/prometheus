pub mod clash;
pub mod region;
pub mod uri;

use anyhow::{bail, Context, Result};
use ipnet::Ipv4Net;
#[cfg(not(target_os = "ios"))]
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "ios"))]
use std::time::Duration;
#[cfg(not(target_os = "ios"))]
use tokio::sync::mpsc;
#[cfg(not(target_os = "ios"))]
use tracing::info;
use tracing::warn;
use uuid::Uuid;

/// Reserved target token inside a subscription representing its internal URL-Test fastest node.
pub const SUB_AUTO_FASTEST: &str = "AUTO";

/// Prefix for dynamic country/region group targets inside a subscription (`"REGION:US"`, `"REGION:JP"`, etc.).
pub const SUB_REGION_PREFIX: &str = "REGION:";

/// Reserved unified-pipeline rule token representing the Built-in Rules Group (`builtin_rules`).
/// Participates in the same ordered `rules` pipeline as custom rules so users can drag custom
/// rules above it (to override built-in lists) or below it (to act as fallbacks before `FINAL`).
pub const BUILTIN_RULES_GROUP_TOKEN: &str = "BUILTIN-GROUP";

/// Returns `true` if a raw rule line is the `BUILTIN-GROUP` built-in rules group placeholder.
pub fn is_builtin_group_rule(raw: &str) -> bool {
    raw.trim().eq_ignore_ascii_case(BUILTIN_RULES_GROUP_TOKEN)
}

/// Ensures `rules` contains exactly one canonical `BUILTIN-GROUP` entry positioned before `FINAL`.
/// Legacy configs without `BUILTIN-GROUP` get it inserted at index `0` to preserve existing behavior.
pub fn ensure_builtin_group_in_rules(rules: &mut Vec<String>) -> bool {
    let mut modified = false;
    let mut seen_builtin = false;
    let mut deduped = Vec::with_capacity(rules.len() + 1);
    for r in rules.drain(..) {
        if is_builtin_group_rule(&r) {
            if !seen_builtin {
                if r != BUILTIN_RULES_GROUP_TOKEN {
                    modified = true;
                }
                deduped.push(BUILTIN_RULES_GROUP_TOKEN.to_string());
                seen_builtin = true;
            } else {
                modified = true;
            }
        } else {
            deduped.push(r);
        }
    }

    if !seen_builtin {
        deduped.insert(0, BUILTIN_RULES_GROUP_TOKEN.to_string());
        modified = true;
    }

    // Guarantee `BUILTIN-GROUP` never sits after `FINAL` / `MATCH`
    let final_idx = deduped
        .iter()
        .position(|r| r.trim().starts_with("FINAL,") || r.trim().starts_with("MATCH,"));
    let builtin_idx = deduped.iter().position(|r| is_builtin_group_rule(r));
    if let (Some(f_idx), Some(b_idx)) = (final_idx, builtin_idx) {
        if b_idx > f_idx {
            let item = deduped.remove(b_idx);
            deduped.insert(f_idx, item);
            modified = true;
        }
    }

    *rules = deduped;
    modified
}

/// Extracts the normalized 2-letter uppercase ISO country code if `target` is a `REGION:<CC>` target.
pub fn parse_region_target(target: &str) -> Option<String> {
    let rest = target.trim().strip_prefix(SUB_REGION_PREFIX)?;
    let cc = rest.trim().to_ascii_uppercase();
    if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(cc)
    } else {
        None
    }
}

/// Unified destination address used across Inbound, Router, and Outbound layers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetAddr {
    Ip(IpAddr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn host_str(&self) -> String {
        match self {
            TargetAddr::Ip(ip, _) => ip.to_string(),
            TargetAddr::Domain(d, _) => d.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(_, p) | TargetAddr::Domain(_, p) => *p,
        }
    }

    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        TargetAddr::Ip(addr.ip(), addr.port())
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Ip(IpAddr::V6(ip), port) => write!(f, "[{}]:{}", ip, port),
            TargetAddr::Ip(ip, port) => write!(f, "{}:{}", ip, port),
            TargetAddr::Domain(d, port) => write!(f, "{}:{}", d, port),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SubDefaultMode {
    #[default]
    AutoFastest,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RuleFailoverPolicy {
    #[default]
    Reject,
    SameRegion,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubInternalRule {
    pub id: String,
    pub kind: String,
    pub pattern: String,
    /// Must be `SUB_AUTO_FASTEST` ("AUTO") or a concrete node name inside this subscription.
    /// `DIRECT` and `REJECT` are strictly disallowed inside subscription internal rules!
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_country: Option<String>,
    #[serde(default)]
    pub failover: RuleFailoverPolicy,
    /// Set to `true` when `target` disappeared during a subscription refresh and awaits user action or failover.
    #[serde(default)]
    pub target_offline: bool,
}

impl SubInternalRule {
    pub fn display_expr(&self) -> String {
        format!("{},{},{}", self.kind, self.pattern, self.target)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionUserInfo {
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_unix: Option<u64>,
}

/// First-class encapsulated Subscription Outbound Entity (peer to standalone `OutboundConfig`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_info: Option<SubscriptionUserInfo>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub nameserver_policy: HashMap<String, String>,
    /// Encapsulated private nodes (invisible to top-level routing rules).
    #[serde(default)]
    pub nodes: Vec<OutboundConfig>,
    /// Internal second-stage routing rules (only process traffic routed to this subscription).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub internal_rules: Vec<SubInternalRule>,
    /// Default exit policy for traffic entering this subscription that matches no `internal_rules`.
    #[serde(default)]
    pub default_mode: SubDefaultMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_node: Option<String>,
    #[serde(default = "default_sub_tolerance")]
    pub tolerance_ms: u64,
    /// Optional upstream first-class proxy (`outbounds` or `subscriptions`) used as jump/front relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
}

/// Built-in high-priority routing rules (evaluated strictly BEFORE user custom `rules` in `Rule` mode).
/// Targets are fixed (`DIRECT` or `REJECT`); rules can only be toggled ON/OFF and never deleted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuiltinRulesConfig {
    /// 1. 局域网与私有地址直连 (`PRIVATE-NET -> DIRECT`)
    #[serde(default = "default_true")]
    pub private_direct: bool,
    /// 2. 广告与追踪域名拦截 (`GEOSITE,CATEGORY-ADS -> REJECT`)
    #[serde(default)]
    pub reject_ads: bool,
    /// 3. Apple 大陆 CDN 服务直连 (`GEOSITE,APPLE-CN -> DIRECT`)
    #[serde(default = "default_true")]
    pub apple_cn_direct: bool,
    /// 4. 中国大陆常见域名直连 (`GEOSITE,CN -> DIRECT`)
    #[serde(default = "default_true")]
    pub geosite_cn_direct: bool,
    /// 5. 中国大陆 IP 网段直连 (`GEOIP,CN,no-resolve -> DIRECT`, strict zero-DNS-leak)
    #[serde(default = "default_true")]
    pub geoip_cn_direct: bool,
    /// 6. QUIC (UDP 443) 阻断降级 (`PROTOCOL,QUIC -> REJECT`)
    #[serde(default)]
    pub block_quic: bool,
}

fn default_true() -> bool {
    true
}

impl Default for BuiltinRulesConfig {
    fn default() -> Self {
        Self {
            private_direct: true,
            reject_ads: false,
            apple_cn_direct: true,
            geosite_cn_direct: true,
            geoip_cn_direct: true,
            block_quic: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub inbound: InboundConfig,
    #[serde(default)]
    pub mode: RoutingMode,
    #[serde(default)]
    pub selected_global: Option<String>,
    #[serde(default)]
    pub dns: DnsConfig,
    /// Top-level standalone self-built nodes (First-class citizens).
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    /// Top-level encapsulated subscription entities (First-class citizens, peer to `outbounds`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<SubscriptionConfig>,
    /// High-priority toggleable built-in routing rules (`DIRECT` / `REJECT` only).
    #[serde(default)]
    pub builtin_rules: BuiltinRulesConfig,
    /// Top-level routing rules (can ONLY target `DIRECT`, `REJECT`, `outbounds`, or `subscriptions`).
    #[serde(default = "default_rules")]
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default = "default_bind_address")]
    pub bind_address: String,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub tun: TunConfig,
}

impl InboundConfig {
    /// Returns whether accepting connections from LAN devices is effectively enabled.
    pub fn lan_enabled(&self) -> bool {
        self.allow_lan || !is_loopback_bind(&self.bind_address)
    }

    /// Computes the effective TCP bind address for the Mixed HTTP/SOCKS5 inbound listener.
    pub fn effective_bind_address(&self) -> String {
        let trimmed = self.bind_address.trim();
        if self.allow_lan {
            if trimmed.is_empty() || is_loopback_bind(trimmed) {
                "0.0.0.0".to_string()
            } else {
                trimmed.to_string()
            }
        } else if trimmed.is_empty() {
            default_bind_address()
        } else {
            trimmed.to_string()
        }
    }
}

impl Default for InboundConfig {
    fn default() -> Self {
        Self {
            mixed_port: default_mixed_port(),
            bind_address: default_bind_address(),
            allow_lan: false,
            system_proxy: false,
            tun: TunConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: Ipv4Net,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mtu: default_mtu(),
            fake_ip_range: default_fake_ip_range(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "default_nameservers")]
    pub nameservers: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub nameserver_policy: HashMap<String, String>,
    /// Optional domain patterns (`foo.example`, `*.corp.example`, `+.corp.example`) that bypass
    /// TUN Fake-IP allocation and receive their real IPv4 `A` record directly from upstream DNS.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "fake-ip-filter"
    )]
    pub fake_ip_filter: Vec<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            nameservers: default_nameservers(),
            nameserver_policy: HashMap::new(),
            fake_ip_filter: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum VlessTransport {
    #[default]
    Tcp,
    Tls,
    Reality,
    Ws,
    WsTls,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum OutboundConfig {
    Http {
        name: String,
        server: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    },
    Socks5 {
        name: String,
        server: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    },
    Shadowsocks {
        name: String,
        server: String,
        port: u16,
        cipher: String,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    },
    Trojan {
        name: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    },
    Vless {
        name: String,
        server: String,
        port: u16,
        uuid: Uuid,
        #[serde(default)]
        transport: VlessTransport,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reality_public_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reality_short_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_ip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    },
}

impl OutboundConfig {
    pub fn name(&self) -> &str {
        match self {
            OutboundConfig::Http { name, .. }
            | OutboundConfig::Socks5 { name, .. }
            | OutboundConfig::Shadowsocks { name, .. }
            | OutboundConfig::Trojan { name, .. }
            | OutboundConfig::Vless { name, .. } => name,
        }
    }

    pub fn set_name(&mut self, new_name: String) {
        match self {
            OutboundConfig::Http { name, .. }
            | OutboundConfig::Socks5 { name, .. }
            | OutboundConfig::Shadowsocks { name, .. }
            | OutboundConfig::Trojan { name, .. }
            | OutboundConfig::Vless { name, .. } => *name = new_name,
        }
    }

    pub fn exit_ip(&self) -> Option<&str> {
        match self {
            OutboundConfig::Http { exit_ip, .. }
            | OutboundConfig::Socks5 { exit_ip, .. }
            | OutboundConfig::Shadowsocks { exit_ip, .. }
            | OutboundConfig::Trojan { exit_ip, .. }
            | OutboundConfig::Vless { exit_ip, .. } => exit_ip.as_deref(),
        }
    }

    pub fn country_code(&self) -> Option<&str> {
        match self {
            OutboundConfig::Http { country_code, .. }
            | OutboundConfig::Socks5 { country_code, .. }
            | OutboundConfig::Shadowsocks { country_code, .. }
            | OutboundConfig::Trojan { country_code, .. }
            | OutboundConfig::Vless { country_code, .. } => country_code.as_deref(),
        }
    }

    /// Returns persisted probed `country_code`, or falls back to name-based country inference.
    pub fn effective_country(&self) -> Option<String> {
        self.country_code()
            .map(|s| s.to_ascii_uppercase())
            .or_else(|| region::infer_country_from_name(self.name()))
    }

    pub fn set_probe_geo(&mut self, new_ip: Option<String>, new_cc: Option<String>) {
        match self {
            OutboundConfig::Http {
                exit_ip,
                country_code,
                ..
            }
            | OutboundConfig::Socks5 {
                exit_ip,
                country_code,
                ..
            }
            | OutboundConfig::Shadowsocks {
                exit_ip,
                country_code,
                ..
            }
            | OutboundConfig::Trojan {
                exit_ip,
                country_code,
                ..
            }
            | OutboundConfig::Vless {
                exit_ip,
                country_code,
                ..
            } => {
                if new_ip.is_some() {
                    *exit_ip = new_ip;
                }
                if new_cc.is_some() {
                    *country_code = new_cc;
                }
            }
        }
    }

    pub fn take_legacy_subscription_id(&mut self) -> Option<String> {
        match self {
            OutboundConfig::Http {
                subscription_id, ..
            }
            | OutboundConfig::Socks5 {
                subscription_id, ..
            }
            | OutboundConfig::Shadowsocks {
                subscription_id, ..
            }
            | OutboundConfig::Trojan {
                subscription_id, ..
            }
            | OutboundConfig::Vless {
                subscription_id, ..
            } => subscription_id.take(),
        }
    }

    pub fn protocol_name(&self) -> &'static str {
        match self {
            OutboundConfig::Http { .. } => "http",
            OutboundConfig::Socks5 { .. } => "socks5",
            OutboundConfig::Shadowsocks { .. } => "shadowsocks",
            OutboundConfig::Trojan { .. } => "trojan",
            OutboundConfig::Vless { .. } => "vless",
        }
    }

    pub fn server_host(&self) -> &str {
        match self {
            OutboundConfig::Http { server, .. }
            | OutboundConfig::Socks5 { server, .. }
            | OutboundConfig::Shadowsocks { server, .. }
            | OutboundConfig::Trojan { server, .. }
            | OutboundConfig::Vless { server, .. } => server,
        }
    }

    pub fn server_port(&self) -> u16 {
        match self {
            OutboundConfig::Http { port, .. }
            | OutboundConfig::Socks5 { port, .. }
            | OutboundConfig::Shadowsocks { port, .. }
            | OutboundConfig::Trojan { port, .. }
            | OutboundConfig::Vless { port, .. } => *port,
        }
    }

    pub fn detour(&self) -> Option<&str> {
        match self {
            OutboundConfig::Http { detour, .. }
            | OutboundConfig::Socks5 { detour, .. }
            | OutboundConfig::Shadowsocks { detour, .. }
            | OutboundConfig::Trojan { detour, .. }
            | OutboundConfig::Vless { detour, .. } => {
                detour.as_deref().map(str::trim).filter(|s| !s.is_empty())
            }
        }
    }

    pub fn set_detour(&mut self, new_detour: Option<String>) {
        let cleaned = new_detour
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        match self {
            OutboundConfig::Http { detour, .. }
            | OutboundConfig::Socks5 { detour, .. }
            | OutboundConfig::Shadowsocks { detour, .. }
            | OutboundConfig::Trojan { detour, .. }
            | OutboundConfig::Vless { detour, .. } => *detour = cleaned,
        }
    }
}

fn default_sub_tolerance() -> u64 {
    50
}

fn default_mixed_port() -> u16 {
    7890
}

fn default_bind_address() -> String {
    "127.0.0.1".to_string()
}

fn default_mtu() -> u16 {
    1500
}

fn default_fake_ip_range() -> Ipv4Net {
    "198.18.0.0/15".parse().expect("valid CIDR")
}

fn default_nameservers() -> Vec<String> {
    vec![
        "https://dns.alidns.com/dns-query".to_string(),
        "223.5.5.5:53".to_string(),
        "1.1.1.1:53".to_string(),
    ]
}

fn default_rules() -> Vec<String> {
    vec![
        BUILTIN_RULES_GROUP_TOKEN.to_string(),
        "FINAL,DIRECT".to_string(),
    ]
}

fn is_legacy_default_lan_rule(rule_line: &str) -> bool {
    matches!(
        rule_line.trim(),
        "IP-CIDR,127.0.0.0/8,DIRECT"
            | "IP-CIDR,192.168.0.0/16,DIRECT"
            | "IP-CIDR,10.0.0.0/8,DIRECT"
            | "IP-CIDR,172.16.0.0/12,DIRECT"
            | "DOMAIN-SUFFIX,local,DIRECT"
    )
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            inbound: InboundConfig::default(),
            mode: RoutingMode::Rule,
            selected_global: None,
            dns: DnsConfig::default(),
            outbounds: Vec::new(),
            subscriptions: Vec::new(),
            builtin_rules: BuiltinRulesConfig::default(),
            rules: default_rules(),
        }
    }
}

impl AppConfig {
    pub fn default_config_path() -> PathBuf {
        let base = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("prometheus");
        base.join("config.yaml")
    }

    pub fn backup_config_path(path: &Path) -> PathBuf {
        let mut os = path.as_os_str().to_os_string();
        os.push(".bak");
        PathBuf::from(os)
    }

    /// Removes `<path>.bak` when the user explicitly deletes their last node/subscription,
    /// so intentional empty states are respected while accidental empty overwrites still auto-recover.
    pub fn clear_backup_for_path(path: &Path) {
        let bak = Self::backup_config_path(path);
        let _ = fs::remove_file(bak);
    }

    /// Parses raw YAML/TOML and runs legacy flat-node migration WITHOUT strict validation,
    /// allowing `load_from_path` to self-heal stale rule/detour references on daemon startup.
    fn parse_str_unvalidated(content: &str, is_toml: bool) -> Result<Self> {
        let mut cfg: AppConfig = if is_toml {
            toml::from_str(content).context("TOML 配置解析失败")?
        } else {
            serde_yaml::from_str(content).context("YAML 配置解析失败")?
        };
        cfg.migrate_legacy_flat_nodes();
        Ok(cfg)
    }

    /// Repairs dangling rule targets, duplicate node names, broken `detour` chains, or offline
    /// subscription internal targets on startup so a stale reference NEVER prevents `prometheus-daemon`
    /// from starting and loading the user's nodes & subscriptions.
    pub fn sanitize_for_startup(&mut self) -> bool {
        let mut modified = false;

        if self.inbound.mixed_port == 0 {
            self.inbound.mixed_port = default_mixed_port();
            modified = true;
        }

        // 1. Filter out structurally broken or self-loop standalone nodes & deduplicate names
        let inbound_snapshot = self.inbound.clone();
        let mut used_top_names = HashSet::new();
        used_top_names.insert("DIRECT".to_string());
        used_top_names.insert("REJECT".to_string());
        used_top_names.insert(SUB_AUTO_FASTEST.to_string());

        let mut valid_outbounds = Vec::with_capacity(self.outbounds.len());
        for mut ob in self.outbounds.drain(..) {
            if validate_single_outbound(&ob).is_err()
                || is_self_inbound_loop(ob.server_host(), ob.server_port(), &inbound_snapshot)
            {
                modified = true;
                continue;
            }
            let base = ob.name().trim().to_string();
            let mut candidate = base.clone();
            let mut idx = 2usize;
            while used_top_names.contains(&candidate) {
                candidate = format!("{}-{}", base, idx);
                idx += 1;
            }
            if candidate != ob.name() {
                ob.set_name(candidate.clone());
                modified = true;
            }
            used_top_names.insert(candidate);
            valid_outbounds.push(ob);
        }
        self.outbounds = valid_outbounds;

        // 2. Deduplicate subscription names & sanitize private node pools + internal rules
        for sub in &mut self.subscriptions {
            let base_sub = if sub.name.trim().is_empty() {
                "Subscription".to_string()
            } else {
                sub.name.trim().to_string()
            };
            let mut cand_sub = base_sub.clone();
            let mut idx = 2usize;
            while used_top_names.contains(&cand_sub) {
                cand_sub = format!("{}-{}", base_sub, idx);
                idx += 1;
            }
            if cand_sub != sub.name {
                sub.name = cand_sub.clone();
                modified = true;
            }
            used_top_names.insert(cand_sub);

            let mut sub_node_names = HashSet::new();
            let mut valid_nodes = Vec::with_capacity(sub.nodes.len());
            for mut node in sub.nodes.drain(..) {
                if validate_single_outbound(&node).is_err()
                    || is_self_inbound_loop(
                        node.server_host(),
                        node.server_port(),
                        &inbound_snapshot,
                    )
                {
                    modified = true;
                    continue;
                }
                let raw_n = node.name().trim();
                let base_n = if matches!(raw_n, "" | "DIRECT" | "REJECT" | SUB_AUTO_FASTEST) {
                    "Node".to_string()
                } else {
                    raw_n.to_string()
                };
                let mut cand_n = base_n.clone();
                let mut n_idx = 2usize;
                while sub_node_names.contains(&cand_n) {
                    cand_n = format!("{}-{}", base_n, n_idx);
                    n_idx += 1;
                }
                if cand_n != node.name() {
                    node.set_name(cand_n.clone());
                    modified = true;
                }
                sub_node_names.insert(cand_n);
                valid_nodes.push(node);
            }
            sub.nodes = valid_nodes;

            if let Some(ref sel) = sub.selected_node {
                if !sub.nodes.is_empty() && !sub_node_names.contains(sel.as_str()) {
                    sub.selected_node = None;
                    if sub.default_mode == SubDefaultMode::Manual {
                        sub.default_mode = SubDefaultMode::AutoFastest;
                    }
                    modified = true;
                }
            }

            let prev_ir_len = sub.internal_rules.len();
            sub.internal_rules.retain_mut(|ir| {
                let kind = ir.kind.trim();
                let pat = ir.pattern.trim();
                let tgt = ir.target.trim();
                if pat.is_empty()
                    || !matches!(
                        kind,
                        "DOMAIN"
                            | "DOMAIN-SUFFIX"
                            | "DOMAIN-KEYWORD"
                            | "IP-CIDR"
                            | "IP-CIDR6"
                            | "PROCESS-NAME"
                            | "PROCESS-PATH"
                    )
                    || (matches!(kind, "IP-CIDR" | "IP-CIDR6")
                        && pat.parse::<ipnet::IpNet>().is_err())
                    || tgt.eq_ignore_ascii_case("DIRECT")
                    || tgt.eq_ignore_ascii_case("REJECT")
                {
                    return false;
                }
                if tgt != SUB_AUTO_FASTEST
                    && parse_region_target(tgt).is_none()
                    && !sub_node_names.contains(tgt)
                    && !ir.target_offline
                {
                    ir.target_offline = true;
                    modified = true;
                }
                true
            });
            if sub.internal_rules.len() != prev_ir_len {
                modified = true;
            }
        }

        // Valid routing targets (excluding reserved `AUTO`)
        used_top_names.remove(SUB_AUTO_FASTEST);
        let mut relay_peers = used_top_names.clone();
        relay_peers.remove("DIRECT");
        relay_peers.remove("REJECT");

        // 3. Sanitize `detour` references & break any directed cycle / >4 hop chain
        for ob in &mut self.outbounds {
            let own = ob.name().trim().to_string();
            if let Some(d) = ob.detour() {
                if !relay_peers.contains(d) || d == own {
                    ob.set_detour(None);
                    modified = true;
                }
            }
        }
        for sub in &mut self.subscriptions {
            let own = sub.name.trim().to_string();
            if let Some(d) = sub.detour.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if !relay_peers.contains(d) || d == own {
                    sub.detour = None;
                    modified = true;
                }
            }
        }
        loop {
            let mut edges: HashMap<String, String> = HashMap::new();
            for ob in &self.outbounds {
                if let Some(d) = ob.detour() {
                    edges.insert(ob.name().trim().to_string(), d.to_string());
                }
            }
            for sub in &self.subscriptions {
                if let Some(d) = sub.detour.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    edges.insert(sub.name.trim().to_string(), d.to_string());
                }
            }
            let mut bad_owner: Option<String> = None;
            for start in edges.keys() {
                let mut visited = vec![start.as_str()];
                let mut cur = start.as_str();
                while let Some(next) = edges.get(cur) {
                    if visited.contains(&next.as_str()) || visited.len() >= 5 {
                        bad_owner = Some(start.clone());
                        break;
                    }
                    visited.push(next.as_str());
                    cur = next.as_str();
                }
                if bad_owner.is_some() {
                    break;
                }
            }
            let Some(owner_to_clear) = bad_owner else {
                break;
            };
            modified = true;
            for ob in &mut self.outbounds {
                if ob.name().trim() == owner_to_clear {
                    ob.set_detour(None);
                }
            }
            for sub in &mut self.subscriptions {
                if sub.name.trim() == owner_to_clear {
                    sub.detour = None;
                }
            }
        }

        // 4. Sanitize `selected_global` & top-level `rules`
        if let Some(ref sel) = self.selected_global {
            if !used_top_names.contains(sel.as_str()) {
                self.selected_global = None;
                modified = true;
            }
        }

        let mut cleaned_rules = Vec::with_capacity(self.rules.len() + 1);
        for rule in &self.rules {
            let trimmed = rule.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                cleaned_rules.push(rule.clone());
                continue;
            }
            if is_builtin_group_rule(trimmed) {
                cleaned_rules.push(BUILTIN_RULES_GROUP_TOKEN.to_string());
                continue;
            }
            let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
            match parts.as_slice() {
                ["FINAL" | "MATCH", target, ..] => {
                    if used_top_names.contains(*target) {
                        cleaned_rules.push(rule.clone());
                    } else {
                        cleaned_rules.push("FINAL,DIRECT".to_string());
                        modified = true;
                    }
                }
                [kind, pat, target, ..] => {
                    let kind_ok = matches!(
                        *kind,
                        "DOMAIN"
                            | "DOMAIN-SUFFIX"
                            | "DOMAIN-KEYWORD"
                            | "IP-CIDR"
                            | "IP-CIDR6"
                            | "PROCESS-NAME"
                            | "PROCESS-PATH"
                    );
                    if !pat.is_empty() && kind_ok && used_top_names.contains(*target) {
                        cleaned_rules.push(rule.clone());
                    } else {
                        cleaned_rules.push(format!("# [自动跳过失效规则] {}", trimmed));
                        modified = true;
                    }
                }
                _ => {
                    modified = true;
                }
            }
        }
        if !cleaned_rules
            .iter()
            .any(|r| r.trim().starts_with("FINAL,") || r.trim().starts_with("MATCH,"))
        {
            cleaned_rules.push("FINAL,DIRECT".to_string());
            modified = true;
        }
        if ensure_builtin_group_in_rules(&mut cleaned_rules) {
            modified = true;
        }
        self.rules = cleaned_rules;

        modified
    }

    /// Transparently migrates any flat `subscription_id`-tagged outbounds from older configs
    /// into their owning `SubscriptionConfig.nodes` private pool, folds the 5 legacy
    /// boilerplate LAN rules into Built-in Rule #1 (`private_direct`), and ensures
    /// `BUILTIN-GROUP` exists in the unified `rules` pipeline.
    pub fn migrate_legacy_flat_nodes(&mut self) {
        if self.builtin_rules.private_direct {
            self.rules.retain(|r| !is_legacy_default_lan_rule(r));
            if self.rules.is_empty() {
                self.rules = default_rules();
            }
        }
        ensure_builtin_group_in_rules(&mut self.rules);
        if self.subscriptions.is_empty() {
            for ob in &mut self.outbounds {
                let _ = ob.take_legacy_subscription_id();
            }
            return;
        }
        let mut standalone = Vec::with_capacity(self.outbounds.len());
        for mut ob in self.outbounds.drain(..) {
            if let Some(sub_id) = ob.take_legacy_subscription_id() {
                if let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                    ob.set_detour(None);
                    if !sub.nodes.iter().any(|n| n.name() == ob.name()) {
                        sub.nodes.push(ob);
                    }
                }
            } else {
                standalone.push(ob);
            }
        }
        self.outbounds = standalone;
    }

    pub fn parse_str(content: &str, is_toml: bool) -> Result<Self> {
        let mut cfg: AppConfig = if is_toml {
            toml::from_str(content).context("TOML 配置解析失败")?
        } else {
            serde_yaml::from_str(content).context("YAML 配置解析失败")?
        };
        cfg.migrate_legacy_flat_nodes();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_formatted_string(&self, is_toml: bool) -> Result<String> {
        if is_toml {
            Ok(toml::to_string_pretty(self)?)
        } else {
            Ok(serde_yaml::to_string(self)?)
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("toml"))
            .unwrap_or(false);
        let bak_path = Self::backup_config_path(path);

        let load_valid_or_healed = |text: &str| -> Result<(Self, bool)> {
            match Self::parse_str(text, is_toml) {
                Ok(cfg) => Ok((cfg, false)),
                Err(strict_err) => {
                    let mut unval = Self::parse_str_unvalidated(text, is_toml)
                        .with_context(|| format!("{:#}", strict_err))?;
                    let healed = unval.sanitize_for_startup();
                    unval.validate()?;
                    Ok((unval, healed || true))
                }
            }
        };

        if !path.exists() {
            if bak_path.exists() {
                if let Ok(bak_raw) = fs::read_to_string(&bak_path) {
                    if let Ok((recovered, _)) = load_valid_or_healed(&bak_raw) {
                        warn!(
                            "主配置文件缺失，已自动从备份恢复节点与分流配置: {}",
                            bak_path.display()
                        );
                        let _ = recovered.save_to_path(path);
                        return Ok(recovered);
                    }
                }
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
                fix_user_ownership_if_root(parent);
            }
            let default_cfg = AppConfig::default();
            default_cfg.save_to_path(path)?;
            return Ok(default_cfg);
        }

        let raw = fs::read_to_string(path)
            .with_context(|| format!("无法读取配置文件: {}", path.display()))?;

        match Self::parse_str(&raw, is_toml) {
            Ok(mut cfg) => {
                // Guard against accidental empty-node overwrites when an un-deleted `.bak` has nodes
                if cfg.outbounds.is_empty() && cfg.subscriptions.is_empty() && bak_path.exists() {
                    if let Ok(bak_raw) = fs::read_to_string(&bak_path) {
                        if let Ok((bak_cfg, _)) = load_valid_or_healed(&bak_raw) {
                            if !bak_cfg.outbounds.is_empty() || !bak_cfg.subscriptions.is_empty() {
                                warn!(
                                    "检测到主配置文件无任何节点/订阅记录，已自动从有效备份恢复节点配置: {}",
                                    bak_path.display()
                                );
                                cfg.outbounds = bak_cfg.outbounds;
                                cfg.subscriptions = bak_cfg.subscriptions;
                                if cfg.selected_global.is_none() {
                                    cfg.selected_global = bak_cfg.selected_global;
                                }
                                if cfg.rules.len() <= 1 && bak_cfg.rules.len() > 1 {
                                    cfg.rules = bak_cfg.rules;
                                }
                                cfg.sanitize_for_startup();
                                let _ = cfg.save_to_path(path);
                            }
                        }
                    }
                }
                Ok(cfg)
            }
            Err(primary_err) => {
                // 1. Prefer clean `.bak` snapshot if it parses & has at least as many nodes
                let primary_healed = Self::parse_str_unvalidated(&raw, is_toml)
                    .ok()
                    .and_then(|mut c| {
                        c.sanitize_for_startup();
                        c.validate().ok().map(|()| c)
                    });

                let bak_healed = if bak_path.exists() {
                    fs::read_to_string(&bak_path)
                        .ok()
                        .and_then(|bak_raw| load_valid_or_healed(&bak_raw).ok().map(|(c, _)| c))
                } else {
                    None
                };

                match (primary_healed, bak_healed) {
                    (Some(p_cfg), Some(b_cfg)) => {
                        let p_total = p_cfg.outbounds.len() + p_cfg.subscriptions.len();
                        let b_total = b_cfg.outbounds.len() + b_cfg.subscriptions.len();
                        let chosen = if b_total > p_total { b_cfg } else { p_cfg };
                        warn!(
                            "主配置校验异常 ({:#})，已完成启动自愈并恢复有效节点配置",
                            primary_err
                        );
                        let _ = chosen.save_to_path(path);
                        Ok(chosen)
                    }
                    (Some(p_cfg), None) => {
                        warn!(
                            "主配置存在失效规则/跳板引用 ({:#})，已自动修复并保留全部有效节点",
                            primary_err
                        );
                        let _ = p_cfg.save_to_path(path);
                        Ok(p_cfg)
                    }
                    (None, Some(b_cfg)) => {
                        warn!(
                            "主配置文件解析异常 ({:#})，已自动从最近有效备份恢复: {}",
                            primary_err,
                            bak_path.display()
                        );
                        let _ = b_cfg.save_to_path(path);
                        Ok(b_cfg)
                    }
                    (None, None) => Err(primary_err),
                }
            }
        }
    }

    /// Atomically writes `self` to `path` via temp-file + `fsync` + `rename`, preserving non-root
    /// user ownership even when `prometheus-daemon` is elevated as `root` for TUN mode, and keeping
    /// a `.bak` snapshot whenever nodes or subscriptions are present.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            fix_user_ownership_if_root(parent);
        }
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("toml"))
            .unwrap_or(false);
        let formatted = self.to_formatted_string(is_toml)?;

        write_file_atomic_preserving_user(path, formatted.as_bytes())
            .with_context(|| format!("无法写入配置文件: {}", path.display()))?;

        if !self.outbounds.is_empty() || !self.subscriptions.is_empty() {
            let bak_path = Self::backup_config_path(path);
            let _ = write_file_atomic_preserving_user(&bak_path, formatted.as_bytes());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.inbound.mixed_port == 0 {
            bail!("inbound.mixed_port 不能为 0");
        }

        // Top-level namespace: ONLY `DIRECT`, `REJECT`, standalone `outbounds`, and `subscriptions`!
        let mut top_names = HashSet::new();
        top_names.insert("DIRECT".to_string());
        top_names.insert("REJECT".to_string());
        top_names.insert(SUB_AUTO_FASTEST.to_string()); // Reserve "AUTO" from top-level names

        for ob in &self.outbounds {
            validate_single_outbound(ob)?;
            if is_self_inbound_loop(ob.server_host(), ob.server_port(), &self.inbound) {
                bail!(
                    "节点 '{}' 的地址 ({}:{}) 指向了 Prometheus 自身的混合代理监听端口，会导致无限网络回环",
                    ob.name(),
                    ob.server_host(),
                    ob.server_port()
                );
            }
            let name = ob.name().trim();
            if !top_names.insert(name.to_string()) {
                bail!("存在重复或保留的顶层节点名称: '{}'", name);
            }
        }

        // Remove reserved token from valid top-level targets
        top_names.remove(SUB_AUTO_FASTEST);

        for sub in &self.subscriptions {
            let sname = sub.name.trim();
            if sname.is_empty() {
                bail!("订阅名称不能为空");
            }
            if sname == SUB_AUTO_FASTEST || !top_names.insert(sname.to_string()) {
                bail!(
                    "订阅名称 '{}' 与已有自建节点、订阅或保留字冲突",
                    sname
                );
            }

            // Validate private namespace inside `sub`
            let mut sub_node_names = HashSet::new();
            for node in &sub.nodes {
                validate_single_outbound(node)?;
                if is_self_inbound_loop(node.server_host(), node.server_port(), &self.inbound) {
                    bail!(
                        "订阅 '{}' 内部节点 '{}' 的地址指向了 Prometheus 自身的监听端口，会导致网络回环",
                        sname,
                        node.name()
                    );
                }
                let nname = node.name().trim();
                if matches!(nname, "DIRECT" | "REJECT" | SUB_AUTO_FASTEST) {
                    bail!("订阅 '{}' 内部节点使用了保留名称 '{}'", sname, nname);
                }
                if !sub_node_names.insert(nname.to_string()) {
                    bail!("订阅 '{}' 内部存在重复节点名称 '{}'", sname, nname);
                }
            }

            if let Some(ref sel) = sub.selected_node {
                if !sub.nodes.is_empty() && !sub_node_names.contains(sel.as_str()) {
                    bail!(
                        "订阅 '{}' 默认指定节点 '{}' 不属于该订阅内部节点列表",
                        sname,
                        sel
                    );
                }
            }

            // Validate subscription internal rules: strictly NO `DIRECT` / `REJECT`, only `AUTO` or private nodes!
            for ir in &sub.internal_rules {
                let kind = ir.kind.trim();
                let pat = ir.pattern.trim();
                let tgt = ir.target.trim();
                if pat.is_empty() {
                    bail!("订阅 '{}' 内部规则匹配内容不能为空", sname);
                }
                if !matches!(
                    kind,
                    "DOMAIN"
                        | "DOMAIN-SUFFIX"
                        | "DOMAIN-KEYWORD"
                        | "IP-CIDR"
                        | "IP-CIDR6"
                        | "PROCESS-NAME"
                        | "PROCESS-PATH"
                ) {
                    bail!("订阅 '{}' 内部规则类型不支持: '{}'", sname, kind);
                }
                if matches!(kind, "IP-CIDR" | "IP-CIDR6") && pat.parse::<ipnet::IpNet>().is_err() {
                    bail!("订阅 '{}' 内部规则 IP-CIDR 无效: '{}'", sname, pat);
                }
                if tgt.eq_ignore_ascii_case("DIRECT") || tgt.eq_ignore_ascii_case("REJECT") {
                    bail!(
                        "订阅 '{}' 内部规则不允许指向 '{}'（仅允许指向本订阅内部节点或 AUTO 自动最快）",
                        sname,
                        tgt
                    );
                }
                if tgt != SUB_AUTO_FASTEST
                    && parse_region_target(tgt).is_none()
                    && !ir.target_offline
                    && !sub_node_names.contains(tgt)
                {
                    bail!(
                        "订阅 '{}' 内部规则引用了不存在的内部节点 '{}'",
                        sname,
                        tgt
                    );
                }
            }
        }

        // Validate `detour` (proxy chaining) references & ensure zero directed cycles (`A -> B -> A`)!
        let mut detour_edges: HashMap<String, String> = HashMap::new();
        for ob in &self.outbounds {
            if let Some(d) = ob.detour() {
                if matches!(d, "DIRECT" | "REJECT" | SUB_AUTO_FASTEST) || !top_names.contains(d) {
                    bail!(
                        "节点 '{}' 的前置跳板 '{}' 无效（只能指定其他顶层自建节点或顶层订阅）",
                        ob.name().trim(),
                        d
                    );
                }
                if d == ob.name().trim() {
                    bail!("节点 '{}' 的前置跳板不能指向自身", ob.name().trim());
                }
                detour_edges.insert(ob.name().trim().to_string(), d.to_string());
            }
        }
        for sub in &self.subscriptions {
            if let Some(d) = sub.detour.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let sname = sub.name.trim();
                if matches!(d, "DIRECT" | "REJECT" | SUB_AUTO_FASTEST) || !top_names.contains(d) {
                    bail!(
                        "订阅 '{}' 的前置跳板 '{}' 无效（只能指定其他顶层自建节点或顶层订阅）",
                        sname,
                        d
                    );
                }
                if d == sname {
                    bail!("订阅 '{}' 的前置跳板不能指向自身", sname);
                }
                detour_edges.insert(sname.to_string(), d.to_string());
            }
        }
        const MAX_DETOUR_HOPS: usize = 4;
        for start in detour_edges.keys() {
            let mut visited = Vec::with_capacity(MAX_DETOUR_HOPS + 2);
            visited.push(start.as_str());
            let mut cur = start.as_str();
            while let Some(next) = detour_edges.get(cur) {
                if visited.contains(&next.as_str()) {
                    visited.push(next.as_str());
                    bail!(
                        "检测到链式代理跳板死循环: {}",
                        visited.join(" → ")
                    );
                }
                visited.push(next.as_str());
                if visited.len() > MAX_DETOUR_HOPS + 1 {
                    bail!(
                        "链式代理跳板层级过深 (最多支持 {} 跳): {}",
                        MAX_DETOUR_HOPS,
                        visited.join(" → ")
                    );
                }
                cur = next.as_str();
            }
        }

        // Validate top-level rules: CANNOT reference any subscription's private child nodes!
        for rule in &self.rules {
            let trimmed = rule.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || is_builtin_group_rule(trimmed) {
                continue;
            }
            let parts: Vec<&str> = trimmed.split(',').map(|s| s.trim()).collect();
            match parts.as_slice() {
                ["FINAL" | "MATCH", target, ..] => {
                    if !top_names.contains(*target) {
                        bail!(
                            "主路由规则 '{}' 引用了不存在或非顶层的出站目标 '{}'（主路由只能指向自建节点或订阅整体）",
                            trimmed,
                            target
                        );
                    }
                }
                [kind, pat, target, ..] => {
                    if pat.is_empty() {
                        bail!("主路由规则 '{}' 的匹配模式不能为空", trimmed);
                    }
                    if !matches!(
                        *kind,
                        "DOMAIN"
                            | "DOMAIN-SUFFIX"
                            | "DOMAIN-KEYWORD"
                            | "IP-CIDR"
                            | "IP-CIDR6"
                            | "PROCESS-NAME"
                            | "PROCESS-PATH"
                    ) {
                        bail!("不支持的主路由规则类型 '{}' (规则: '{}')", kind, trimmed);
                    }
                    if !top_names.contains(*target) {
                        bail!(
                            "主路由规则 '{}' 引用了不存在或非顶层的出站目标 '{}'（主路由只能指向自建节点或订阅整体）",
                            trimmed,
                            target
                        );
                    }
                }
                _ => bail!("主路由规则格式无效: '{}'", trimmed),
            }
        }

        Ok(())
    }
}

/// Atomically writes `bytes` to `dest` via temporary sibling + `sync_all()` + `fs::rename`,
/// ensuring zero partial/truncated reads and healing root-owned target files inside user directories.
pub fn write_file_atomic_preserving_user(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    fix_user_ownership_if_root(parent);

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.yaml");
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        Uuid::new_v4().simple()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fix_user_ownership_if_root(&tmp_path);
        fs::rename(&tmp_path, dest)?;
        fix_user_ownership_if_root(dest);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// When `prometheus-daemon` runs elevated as `root` (`euid == 0`) for TUN mode, restores ownership
/// of `target` back to the owning desktop user `(uid, gid)` inferred from `/Users/<user>` ancestors
/// so unprivileged restarts after self-updates never encounter `EACCES` permission lockouts.
pub fn fix_user_ownership_if_root(target: &Path) {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let mut owner: Option<(u32, u32)> = None;
        for anc in target.ancestors().skip(1) {
            if let Ok(meta) = fs::metadata(anc) {
                if meta.uid() != 0 {
                    owner = Some((meta.uid(), meta.gid()));
                    break;
                }
            }
        }
        if let Some((uid, gid)) = owner {
            if let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) {
                unsafe {
                    let _ = libc::chown(c_path.as_ptr(), uid, gid);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = target;
    }
}

fn is_loopback_bind(addr: &str) -> bool {
    let clean = addr
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if clean.is_empty()
        || clean.eq_ignore_ascii_case("localhost")
        || clean.eq_ignore_ascii_case("ip6-localhost")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_self_inbound_loop(server_host: &str, server_port: u16, inbound: &InboundConfig) -> bool {
    if server_port != inbound.mixed_port {
        return false;
    }
    let clean = server_host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    let eff_bind = inbound.effective_bind_address();
    if clean.eq_ignore_ascii_case("localhost")
        || clean.eq_ignore_ascii_case("ip6-localhost")
        || clean.eq_ignore_ascii_case(inbound.bind_address.trim())
        || clean.eq_ignore_ascii_case(eff_bind.trim())
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }
    false
}

fn validate_single_outbound(ob: &OutboundConfig) -> Result<()> {
    let name = ob.name().trim();
    if name.is_empty() {
        bail!("节点名称不能为空");
    }
    if ob.server_host().trim().is_empty() || ob.server_port() == 0 {
        bail!("节点 '{}' 的服务器地址或端口无效", name);
    }
    if let OutboundConfig::Vless {
        transport: VlessTransport::Reality,
        reality_public_key,
        sni,
        ..
    } = ob
    {
        if reality_public_key.as_deref().unwrap_or("").trim().is_empty() {
            bail!("VLESS REALITY 节点 '{}' 缺少 reality_public_key (pbk)", name);
        }
        if sni.as_deref().unwrap_or("").trim().is_empty() {
            bail!("VLESS REALITY 节点 '{}' 缺少 sni (serverName)", name);
        }
    }
    Ok(())
}

/// Spawns a background file watcher on `config_path` that emits newly validated `AppConfig`
/// whenever the file is modified on disk.
#[cfg(not(target_os = "ios"))]
pub fn spawn_config_watcher(path: PathBuf) -> Result<(RecommendedWatcher, mpsc::Receiver<AppConfig>)> {
    let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<()>();
    let watch_target = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let target_file_name = path.file_name().map(|s| s.to_os_string());

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(event) = res {
            if event.kind.is_modify() || event.kind.is_create() {
                if let Some(ref expected_name) = target_file_name {
                    let hit = event
                        .paths
                        .iter()
                        .any(|p| p.file_name() == Some(expected_name.as_os_str()));
                    if !hit {
                        return;
                    }
                }
                let _ = raw_tx.send(());
            }
        }
    })?;

    if watch_target.exists() {
        watcher.watch(&watch_target, RecursiveMode::NonRecursive)?;
    }

    let (cfg_tx, cfg_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while raw_rx.recv().await.is_some() {
            tokio::time::sleep(Duration::from_millis(150)).await;
            while raw_rx.try_recv().is_ok() {}
            match AppConfig::load_from_path(&path) {
                Ok(cfg) => {
                    info!("检测到配置文件变更并校验通过: {}", path.display());
                    if cfg_tx.send(cfg).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    warn!("配置文件热重载校验失败，保持原配置运行: {:#}", err);
                }
            }
        }
    });

    Ok((watcher, cfg_rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_two_level_encapsulation_validation() {
        let mut cfg = AppConfig::default();
        cfg.outbounds.push(OutboundConfig::Vless {
            name: "Self-Reality".to_string(),
            server: "1.2.3.4".to_string(),
            port: 443,
            uuid: Uuid::parse_str("b85798ef-e9dc-46a4-9a87-8da4499d36d0").unwrap(),
            transport: VlessTransport::Reality,
            flow: Some("xtls-rprx-vision".to_string()),
            sni: Some("www.apple.com".to_string()),
            reality_public_key: Some("m6R2vD9G2sL5xK8pQ1wZ3nB7vC4mN9jH2gF5dS8aP0k".to_string()),
            reality_short_id: Some("a1b2c3d4".to_string()),
            fingerprint: Some("chrome".to_string()),
            ws_path: None,
            ws_host: None,
            skip_cert_verify: false,
            exit_ip: Some("1.2.3.4".to_string()),
            country_code: Some("HK".to_string()),
            subscription_id: None,
            detour: None,
        });
        cfg.subscriptions.push(SubscriptionConfig {
            id: "sub-1".to_string(),
            name: "ExampleSub".to_string(),
            url: "https://example.com/sub".to_string(),
            updated_at_ms: 0,
            update_interval_hours: None,
            user_info: None,
            nameserver_policy: HashMap::new(),
            nodes: vec![OutboundConfig::Trojan {
                name: "USA 025".to_string(),
                server: "us.example.com".to_string(),
                port: 443,
                password: "pw".to_string(),
                sni: None,
                skip_cert_verify: false,
                ws_path: None,
                ws_host: None,
                exit_ip: None,
                country_code: Some("US".to_string()),
                subscription_id: None,
                detour: None,
            }],
            internal_rules: vec![SubInternalRule {
                id: "ir-1".to_string(),
                kind: "DOMAIN-SUFFIX".to_string(),
                pattern: "claude.ai".to_string(),
                target: "USA 025".to_string(),
                target_country: Some("US".to_string()),
                failover: RuleFailoverPolicy::Reject,
                target_offline: false,
            }],
            default_mode: SubDefaultMode::AutoFastest,
            selected_node: None,
            tolerance_ms: 50,
            detour: None,
        });

        // Valid: top-level rule targets `ExampleSub` (the subscription entity) and `Self-Reality`
        cfg.rules.insert(0, "DOMAIN-SUFFIX,google.com,ExampleSub".to_string());
        cfg.rules.insert(0, "DOMAIN-SUFFIX,ipinfo.io,Self-Reality".to_string());
        assert!(cfg.validate().is_ok());

        // Invalid: top-level rule tries to target `USA 025` (encapsulated inside `ExampleSub`)!
        let mut bad_top = cfg.clone();
        bad_top.rules.insert(0, "DOMAIN-SUFFIX,openai.com,USA 025".to_string());
        assert!(bad_top.validate().is_err());

        // Invalid: subscription internal rule tries to target `DIRECT`!
        let mut bad_sub = cfg.clone();
        bad_sub.subscriptions[0].internal_rules[0].target = "DIRECT".to_string();
        assert!(bad_sub.validate().is_err());

        // Valid proxy chain: `Self-Reality` detours via `ExampleSub`
        let mut chained = cfg.clone();
        chained.outbounds[0].set_detour(Some("ExampleSub".to_string()));
        assert!(chained.validate().is_ok());

        // Invalid cycle: `Self-Reality -> ExampleSub -> Self-Reality`
        chained.subscriptions[0].detour = Some("Self-Reality".to_string());
        assert!(chained.validate().is_err());
    }

    #[test]
    fn test_allow_lan_effective_bind_address() {
        let mut inbound = InboundConfig::default();
        assert!(!inbound.lan_enabled());
        assert_eq!(inbound.effective_bind_address(), "127.0.0.1");

        // Enabling `allow_lan` overrides loopback bind_address to 0.0.0.0
        inbound.allow_lan = true;
        assert!(inbound.lan_enabled());
        assert_eq!(inbound.effective_bind_address(), "0.0.0.0");

        // Preserves explicit custom non-loopback bind (e.g. IPv6 wildcard `::`)
        inbound.bind_address = "::".to_string();
        assert_eq!(inbound.effective_bind_address(), "::");

        // Legacy YAML with `bind_address: 0.0.0.0` (without `allow_lan` flag) still counts as LAN enabled
        let legacy = InboundConfig {
            allow_lan: false,
            bind_address: "0.0.0.0".to_string(),
            ..InboundConfig::default()
        };
        assert!(legacy.lan_enabled());
        assert_eq!(legacy.effective_bind_address(), "0.0.0.0");
    }

    #[test]
    fn test_atomic_save_and_backup_recovery_prevents_node_loss() {
        let dir = std::env::temp_dir().join(format!("prom-cfg-bak-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.yaml");

        let mut cfg = AppConfig::default();
        cfg.outbounds.push(OutboundConfig::Socks5 {
            name: "KeepMe-Node".to_string(),
            server: "203.0.113.9".to_string(),
            port: 1080,
            username: None,
            password: None,
            exit_ip: None,
            country_code: Some("US".to_string()),
            subscription_id: None,
            detour: None,
        });
        cfg.rules = vec![
            "DOMAIN-SUFFIX,claude.ai,KeepMe-Node".to_string(),
            "FINAL,DIRECT".to_string(),
        ];
        cfg.save_to_path(&cfg_path).unwrap();
        assert!(AppConfig::backup_config_path(&cfg_path).exists());

        // Simulate corrupted/truncated primary config.yaml -> must recover `KeepMe-Node` from `.bak`!
        fs::write(&cfg_path, "inbound: [corrupted").unwrap();
        let recovered = AppConfig::load_from_path(&cfg_path).unwrap();
        assert_eq!(recovered.outbounds.len(), 1);
        assert_eq!(recovered.outbounds[0].name(), "KeepMe-Node");

        // Simulate missing primary config.yaml -> must also recover `KeepMe-Node` from `.bak`!
        fs::remove_file(&cfg_path).unwrap();
        let recovered2 = AppConfig::load_from_path(&cfg_path).unwrap();
        assert_eq!(recovered2.outbounds.len(), 1);
        assert_eq!(recovered2.outbounds[0].name(), "KeepMe-Node");

        // Simulate accidental empty `AppConfig::default()` overwrite while `.bak` exists -> recovers `KeepMe-Node`!
        let empty_yaml = serde_yaml::to_string(&AppConfig::default()).unwrap();
        fs::write(&cfg_path, empty_yaml).unwrap();
        let recovered3 = AppConfig::load_from_path(&cfg_path).unwrap();
        assert_eq!(recovered3.outbounds.len(), 1);
        assert_eq!(recovered3.outbounds[0].name(), "KeepMe-Node");

        // Simulate dangling custom rule referencing a deleted node with NO `.bak` -> self-heals instead of crashing daemon!
        AppConfig::clear_backup_for_path(&cfg_path);
        let dangling_yaml = r#"
inbound:
  mixed_port: 7890
outbounds:
  - type: socks5
    name: Alive-Node
    server: 198.51.100.12
    port: 1080
    detour: Ghost-Relay
rules:
  - DOMAIN-SUFFIX,openai.com,Ghost-Node
  - DOMAIN-SUFFIX,claude.ai,Alive-Node
  - FINAL,Ghost-Final
"#;
        fs::write(&cfg_path, dangling_yaml).unwrap();
        let healed = AppConfig::load_from_path(&cfg_path).unwrap();
        assert_eq!(healed.outbounds.len(), 1);
        assert_eq!(healed.outbounds[0].name(), "Alive-Node");
        assert_eq!(healed.outbounds[0].detour(), None);
        assert!(healed.rules.iter().any(|r| r == "DOMAIN-SUFFIX,claude.ai,Alive-Node"));
        assert!(healed.rules.iter().any(|r| r == "FINAL,DIRECT"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dns_fake_ip_filter_yaml_alias_and_default() {
        let cfg_kebab: AppConfig = serde_yaml::from_str(
            r#"
dns:
  nameservers:
    - 223.5.5.5:53
  fake-ip-filter:
    - "*.internal.example"
    - "svc_agent.corp.example"
"#,
        )
        .unwrap();
        assert_eq!(
            cfg_kebab.dns.fake_ip_filter,
            vec!["*.internal.example", "svc_agent.corp.example"]
        );

        let cfg_default = AppConfig::default();
        assert!(cfg_default.dns.fake_ip_filter.is_empty());
    }

    #[test]
    fn test_builtin_group_rule_migration_dedup_and_validation() {
        // 1. Legacy config without `BUILTIN-GROUP` gets `BUILTIN-GROUP` auto-prepended at index 0
        //    to preserve historical "built-in before custom" priority seamlessly.
        let legacy_yaml = r#"
inbound:
  mixed_port: 7890
outbounds:
  - type: socks5
    name: Proxy-A
    server: 198.51.100.10
    port: 1080
rules:
  - DOMAIN-SUFFIX,example.org,Proxy-A
  - FINAL,DIRECT
"#;
        let parsed = AppConfig::parse_str(legacy_yaml, false).unwrap();
        assert_eq!(
            parsed.rules,
            vec![
                "BUILTIN-GROUP".to_string(),
                "DOMAIN-SUFFIX,example.org,Proxy-A".to_string(),
                "FINAL,DIRECT".to_string(),
            ]
        );
        assert!(parsed.validate().is_ok());

        // 2. Duplicate / lowercase / post-FINAL `BUILTIN-GROUP` entries are canonicalized & kept before FINAL.
        let mut messy = vec![
            "DOMAIN,first.example,DIRECT".to_string(),
            "builtin-group".to_string(),
            "BUILTIN-GROUP".to_string(),
            "FINAL,DIRECT".to_string(),
        ];
        assert!(ensure_builtin_group_in_rules(&mut messy));
        assert_eq!(
            messy,
            vec![
                "DOMAIN,first.example,DIRECT".to_string(),
                "BUILTIN-GROUP".to_string(),
                "FINAL,DIRECT".to_string(),
            ]
        );

        let mut after_final = vec![
            "DOMAIN,first.example,DIRECT".to_string(),
            "FINAL,DIRECT".to_string(),
            "BUILTIN-GROUP".to_string(),
        ];
        assert!(ensure_builtin_group_in_rules(&mut after_final));
        assert_eq!(
            after_final,
            vec![
                "DOMAIN,first.example,DIRECT".to_string(),
                "BUILTIN-GROUP".to_string(),
                "FINAL,DIRECT".to_string(),
            ]
        );
    }
}
