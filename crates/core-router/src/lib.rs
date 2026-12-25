pub mod builtin;
pub mod process;

pub use builtin::{BuiltinRulesetDb, BuiltinRulesetStatus};

use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use builtin::{is_explicit_cn_domain, is_private_lan_target};
use core_config::{
    is_builtin_group_rule, AppConfig, BuiltinRulesConfig, RoutingMode, SubInternalRule, TargetAddr,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum CompiledRule {
    Domain {
        domain: String,
        target: String,
        raw: String,
    },
    DomainSuffix {
        suffix: String,
        dot_suffix: String,
        target: String,
        raw: String,
    },
    DomainKeyword {
        keyword: String,
        target: String,
        raw: String,
    },
    IpCidr {
        net: IpNet,
        target: String,
        raw: String,
        /// `true` ONLY when explicitly opted in via `,resolve` (default is strict `no-resolve`
        /// so `IP-CIDR` rules never leak overseas domains to local DNS).
        resolve: bool,
    },
    ProcessName {
        pattern: String,
        target: String,
        raw: String,
    },
    ProcessPath {
        pattern: String,
        target: String,
        raw: String,
    },
    /// First-class Built-in Rules Group evaluated inline at its configured position in `rules`.
    BuiltinGroup,
    Final {
        target: String,
        raw: String,
    },
}

/// Compiled second-stage rule evaluated exclusively inside an encapsulated Subscription Sub-Router.
#[derive(Debug, Clone)]
pub struct CompiledSubRule {
    pub meta: SubInternalRule,
    pub matcher: SubRuleMatcher,
}

#[derive(Debug, Clone)]
pub enum SubRuleMatcher {
    Domain(String),
    DomainSuffix { suffix: String, dot_suffix: String },
    DomainKeyword(String),
    IpCidr(IpNet),
    ProcessName(String),
    ProcessPath(String),
}

pub fn compile_sub_rules(rules: &[SubInternalRule]) -> Result<(Vec<CompiledSubRule>, bool)> {
    let mut out = Vec::with_capacity(rules.len());
    let mut has_process = false;
    for r in rules {
        let pat = r.pattern.trim();
        let matcher = match r.kind.trim() {
            "DOMAIN" => SubRuleMatcher::Domain(pat.trim_end_matches('.').to_ascii_lowercase()),
            "DOMAIN-SUFFIX" => {
                let s = pat
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                SubRuleMatcher::DomainSuffix {
                    dot_suffix: format!(".{}", s),
                    suffix: s,
                }
            }
            "DOMAIN-KEYWORD" => SubRuleMatcher::DomainKeyword(pat.to_ascii_lowercase()),
            "IP-CIDR" | "IP-CIDR6" => SubRuleMatcher::IpCidr(pat.parse()?),
            "PROCESS-NAME" => {
                has_process = true;
                SubRuleMatcher::ProcessName(pat.to_string())
            }
            "PROCESS-PATH" => {
                has_process = true;
                SubRuleMatcher::ProcessPath(pat.to_string())
            }
            other => bail!("不支持的订阅内部规则类型: {}", other),
        };
        out.push(CompiledSubRule {
            meta: r.clone(),
            matcher,
        });
    }
    Ok((out, has_process))
}

pub fn match_sub_rules<'a>(
    compiled: &'a [CompiledSubRule],
    has_process_rules: bool,
    ctx: &mut RouteContext,
) -> Option<&'a SubInternalRule> {
    if has_process_rules {
        ctx.populate_process_info();
    }
    let norm_domain = ctx
        .domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());

    for item in compiled {
        let hit = match &item.matcher {
            SubRuleMatcher::Domain(d) => norm_domain.as_deref() == Some(d.as_str()),
            SubRuleMatcher::DomainSuffix { suffix, dot_suffix } => norm_domain
                .as_deref()
                .map(|d| d == suffix || d.ends_with(dot_suffix.as_str()))
                .unwrap_or(false),
            SubRuleMatcher::DomainKeyword(kw) => norm_domain
                .as_deref()
                .map(|d| d.contains(kw.as_str()))
                .unwrap_or(false),
            SubRuleMatcher::IpCidr(net) => ctx.dst_ip.map(|ip| net.contains(&ip)).unwrap_or(false),
            SubRuleMatcher::ProcessName(pat) => matches_process_name_or_surge_path(
                pat,
                ctx.process_name.as_deref(),
                ctx.process_path.as_deref(),
            ),
            SubRuleMatcher::ProcessPath(pat) => ctx
                .process_path
                .as_deref()
                .map(|actual| matches_process_path(pat, actual))
                .unwrap_or(false),
        };
        if hit {
            return Some(&item.meta);
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct RouteContext {
    pub domain: Option<String>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub is_udp: bool,
    pub process_pid: Option<u32>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub src_addr: Option<SocketAddr>,
}

impl RouteContext {
    pub fn from_target(target: &TargetAddr, src_addr: Option<SocketAddr>) -> Self {
        match target {
            TargetAddr::Domain(d, p) => Self {
                domain: Some(d.trim().trim_end_matches('.').to_ascii_lowercase()),
                dst_ip: None,
                dst_port: *p,
                is_udp: false,
                process_pid: None,
                process_name: None,
                process_path: None,
                src_addr,
            },
            TargetAddr::Ip(ip, p) => Self {
                domain: None,
                dst_ip: Some(*ip),
                dst_port: *p,
                is_udp: false,
                process_pid: None,
                process_name: None,
                process_path: None,
                src_addr,
            },
        }
    }

    pub fn populate_process_info(&mut self) {
        if self.process_name.is_some() || self.process_path.is_some() {
            return;
        }
        if let Some(src) = self.src_addr {
            if let Some(info) = process::find_process_by_local_addr(src) {
                self.process_pid = Some(info.pid);
                self.process_name = Some(info.name);
                self.process_path = (!info.path.is_empty()).then_some(info.path);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub target: String,
    pub matched_rule: String,
}

/// Incremental routing result supporting strict sequential evaluation without eager DNS leaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteStep {
    Matched(RouteDecision),
    /// Reached an explicit `,resolve` `IP-CIDR` rule with a domain target whose IP is not yet resolved.
    NeedsDnsResolve,
}

struct RouterSnapshot {
    mode: RoutingMode,
    selected_global: Option<String>,
    first_outbound: Option<String>,
    builtin: BuiltinRulesConfig,
    rules: Vec<CompiledRule>,
    has_process_rules: bool,
}

pub struct Router {
    inner: ArcSwap<RouterSnapshot>,
    builtin_db: ArcSwap<BuiltinRulesetDb>,
    local_search_domains: ArcSwap<Vec<String>>,
}

impl Router {
    pub fn from_config(cfg: &AppConfig) -> Result<Self> {
        Self::from_config_with_ruleset_dir(cfg, None)
    }

    pub fn from_config_with_ruleset_dir(
        cfg: &AppConfig,
        ruleset_dir: Option<&Path>,
    ) -> Result<Self> {
        let snapshot = compile_snapshot(cfg)?;
        let db = BuiltinRulesetDb::load_from_dir_or_embedded(ruleset_dir);
        Ok(Self {
            inner: ArcSwap::from_pointee(snapshot),
            builtin_db: ArcSwap::new(db),
            local_search_domains: ArcSwap::from_pointee(Vec::new()),
        })
    }

    /// Updates dynamic DHCP/VPN corporate search domains (e.g. `corp.example`) honored by
    /// Built-in Rule #1 (`PRIVATE-NET -> DIRECT`) strictly via zero-DNS suffix matching.
    pub fn update_local_search_domains(&self, domains: Vec<String>) {
        let cleaned: Vec<String> = domains
            .into_iter()
            .map(|d| {
                d.trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .filter(|d| !d.is_empty() && d != "local")
            .collect();
        self.local_search_domains.store(Arc::new(cleaned));
    }

    pub fn update_from_config(&self, cfg: &AppConfig) -> Result<()> {
        let snapshot = compile_snapshot(cfg)?;
        self.inner.store(Arc::new(snapshot));
        Ok(())
    }

    pub fn builtin_ruleset_status(&self) -> BuiltinRulesetStatus {
        self.builtin_db.load().status.clone()
    }

    pub fn swap_builtin_ruleset(&self, new_db: Arc<BuiltinRulesetDb>) -> BuiltinRulesetStatus {
        let st = new_db.status.clone();
        self.builtin_db.store(new_db);
        st
    }

    /// Evaluates ONLY the high-priority Built-in Rules (in `Rule` mode) without touching DNS.
    pub fn match_builtin_only(&self, ctx: &RouteContext) -> Option<RouteDecision> {
        let snap = self.inner.load();
        if snap.mode != RoutingMode::Rule {
            return None;
        }
        let norm_domain = ctx
            .domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        self.eval_builtin_rules(&snap.builtin, norm_domain.as_deref(), ctx)
    }

    fn eval_builtin_rules(
        &self,
        b: &BuiltinRulesConfig,
        norm_domain: Option<&str>,
        ctx: &RouteContext,
    ) -> Option<RouteDecision> {
        // 1. Private LAN, CGNAT & Dynamic Corporate Search-Domain Direct (zero DNS lookup)
        if b.private_direct {
            let is_search_match = norm_domain.map_or(false, |d| {
                let search = self.local_search_domains.load();
                search
                    .iter()
                    .any(|sd| d == sd.as_str() || d.ends_with(&format!(".{}", sd)))
            });
            if is_private_lan_target(norm_domain, ctx.dst_ip) || is_search_match {
                return Some(RouteDecision {
                    target: "DIRECT".to_string(),
                    matched_rule: "[内置] PRIVATE-NET,DIRECT".to_string(),
                });
            }
        }

        // 6 (UDP fast-path). QUIC (UDP :443) Reject
        if b.block_quic && ctx.is_udp && ctx.dst_port == 443 {
            return Some(RouteDecision {
                target: "REJECT".to_string(),
                matched_rule: "[内置] PROTOCOL,QUIC,REJECT".to_string(),
            });
        }

        if !b.reject_ads && !b.apple_cn_direct && !b.geosite_cn_direct && !b.geoip_cn_direct {
            return None;
        }

        let db = self.builtin_db.load();

        if let Some(d) = norm_domain {
            // 2. Ad & Tracker Blocking
            if b.reject_ads && db.matches_ads(d) {
                return Some(RouteDecision {
                    target: "REJECT".to_string(),
                    matched_rule: "[内置] GEOSITE,CATEGORY-ADS,REJECT".to_string(),
                });
            }
            // 3. Apple Mainland China CDN Direct
            if b.apple_cn_direct && db.apple_cn.matches(d) {
                return Some(RouteDecision {
                    target: "DIRECT".to_string(),
                    matched_rule: "[内置] GEOSITE,APPLE-CN,DIRECT".to_string(),
                });
            }
            // 4. Mainland China Domains Direct
            if b.geosite_cn_direct && is_explicit_cn_domain(d, &db) {
                return Some(RouteDecision {
                    target: "DIRECT".to_string(),
                    matched_rule: "[内置] GEOSITE,CN,DIRECT".to_string(),
                });
            }
        }

        // 5a. Apple APNs raw-IPv4 direct (`17.0.0.0/8` strictly when `ctx.domain.is_none()`):
        // iOS/macOS `apsd` connects to Apple Push courier IPs directly without DNS, and `17/8` is
        // outside `geoip-cn`. Gating on `ctx.domain.is_none()` guarantees domain-based overseas
        // Apple services (Apple Intelligence, Siri, Apple TV+, Private Relay) are never affected.
        if b.apple_cn_direct && ctx.domain.is_none() {
            if let Some(IpAddr::V4(v4)) = ctx.dst_ip {
                if v4.octets()[0] == 17 {
                    return Some(RouteDecision {
                        target: "DIRECT".to_string(),
                        matched_rule: "[内置] IP-CIDR,17.0.0.0/8,DIRECT (Apple APNs)".to_string(),
                    });
                }
            }
        }

        // 5b. Mainland China IP CIDR Direct (STRICT `no-resolve`: only matches when `ctx.dst_ip` is already present!)
        if b.geoip_cn_direct && ctx.domain.is_none() {
            if let Some(ip) = ctx.dst_ip {
                if db.geoip_cn.contains(ip) {
                    return Some(RouteDecision {
                        target: "DIRECT".to_string(),
                        matched_rule: "[内置] GEOIP,CN,DIRECT".to_string(),
                    });
                }
            }
        }

        None
    }

    /// Evaluates routing rules strictly in order, returning `RouteStep::NeedsDnsResolve` ONLY if
    /// evaluation passes all higher-priority rules and reaches an explicit `,resolve` `IP-CIDR` rule
    /// for a domain target whose IP is not yet known.
    pub fn route_step(&self, ctx: &mut RouteContext) -> RouteStep {
        self.eval_route(ctx, true)
    }

    pub fn route(&self, ctx: &mut RouteContext) -> RouteDecision {
        match self.eval_route(ctx, false) {
            RouteStep::Matched(dec) => dec,
            RouteStep::NeedsDnsResolve => unreachable!("allow_needs_resolve=false never requests DNS"),
        }
    }

    fn eval_route(&self, ctx: &mut RouteContext, allow_needs_resolve: bool) -> RouteStep {
        let snap = self.inner.load();
        if snap.mode == RoutingMode::Direct {
            return RouteStep::Matched(RouteDecision {
                target: "DIRECT".to_string(),
                matched_rule: "MODE:DIRECT".to_string(),
            });
        }

        // Built-in anti-loop & control-plane safety guard:
        // Loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) and link-local/multicast addresses
        // MUST NEVER fall into a remote proxy outbound even when `MODE:GLOBAL` or `FINAL,<Proxy>` is active!
        if is_loopback_or_local_only(ctx) {
            return RouteStep::Matched(RouteDecision {
                target: "DIRECT".to_string(),
                matched_rule: "LOOPBACK,DIRECT".to_string(),
            });
        }

        if snap.mode == RoutingMode::Global {
            let chosen = snap
                .selected_global
                .clone()
                .or_else(|| snap.first_outbound.clone())
                .unwrap_or_else(|| "DIRECT".to_string());
            return RouteStep::Matched(RouteDecision {
                target: chosen,
                matched_rule: "MODE:GLOBAL".to_string(),
            });
        }

        let norm_domain = ctx
            .domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());

        if snap.has_process_rules {
            ctx.populate_process_info();
        }

        // Unified ordered rule pipeline: custom rules above `BUILTIN-GROUP` override built-in
        // rulesets, while custom rules below `BUILTIN-GROUP` act as fallbacks before `FINAL`.
        for rule in &snap.rules {
            match rule {
                CompiledRule::BuiltinGroup => {
                    if let Some(builtin_dec) =
                        self.eval_builtin_rules(&snap.builtin, norm_domain.as_deref(), ctx)
                    {
                        return RouteStep::Matched(builtin_dec);
                    }
                }
                CompiledRule::Domain {
                    domain,
                    target,
                    raw,
                } => {
                    if norm_domain.as_deref() == Some(domain.as_str()) {
                        return RouteStep::Matched(RouteDecision {
                            target: target.clone(),
                            matched_rule: raw.clone(),
                        });
                    }
                }
                CompiledRule::DomainSuffix {
                    suffix,
                    dot_suffix,
                    target,
                    raw,
                } => {
                    if let Some(ref d) = norm_domain {
                        if d == suffix || d.ends_with(dot_suffix) {
                            return RouteStep::Matched(RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            });
                        }
                    }
                }
                CompiledRule::DomainKeyword {
                    keyword,
                    target,
                    raw,
                } => {
                    if let Some(ref d) = norm_domain {
                        if d.contains(keyword) {
                            return RouteStep::Matched(RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            });
                        }
                    }
                }
                CompiledRule::IpCidr {
                    net,
                    target,
                    raw,
                    resolve,
                } => {
                    if let Some(ip) = ctx.dst_ip {
                        if (ctx.domain.is_none() || *resolve) && net.contains(&ip) {
                            return RouteStep::Matched(RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            });
                        }
                    } else if allow_needs_resolve && *resolve && ctx.domain.is_some() {
                        return RouteStep::NeedsDnsResolve;
                    }
                }
                CompiledRule::ProcessName {
                    pattern,
                    target,
                    raw,
                } => {
                    if matches_process_name_or_surge_path(
                        pattern,
                        ctx.process_name.as_deref(),
                        ctx.process_path.as_deref(),
                    ) {
                        return RouteStep::Matched(RouteDecision {
                            target: target.clone(),
                            matched_rule: raw.clone(),
                        });
                    }
                }
                CompiledRule::ProcessPath {
                    pattern,
                    target,
                    raw,
                } => {
                    if let Some(ref actual_path) = ctx.process_path {
                        if matches_process_path(pattern, actual_path) {
                            return RouteStep::Matched(RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            });
                        }
                    }
                }
                CompiledRule::Final { target, raw } => {
                    return RouteStep::Matched(RouteDecision {
                        target: target.clone(),
                        matched_rule: raw.clone(),
                    });
                }
            }
        }

        RouteStep::Matched(RouteDecision {
            target: "DIRECT".to_string(),
            matched_rule: "FINAL,DIRECT".to_string(),
        })
    }
}

fn is_loopback_or_local_only(ctx: &RouteContext) -> bool {
    if let Some(ip) = ctx.dst_ip {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return true;
        }
        match ip {
            IpAddr::V4(v4) if v4.is_link_local() || v4.is_broadcast() => return true,
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => return true,
            _ => {}
        }
    }
    if let Some(ref d) = ctx.domain {
        let low = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if low == "localhost" || low == "ip6-localhost" || low.ends_with(".localhost") {
            return true;
        }
    }
    false
}

fn compile_snapshot(cfg: &AppConfig) -> Result<RouterSnapshot> {
    let mut rules = Vec::with_capacity(cfg.rules.len() + 1);
    let mut has_process_rules = false;
    let mut has_builtin_group = false;

    for line in &cfg.rules {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        if is_builtin_group_rule(raw) {
            if !has_builtin_group {
                rules.push(CompiledRule::BuiltinGroup);
                has_builtin_group = true;
            }
            continue;
        }
        let parts: Vec<&str> = raw.split(',').map(|s| s.trim()).collect();
        match parts.as_slice() {
            ["FINAL" | "MATCH", target, ..] => {
                rules.push(CompiledRule::Final {
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                });
            }
            ["DOMAIN", pat, target, ..] => {
                rules.push(CompiledRule::Domain {
                    domain: pat.trim_end_matches('.').to_ascii_lowercase(),
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                });
            }
            ["DOMAIN-SUFFIX", pat, target, ..] => {
                let s = pat
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                rules.push(CompiledRule::DomainSuffix {
                    dot_suffix: format!(".{}", s),
                    suffix: s,
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                });
            }
            ["DOMAIN-KEYWORD", pat, target, ..] => {
                rules.push(CompiledRule::DomainKeyword {
                    keyword: pat.to_ascii_lowercase(),
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                });
            }
            ["IP-CIDR" | "IP-CIDR6", pat, target, rest @ ..] => {
                let net: IpNet = pat
                    .parse()
                    .with_context(|| format!("无效的 IP-CIDR 网段 '{}' (规则: '{}')", pat, raw))?;
                let explicit_no_resolve = rest.iter().any(|s| s.eq_ignore_ascii_case("no-resolve"));
                let resolve = !explicit_no_resolve
                    && rest.iter().any(|s| s.eq_ignore_ascii_case("resolve"));
                rules.push(CompiledRule::IpCidr {
                    net,
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                    resolve,
                });
            }
            ["PROCESS-NAME", pat, target, ..] => {
                has_process_rules = true;
                rules.push(CompiledRule::ProcessName {
                    pattern: (*pat).to_string(),
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                });
            }
            ["PROCESS-PATH", pat, target, ..] => {
                has_process_rules = true;
                rules.push(CompiledRule::ProcessPath {
                    pattern: (*pat).to_string(),
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                });
            }
            _ => bail!("无法编译规则: '{}'", raw),
        }
    }

    // Backward compatibility: configs constructed programmatically without an explicit
    // `BUILTIN-GROUP` entry evaluate the built-in group at the top of the pipeline.
    if !has_builtin_group {
        rules.insert(0, CompiledRule::BuiltinGroup);
    }

    let first_outbound = cfg
        .outbounds
        .first()
        .map(|o| o.name().to_string())
        .or_else(|| cfg.subscriptions.first().map(|s| s.name.clone()));

    Ok(RouterSnapshot {
        mode: cfg.mode,
        selected_global: cfg.selected_global.clone(),
        first_outbound,
        builtin: cfg.builtin_rules.clone(),
        rules,
        has_process_rules,
    })
}

fn matches_process_name_or_surge_path(
    rule_pat: &str,
    proc_name: Option<&str>,
    proc_path: Option<&str>,
) -> bool {
    let trimmed = rule_pat.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Surge compatibility: if user writes a full path inside `PROCESS-NAME,/Applications/...`, match against `proc_path`!
    if trimmed.contains('/') {
        return proc_path
            .map(|actual| matches_process_path(trimmed, actual))
            .unwrap_or(false);
    }

    let needle = trimmed.to_ascii_lowercase();
    if let Some(name) = proc_name {
        let low = name.to_ascii_lowercase();
        let base = low.rsplit('/').next().unwrap_or(&low);
        if low == needle || base == needle {
            return true;
        }
    }
    if let Some(path) = proc_path {
        let bin_base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        if bin_base == needle {
            return true;
        }
        let app_disp = process::display_name_from_path(path).to_ascii_lowercase();
        if app_disp == needle {
            return true;
        }
    }
    false
}

/// Matches an executable path against `PROCESS-PATH` rule:
/// - Exact path: `/opt/homebrew/bin/curl`
/// - Directory / `.app` bundle prefix: `/Applications/Telegram.app/` or `/Applications/Telegram.app`
/// - Wildcard `*`: `/Applications/*.app/Contents/MacOS/*`
pub fn matches_process_path(rule_pat: &str, actual_path: &str) -> bool {
    let pat = rule_pat.trim();
    let actual = actual_path.trim();
    if pat.is_empty() || actual.is_empty() {
        return false;
    }
    if pat.contains('*') {
        return wildcard_match(pat.as_bytes(), actual.as_bytes());
    }
    if actual == pat {
        return true;
    }
    if pat.ends_with('/') {
        return actual.starts_with(pat);
    }
    if pat.ends_with(".app") {
        if let Some(rest) = actual.strip_prefix(pat) {
            return rest.starts_with('/');
        }
    }
    false
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while t < text.len() {
        if p < pat.len() && pat[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_idx = Some(p);
            match_idx = t;
            p += 1;
        } else if let Some(sp) = star_idx {
            p = sp + 1;
            match_idx += 1;
            t = match_idx;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_config::OutboundConfig;

    #[test]
    fn test_router_matching_and_priority() {
        let mut cfg = AppConfig::default();
        cfg.outbounds.push(OutboundConfig::Socks5 {
            name: "Proxy-A".to_string(),
            server: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            exit_ip: None,
            country_code: None,
            subscription_id: None,
            detour: None,
        });
        cfg.rules = vec![
            "DOMAIN,ads.google.com,REJECT".to_string(),
            "DOMAIN-SUFFIX,google.com,Proxy-A".to_string(),
            "DOMAIN-KEYWORD,github,Proxy-A".to_string(),
            "IP-CIDR,10.0.0.0/8,DIRECT".to_string(),
            "PROCESS-NAME,curl,Proxy-A".to_string(),
            "FINAL,DIRECT".to_string(),
        ];

        let router = Router::from_config(&cfg).unwrap();

        let mut c1 = RouteContext {
            domain: Some("ads.google.com".into()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(router.route(&mut c1).target, "REJECT");

        let mut c2 = RouteContext {
            domain: Some("mail.google.com".into()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(router.route(&mut c2).target, "Proxy-A");

        // Test `PROCESS-PATH` (.app bundle prefix + exact binary + Surge `/` inside `PROCESS-NAME`)
        cfg.rules.insert(
            0,
            "PROCESS-PATH,/Applications/Google Chrome.app/,Proxy-A".to_string(),
        );
        cfg.rules.insert(
            1,
            "PROCESS-PATH,/opt/homebrew/bin/*,REJECT".to_string(),
        );
        router.update_from_config(&cfg).unwrap();

        let mut c_chrome = RouteContext {
            domain: Some("example.org".into()),
            dst_port: 443,
            process_name: Some("Google Chrome".into()),
            process_path: Some(
                "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/Google Chrome Helper".into(),
            ),
            ..Default::default()
        };
        assert_eq!(router.route(&mut c_chrome).target, "Proxy-A");

        let mut c_brew = RouteContext {
            domain: Some("example.org".into()),
            dst_port: 443,
            process_name: Some("wget".into()),
            process_path: Some("/opt/homebrew/bin/wget".into()),
            ..Default::default()
        };
        assert_eq!(router.route(&mut c_brew).target, "REJECT");

        // Dynamic corporate DHCP search domains match Built-in Rule #1 (`PRIVATE-NET`) with zero DNS queries
        router.update_local_search_domains(vec!["corp.example".to_string()]);
        cfg.rules.push("FINAL,Proxy-A".to_string());
        cfg.rules.retain(|r| r != "FINAL,DIRECT");
        router.update_from_config(&cfg).unwrap();

        let mut c_corp = RouteContext {
            domain: Some("git.corp.example".into()),
            dst_port: 443,
            ..Default::default()
        };
        let dec_corp = router.route(&mut c_corp);
        assert_eq!(dec_corp.target, "DIRECT");
        assert_eq!(dec_corp.matched_rule, "[内置] PRIVATE-NET,DIRECT");

        let mut c_overseas = RouteContext {
            domain: Some("claude.ai".into()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(router.route(&mut c_overseas).target, "Proxy-A");
    }

    #[test]
    fn test_ip_cidr_zero_dns_leak_default_and_sequential_short_circuit() {
        let mut cfg = AppConfig::default();
        cfg.outbounds.push(OutboundConfig::Socks5 {
            name: "Proxy-A".to_string(),
            server: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            exit_ip: None,
            country_code: None,
            subscription_id: None,
            detour: None,
        });

        // 1. Default `IP-CIDR` (without `,resolve`) MUST NEVER trigger local DNS for any domain!
        cfg.rules = vec![
            "IP-CIDR,203.0.113.0/24,DIRECT".to_string(),
            "FINAL,Proxy-A".to_string(),
        ];
        let router = Router::from_config(&cfg).unwrap();

        let mut c_domain = RouteContext {
            domain: Some("claude.ai".into()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(
            router.route_step(&mut c_domain),
            RouteStep::Matched(RouteDecision {
                target: "Proxy-A".to_string(),
                matched_rule: "FINAL,Proxy-A".to_string(),
            })
        );

        let mut c_direct_ip = RouteContext {
            dst_ip: Some("203.0.113.42".parse().unwrap()),
            dst_port: 8080,
            ..Default::default()
        };
        assert_eq!(
            router.route_step(&mut c_direct_ip),
            RouteStep::Matched(RouteDecision {
                target: "DIRECT".to_string(),
                matched_rule: "IP-CIDR,203.0.113.0/24,DIRECT".to_string(),
            })
        );

        // 2. Explicit `,resolve` CIDR STILL short-circuits on earlier rules (zero DNS for `openai.com`),
        //    and only requests DNS when evaluation genuinely reaches the `,resolve` CIDR rule!
        cfg.rules = vec![
            "DOMAIN-SUFFIX,openai.com,Proxy-A".to_string(),
            "IP-CIDR,203.0.113.0/24,DIRECT,resolve".to_string(),
            "FINAL,Proxy-A".to_string(),
        ];
        router.update_from_config(&cfg).unwrap();

        let mut c_before = RouteContext {
            domain: Some("api.openai.com".into()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(
            router.route_step(&mut c_before),
            RouteStep::Matched(RouteDecision {
                target: "Proxy-A".to_string(),
                matched_rule: "DOMAIN-SUFFIX,openai.com,Proxy-A".to_string(),
            })
        );

        let mut c_needs_dns = RouteContext {
            domain: Some("svc.example.org".into()),
            dst_port: 8080,
            ..Default::default()
        };
        assert_eq!(
            router.route_step(&mut c_needs_dns),
            RouteStep::NeedsDnsResolve
        );

        c_needs_dns.dst_ip = Some("203.0.113.99".parse().unwrap());
        assert_eq!(router.route(&mut c_needs_dns).target, "DIRECT");

        c_needs_dns.dst_ip = Some("198.51.100.77".parse().unwrap());
        assert_eq!(router.route(&mut c_needs_dns).target, "Proxy-A");
    }

    #[test]
    fn test_unified_pipeline_builtin_group_priority_override_and_loopback_guard() {
        let mut cfg = AppConfig::default();
        cfg.outbounds.push(OutboundConfig::Socks5 {
            name: "Proxy-A".to_string(),
            server: "198.51.100.10".to_string(),
            port: 1080,
            username: None,
            password: None,
            exit_ip: None,
            country_code: None,
            subscription_id: None,
            detour: None,
        });

        // Custom rules placed ABOVE `BUILTIN-GROUP` MUST override built-in rules
        // (e.g. overriding PRIVATE-NET for a specific process or GEOSITE,CN for a .cn domain),
        // while custom rules BELOW `BUILTIN-GROUP` only match traffic that passed through `BUILTIN-GROUP`.
        cfg.rules = vec![
            "DOMAIN,localhost,Proxy-A".to_string(),
            "PROCESS-NAME,ExampleHelper,REJECT".to_string(),
            "DOMAIN,override.cn,Proxy-A".to_string(),
            "BUILTIN-GROUP".to_string(),
            "DOMAIN,fallback.cn,Proxy-A".to_string(),
            "DOMAIN-SUFFIX,example.org,Proxy-A".to_string(),
            "FINAL,DIRECT".to_string(),
        ];

        let router = Router::from_config(&cfg).unwrap();

        // 1. Loopback protection ALWAYS runs before any user rule (anti-loop safety invariant)
        let mut c_loopback = RouteContext {
            domain: Some("localhost".into()),
            dst_port: 8080,
            ..Default::default()
        };
        let dec_loop = router.route(&mut c_loopback);
        assert_eq!(dec_loop.target, "DIRECT");
        assert_eq!(dec_loop.matched_rule, "LOOPBACK,DIRECT");

        // 2. Process rule ABOVE `BUILTIN-GROUP` overrides built-in `PRIVATE-NET,DIRECT`
        let mut c_lan_reject = RouteContext {
            dst_ip: Some("192.168.1.50".parse().unwrap()),
            dst_port: 7000,
            process_name: Some("ExampleHelper".into()),
            ..Default::default()
        };
        let dec_lan_reject = router.route(&mut c_lan_reject);
        assert_eq!(dec_lan_reject.target, "REJECT");
        assert_eq!(
            dec_lan_reject.matched_rule,
            "PROCESS-NAME,ExampleHelper,REJECT"
        );

        // 3. Other LAN traffic still hits `PRIVATE-NET,DIRECT` inside `BUILTIN-GROUP`
        let mut c_lan_other = RouteContext {
            dst_ip: Some("192.168.1.50".parse().unwrap()),
            dst_port: 7000,
            process_name: Some("OtherApp".into()),
            ..Default::default()
        };
        let dec_lan_other = router.route(&mut c_lan_other);
        assert_eq!(dec_lan_other.target, "DIRECT");
        assert_eq!(dec_lan_other.matched_rule, "[内置] PRIVATE-NET,DIRECT");

        // 4. `.cn` domain rule ABOVE `BUILTIN-GROUP` overrides built-in `GEOSITE,CN,DIRECT`
        let mut c_cn_above = RouteContext {
            domain: Some("override.cn".into()),
            dst_port: 443,
            ..Default::default()
        };
        let dec_cn_above = router.route(&mut c_cn_above);
        assert_eq!(dec_cn_above.target, "Proxy-A");
        assert_eq!(dec_cn_above.matched_rule, "DOMAIN,override.cn,Proxy-A");

        // 5. `.cn` domain rule BELOW `BUILTIN-GROUP` is caught earlier by `BUILTIN-GROUP` (`GEOSITE,CN,DIRECT`)
        let mut c_cn_below = RouteContext {
            domain: Some("fallback.cn".into()),
            dst_port: 443,
            ..Default::default()
        };
        let dec_cn_below = router.route(&mut c_cn_below);
        assert_eq!(dec_cn_below.target, "DIRECT");
        assert_eq!(dec_cn_below.matched_rule, "[内置] GEOSITE,CN,DIRECT");

        // 6. Non-CN domain passes through `BUILTIN-GROUP` and hits custom rule BELOW it
        let mut c_overseas_below = RouteContext {
            domain: Some("docs.example.org".into()),
            dst_port: 443,
            ..Default::default()
        };
        let dec_overseas = router.route(&mut c_overseas_below);
        assert_eq!(dec_overseas.target, "Proxy-A");
        assert_eq!(
            dec_overseas.matched_rule,
            "DOMAIN-SUFFIX,example.org,Proxy-A"
        );
    }

    #[test]
    fn test_apple_apns_raw_ipv4_direct_without_affecting_overseas_apple_domains() {
        let mut cfg = AppConfig::default();
        cfg.builtin_rules.apple_cn_direct = true;
        cfg.rules = vec!["BUILTIN-GROUP".to_string(), "FINAL,Proxy-A".to_string()];
        let router = Router::from_config(&cfg).unwrap();

        // Raw IPv4 APNs connection (no domain) -> DIRECT
        let mut raw_apns = RouteContext {
            domain: None,
            dst_ip: Some("17.188.171.31".parse().unwrap()),
            dst_port: 443,
            ..Default::default()
        };
        let dec_apns = router.route(&mut raw_apns);
        assert_eq!(dec_apns.target, "DIRECT");
        assert!(dec_apns.matched_rule.contains("17.0.0.0/8"));

        // Overseas Apple domain (even if resolved to a 17.x IP) MUST stay proxied
        let mut siri = RouteContext {
            domain: Some("guzzoni.apple.com".into()),
            dst_ip: Some("17.188.171.31".parse().unwrap()),
            dst_port: 443,
            ..Default::default()
        };
        let dec_siri = router.route(&mut siri);
        assert_eq!(dec_siri.target, "Proxy-A");

        // Disabled `apple_cn_direct` -> raw 17.x follows FINAL
        cfg.builtin_rules.apple_cn_direct = false;
        let router_off = Router::from_config(&cfg).unwrap();
        let mut raw_apns_off = RouteContext {
            domain: None,
            dst_ip: Some("17.188.171.31".parse().unwrap()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(router_off.route(&mut raw_apns_off).target, "Proxy-A");
    }
}
