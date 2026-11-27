pub mod process;

use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use core_config::{AppConfig, RoutingMode, SubInternalRule, TargetAddr};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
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
        no_resolve: bool,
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
                process_pid: None,
                process_name: None,
                process_path: None,
                src_addr,
            },
            TargetAddr::Ip(ip, p) => Self {
                domain: None,
                dst_ip: Some(*ip),
                dst_port: *p,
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
                self.process_path = Some(info.path);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub target: String,
    pub matched_rule: String,
}

struct RouterSnapshot {
    mode: RoutingMode,
    selected_global: Option<String>,
    first_outbound: Option<String>,
    rules: Vec<CompiledRule>,
    has_process_rules: bool,
    has_resolvable_public_cidr: bool,
}

pub struct Router {
    inner: ArcSwap<RouterSnapshot>,
}

impl Router {
    pub fn from_config(cfg: &AppConfig) -> Result<Self> {
        let snapshot = compile_snapshot(cfg)?;
        Ok(Self {
            inner: ArcSwap::from_pointee(snapshot),
        })
    }

    pub fn update_from_config(&self, cfg: &AppConfig) -> Result<()> {
        let snapshot = compile_snapshot(cfg)?;
        self.inner.store(Arc::new(snapshot));
        Ok(())
    }

    /// Returns `true` if the active ruleset contains at least one public `IP-CIDR` rule without `no-resolve`
    /// (private RFC1918/loopback CIDRs never trigger local DNS resolution on domain requests).
    pub fn has_resolvable_public_cidr_rules(&self) -> bool {
        let snap = self.inner.load();
        snap.mode == RoutingMode::Rule && snap.has_resolvable_public_cidr
    }

    pub fn route(&self, ctx: &mut RouteContext) -> RouteDecision {
        let snap = self.inner.load();
        if snap.mode == RoutingMode::Direct {
            return RouteDecision {
                target: "DIRECT".to_string(),
                matched_rule: "MODE:DIRECT".to_string(),
            };
        }

        // Built-in anti-loop & control-plane safety guard:
        // Loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) and link-local/multicast addresses
        // MUST NEVER fall into a remote proxy outbound even when `MODE:GLOBAL` or `FINAL,<Proxy>` is active!
        if is_loopback_or_local_only(ctx) {
            return RouteDecision {
                target: "DIRECT".to_string(),
                matched_rule: "LOOPBACK,DIRECT".to_string(),
            };
        }

        if snap.mode == RoutingMode::Global {
            let chosen = snap
                .selected_global
                .clone()
                .or_else(|| snap.first_outbound.clone())
                .unwrap_or_else(|| "DIRECT".to_string());
            return RouteDecision {
                target: chosen,
                matched_rule: "MODE:GLOBAL".to_string(),
            };
        }

        if snap.has_process_rules {
            ctx.populate_process_info();
        }

        let norm_domain = ctx
            .domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());

        for rule in &snap.rules {
            match rule {
                CompiledRule::Domain {
                    domain,
                    target,
                    raw,
                } => {
                    if norm_domain.as_deref() == Some(domain.as_str()) {
                        return RouteDecision {
                            target: target.clone(),
                            matched_rule: raw.clone(),
                        };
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
                            return RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            };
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
                            return RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            };
                        }
                    }
                }
                CompiledRule::IpCidr {
                    net, target, raw, ..
                } => {
                    if let Some(ip) = ctx.dst_ip {
                        if net.contains(&ip) {
                            return RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            };
                        }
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
                        return RouteDecision {
                            target: target.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                CompiledRule::ProcessPath {
                    pattern,
                    target,
                    raw,
                } => {
                    if let Some(ref actual_path) = ctx.process_path {
                        if matches_process_path(pattern, actual_path) {
                            return RouteDecision {
                                target: target.clone(),
                                matched_rule: raw.clone(),
                            };
                        }
                    }
                }
                CompiledRule::Final { target, raw } => {
                    return RouteDecision {
                        target: target.clone(),
                        matched_rule: raw.clone(),
                    };
                }
            }
        }

        RouteDecision {
            target: "DIRECT".to_string(),
            matched_rule: "FINAL,DIRECT".to_string(),
        }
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

fn is_private_or_special_net(net: &IpNet) -> bool {
    match net.addr() {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn compile_snapshot(cfg: &AppConfig) -> Result<RouterSnapshot> {
    let mut rules = Vec::with_capacity(cfg.rules.len());
    let mut has_process_rules = false;
    let mut has_resolvable_public_cidr = false;

    for line in &cfg.rules {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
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
                let no_resolve = rest.iter().any(|s| s.eq_ignore_ascii_case("no-resolve"));
                if !no_resolve && !is_private_or_special_net(&net) {
                    has_resolvable_public_cidr = true;
                }
                rules.push(CompiledRule::IpCidr {
                    net,
                    target: (*target).to_string(),
                    raw: raw.to_string(),
                    no_resolve,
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

    let first_outbound = cfg
        .outbounds
        .first()
        .map(|o| o.name().to_string())
        .or_else(|| cfg.subscriptions.first().map(|s| s.name.clone()));

    Ok(RouterSnapshot {
        mode: cfg.mode,
        selected_global: cfg.selected_global.clone(),
        first_outbound,
        rules,
        has_process_rules,
        has_resolvable_public_cidr,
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
    }
}
