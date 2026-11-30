pub mod dialer;
pub mod http;
pub mod reality;
pub mod shadowsocks;
pub mod socks5;
pub mod trojan;
pub mod vision;
pub mod vless;

use crate::dialer::ProtectedDialer;
use crate::http::HttpOutbound;
use crate::shadowsocks::ShadowsocksOutbound;
use crate::socks5::Socks5Outbound;
use crate::trojan::TrojanOutbound;
use crate::vless::VlessOutbound;
use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use core_config::{OutboundConfig, SubDefaultMode, SubscriptionConfig, TargetAddr};
use core_dns::DnsEngine;
use core_router::{compile_sub_rules, CompiledSubRule};
use futures::future::join_all;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;

pub trait AsyncProxyStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> AsyncProxyStream for T {}

pub type BoxedStream = Box<dyn AsyncProxyStream>;

/// Internal transport hook allowing `VisionStream` to switch `RealityTlsStream` into
/// zero-copy raw TCP splice mode upon receiving `CommandPaddingDirect (0x02)`.
pub trait VisionTransportStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {
    fn switch_read_to_direct_raw(&mut self) {}
}

impl VisionTransportStream for tokio::net::TcpStream {}
impl VisionTransportStream for tokio::io::DuplexStream {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync> VisionTransportStream
    for tokio_rustls::client::TlsStream<S>
{
}
impl VisionTransportStream for BoxedStream {}
impl VisionTransportStream for Box<dyn VisionTransportStream> {
    fn switch_read_to_direct_raw(&mut self) {
        (**self).switch_read_to_direct_raw();
    }
}

#[async_trait]
pub trait OutboundHandler: Send + Sync {
    fn name(&self) -> &str;
    fn protocol(&self) -> &'static str;
    fn server_addr(&self) -> Option<&TargetAddr> {
        None
    }
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream>;
    async fn connect_tcp_over_stream(
        &self,
        transport: BoxedStream,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let _ = (transport, target);
        bail!("协议 '{}' 不支持链式流承载", self.protocol())
    }
}

/// Emitted whenever a chained proxy's `detour` jump host is unreachable and automatically
/// falls back to direct physical connection (`30s` circuit-breaker cooldown).
#[derive(Debug, Clone)]
pub struct RelayFallbackNotice {
    pub owner_is_sub: bool,
    pub owner_id: String,
    pub owner_name: String,
    pub detour_name: String,
    pub error_summary: String,
    pub from_cooldown: bool,
}

pub type RelayFallbackCallback = Arc<dyn Fn(RelayFallbackNotice) + Send + Sync>;

#[derive(Debug, Clone)]
struct RelayCooldownEntry {
    until: Instant,
    last_error: String,
}

const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const RELAY_COOLDOWN_DURATION: Duration = Duration::from_secs(30);
const MAX_CHAIN_DEPTH: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeProbeResult {
    /// Balanced single-RTT warm HTTP latency (Surge-style, eliminates TLS/REALITY handshake overhead).
    pub latency_ms: u64,
    /// Full cold-start end-to-end TTFB (TCP + TLS/REALITY/WS handshake + first HTTP response).
    #[serde(default)]
    pub real_latency_ms: u64,
    pub exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub colo: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeRuntimeTelemetry {
    /// Balanced single-RTT warm HTTP latency (default display & fair cross-protocol ranking).
    pub latency_ms: Option<u64>,
    /// Full cold-start end-to-end TTFB ("真实延迟").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_latency_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub consecutive_failures: u32,
}

pub struct DirectOutbound {
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
}

impl DirectOutbound {
    pub fn new(dialer: Arc<ProtectedDialer>, dns: Arc<DnsEngine>) -> Self {
        Self { dialer, dns }
    }
}

#[async_trait]
impl OutboundHandler for DirectOutbound {
    fn name(&self) -> &str {
        "DIRECT"
    }

    fn protocol(&self) -> &'static str {
        "direct"
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let stream = self.dialer.dial_tcp_direct_target(target, &self.dns).await?;
        Ok(Box::new(stream))
    }
}

pub struct RejectOutbound;

#[async_trait]
impl OutboundHandler for RejectOutbound {
    fn name(&self) -> &str {
        "REJECT"
    }

    fn protocol(&self) -> &'static str {
        "reject"
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        bail!("连接已被规则 REJECT 拦截: {}", target)
    }
}

/// Encapsulated runtime representation of a single Subscription Sub-Router.
pub struct SubscriptionRuntime {
    pub config: SubscriptionConfig,
    pub compiled_rules: Vec<CompiledSubRule>,
    pub has_process_rules: bool,
    pub node_order: Vec<String>,
    pub nodes: HashMap<String, Arc<dyn OutboundHandler>>,
    pub persisted_countries: HashMap<String, Option<String>>,
    pub server_endpoints: Vec<(String, u16)>,
}

struct OutboundTable {
    top_nodes: HashMap<String, Arc<dyn OutboundHandler>>,
    top_server_endpoints: HashMap<String, (String, u16)>,
    top_detours: HashMap<String, String>,
    subs_by_name: HashMap<String, Arc<SubscriptionRuntime>>,
    subs_by_id: HashMap<String, Arc<SubscriptionRuntime>>,
}

pub struct OutboundManager {
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
    table: ArcSwap<OutboundTable>,
    telemetry: Arc<RwLock<HashMap<String, NodeRuntimeTelemetry>>>,
    sub_sticky_best: Arc<RwLock<HashMap<String, String>>>,
    sub_sticky_region: Arc<RwLock<HashMap<String, String>>>,
    relay_cooldowns: RwLock<HashMap<String, RelayCooldownEntry>>,
    fallback_hook: RwLock<Option<RelayFallbackCallback>>,
}

impl OutboundManager {
    pub fn new(
        top_configs: &[OutboundConfig],
        subscriptions: &[SubscriptionConfig],
        dialer: Arc<ProtectedDialer>,
        dns: Arc<DnsEngine>,
    ) -> Result<Self> {
        let table = build_outbound_table(top_configs, subscriptions, &dialer, &dns)?;
        let mut init_tel = HashMap::new();
        seed_persisted_geo(top_configs, subscriptions, &mut init_tel);

        Ok(Self {
            dialer,
            dns,
            table: ArcSwap::from_pointee(table),
            telemetry: Arc::new(RwLock::new(init_tel)),
            sub_sticky_best: Arc::new(RwLock::new(HashMap::new())),
            sub_sticky_region: Arc::new(RwLock::new(HashMap::new())),
            relay_cooldowns: RwLock::new(HashMap::new()),
            fallback_hook: RwLock::new(None),
        })
    }

    pub fn set_relay_fallback_hook(&self, cb: RelayFallbackCallback) {
        *self.fallback_hook.write() = Some(cb);
    }

    pub fn clear_relay_cooldowns(&self) {
        self.relay_cooldowns.write().clear();
    }

    pub fn clear_relay_cooldown_for_pair(&self, owner_name: &str, detour_name: &str) {
        let key = format!("{}->{}", owner_name, detour_name);
        self.relay_cooldowns.write().remove(&key);
    }

    pub fn reload(
        &self,
        top_configs: &[OutboundConfig],
        subscriptions: &[SubscriptionConfig],
    ) -> Result<()> {
        let table = build_outbound_table(top_configs, subscriptions, &self.dialer, &self.dns)?;
        {
            let mut tel = self.telemetry.write();
            tel.retain(|k, _| key_still_exists(k, &table));
            seed_persisted_geo(top_configs, subscriptions, &mut tel);
        }
        {
            let mut sticky = self.sub_sticky_best.write();
            sticky.retain(|sub_id, chosen| {
                table
                    .subs_by_id
                    .get(sub_id)
                    .map(|s| s.nodes.contains_key(chosen))
                    .unwrap_or(false)
            });
        }
        {
            let mut r_sticky = self.sub_sticky_region.write();
            r_sticky.retain(|rkey, chosen| {
                rkey.split_once("::")
                    .and_then(|(sub_id, _)| table.subs_by_id.get(sub_id))
                    .map(|s| s.nodes.contains_key(chosen))
                    .unwrap_or(false)
            });
        }
        // Reset relay circuit-breaker cooldowns on config reload so newly edited jump hosts are tried immediately
        self.relay_cooldowns.write().clear();
        self.table.store(Arc::new(table));
        Ok(())
    }

    pub fn dialer(&self) -> &Arc<ProtectedDialer> {
        &self.dialer
    }

    pub fn top_node_key(name: &str) -> String {
        format!("top::{}", name)
    }

    pub fn sub_node_key(sub_id: &str, node_name: &str) -> String {
        format!("sub::{}::{}", sub_id, node_name)
    }

    pub fn telemetry_snapshot(&self) -> HashMap<String, NodeRuntimeTelemetry> {
        self.telemetry.read().clone()
    }

    pub fn get_top_node(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.table.load().top_nodes.get(name).cloned()
    }

    pub fn get_top_detour(&self, name: &str) -> Option<String> {
        self.table.load().top_detours.get(name).cloned()
    }

    /// Connects to `target` via `handler`, optionally chaining through `detour_name` (another
    /// top-level standalone node or subscription).
    ///
    /// If `detour_name` fails or exceeds `4s`, enters a `30s` cooldown, emits `RelayFallbackNotice`,
    /// and transparently falls back to direct physical connection so user traffic stays online!
    #[allow(clippy::too_many_arguments)]
    pub fn connect_handler_with_detour<'a>(
        &'a self,
        owner_is_sub: bool,
        owner_id: &'a str,
        owner_name: &'a str,
        display_leaf: &'a str,
        handler: &'a Arc<dyn OutboundHandler>,
        detour_opt: Option<&'a str>,
        target: &'a TargetAddr,
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(BoxedStream, String)>> + Send + 'a>,
    > {
        Box::pin(async move {
            let Some(detour_name) = detour_opt.map(str::trim).filter(|s| !s.is_empty()) else {
                let s = handler.connect_tcp(target).await?;
                return Ok((s, display_leaf.to_string()));
            };

            if depth >= MAX_CHAIN_DEPTH {
                bail!("链式代理跳板层级超过最大深度 ({})", MAX_CHAIN_DEPTH);
            }

            let Some(server_addr) = handler.server_addr() else {
                let s = handler.connect_tcp(target).await?;
                return Ok((s, display_leaf.to_string()));
            };

            let ckey = format!("{}->{}", owner_name, detour_name);
            let active_cooldown_err = {
                let mut guard = self.relay_cooldowns.write();
                if let Some(entry) = guard.get(&ckey) {
                    if Instant::now() < entry.until {
                        Some(entry.last_error.clone())
                    } else {
                        guard.remove(&ckey);
                        None
                    }
                } else {
                    None
                }
            };

            if let Some(prev_err) = active_cooldown_err {
                self.emit_fallback_notice(RelayFallbackNotice {
                    owner_is_sub,
                    owner_id: owner_id.to_string(),
                    owner_name: owner_name.to_string(),
                    detour_name: detour_name.to_string(),
                    error_summary: prev_err,
                    from_cooldown: true,
                });
                let direct_stream = handler
                    .connect_tcp(target)
                    .await
                    .with_context(|| format!("跳板 '{}' 冷却降级期间直连 '{}' 也失败", detour_name, display_leaf))?;
                return Ok((
                    direct_stream,
                    format!("DIRECT (跳板降级) → {}", display_leaf),
                ));
            }

            let relay_attempt = tokio::time::timeout(
                RELAY_CONNECT_TIMEOUT,
                self.dial_via_first_class_relay(detour_name, server_addr, depth + 1),
            )
            .await;

            match relay_attempt {
                Ok(Ok((relay_stream, relay_label))) => {
                    self.relay_cooldowns.write().remove(&ckey);
                    let s = handler
                        .connect_tcp_over_stream(relay_stream, target)
                        .await
                        .with_context(|| {
                            format!(
                                "经前置跳板 '{}' 连接落地节点 '{}' 协议握手失败",
                                relay_label, display_leaf
                            )
                        })?;
                    Ok((s, format!("{} → {}", relay_label, display_leaf)))
                }
                Ok(Err(e)) => {
                    let summary = format!("{:#}", e);
                    self.enter_cooldown_and_notify(
                        &ckey,
                        owner_is_sub,
                        owner_id,
                        owner_name,
                        detour_name,
                        summary,
                    );
                    let direct_stream = handler.connect_tcp(target).await.with_context(|| {
                        format!(
                            "前置跳板 '{}' 不可用且直连落地节点 '{}' 也失败",
                            detour_name, display_leaf
                        )
                    })?;
                    Ok((
                        direct_stream,
                        format!("DIRECT (跳板降级) → {}", display_leaf),
                    ))
                }
                Err(_) => {
                    let summary = format!("连接跳板 '{}' 超时 ({}s)", detour_name, RELAY_CONNECT_TIMEOUT.as_secs());
                    self.enter_cooldown_and_notify(
                        &ckey,
                        owner_is_sub,
                        owner_id,
                        owner_name,
                        detour_name,
                        summary,
                    );
                    let direct_stream = handler.connect_tcp(target).await.with_context(|| {
                        format!(
                            "前置跳板 '{}' 超时且直连落地节点 '{}' 也失败",
                            detour_name, display_leaf
                        )
                    })?;
                    Ok((
                        direct_stream,
                        format!("DIRECT (跳板降级) → {}", display_leaf),
                    ))
                }
            }
        })
    }

    fn enter_cooldown_and_notify(
        &self,
        ckey: &str,
        owner_is_sub: bool,
        owner_id: &str,
        owner_name: &str,
        detour_name: &str,
        error_summary: String,
    ) {
        self.relay_cooldowns.write().insert(
            ckey.to_string(),
            RelayCooldownEntry {
                until: Instant::now() + RELAY_COOLDOWN_DURATION,
                last_error: error_summary.clone(),
            },
        );
        self.emit_fallback_notice(RelayFallbackNotice {
            owner_is_sub,
            owner_id: owner_id.to_string(),
            owner_name: owner_name.to_string(),
            detour_name: detour_name.to_string(),
            error_summary,
            from_cooldown: false,
        });
    }

    fn emit_fallback_notice(&self, notice: RelayFallbackNotice) {
        let cb = self.fallback_hook.read().clone();
        if let Some(f) = cb {
            f(notice);
        }
    }

    /// Dials `target` (the next hop's server `(host, port)`) through a first-class jump proxy `peer_name`.
    fn dial_via_first_class_relay<'a>(
        &'a self,
        peer_name: &'a str,
        target: &'a TargetAddr,
        depth: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(BoxedStream, String)>> + Send + 'a>,
    > {
        Box::pin(async move {
            if depth > MAX_CHAIN_DEPTH {
                bail!("链式代理跳板层级超过最大深度 ({})", MAX_CHAIN_DEPTH);
            }
            if matches!(peer_name, "DIRECT" | "REJECT") {
                bail!("非法的前置跳板目标: {}", peer_name);
            }

            if let Some(handler) = self.get_top_node(peer_name) {
                let next_detour = self.get_top_detour(peer_name);
                let top_key = Self::top_node_key(peer_name);
                match self
                    .connect_handler_with_detour(
                        false,
                        &top_key,
                        peer_name,
                        peer_name,
                        &handler,
                        next_detour.as_deref(),
                        target,
                        depth,
                    )
                    .await
                {
                    Ok(res) => {
                        self.mark_node_success(&top_key);
                        return Ok(res);
                    }
                    Err(e) => {
                        self.mark_node_failure(&top_key);
                        return Err(e);
                    }
                }
            }

            if let Some(sub) = self.get_subscription_by_name(peer_name) {
                let next_detour = sub
                    .config
                    .detour
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let candidates: Vec<(Arc<dyn OutboundHandler>, String)> =
                    if sub.config.default_mode == SubDefaultMode::AutoFastest {
                        self.pick_sub_fastest_candidates(&sub, 2)
                    } else {
                        let (h, _) = self.pick_sub_default_node(&sub)?;
                        let n = h.name().to_string();
                        vec![(h, n)]
                    };

                if candidates.is_empty() {
                    bail!("跳板订阅 '{}' 内无可用节点", peer_name);
                }

                let mut last_err = None;
                for (h, chosen_name) in candidates {
                    let sub_key = Self::sub_node_key(&sub.config.id, &chosen_name);
                    let leaf_label = format!("{} ({})", sub.config.name, chosen_name);
                    match self
                        .connect_handler_with_detour(
                            true,
                            &sub.config.id,
                            &sub.config.name,
                            &leaf_label,
                            &h,
                            next_detour,
                            target,
                            depth,
                        )
                        .await
                    {
                        Ok((s, full_label)) => {
                            self.mark_node_success(&sub_key);
                            if sub.config.default_mode == SubDefaultMode::AutoFastest {
                                self.set_sub_sticky_winner(&sub.config.id, &chosen_name);
                            }
                            return Ok((s, full_label));
                        }
                        Err(e) => {
                            self.mark_node_failure(&sub_key);
                            last_err = Some(e);
                        }
                    }
                }
                return Err(last_err.unwrap_or_else(|| anyhow!("跳板订阅 '{}' 连接失败", peer_name)));
            }

            bail!("未找到前置跳板节点或订阅: '{}'", peer_name)
        })
    }

    pub fn get_subscription_by_name(&self, name: &str) -> Option<Arc<SubscriptionRuntime>> {
        self.table.load().subs_by_name.get(name).cloned()
    }

    pub fn get_subscription_by_id(&self, id: &str) -> Option<Arc<SubscriptionRuntime>> {
        self.table.load().subs_by_id.get(id).cloned()
    }

    /// Returns `true` if `target` directly addresses the upstream proxy server `(host, port)` of
    /// `chosen_outbound` (or any upstream proxy server in the table), preventing proxy-into-self loops
    /// when `FINAL` or `MODE:GLOBAL` points to a non-DIRECT outbound.
    pub fn is_proxy_server_endpoint(&self, chosen_outbound: &str, target: &TargetAddr) -> bool {
        if matches!(chosen_outbound, "DIRECT" | "REJECT") {
            return false;
        }
        let dst_host = target
            .host_str()
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let dst_port = target.port();

        let guard = self.table.load();
        if let Some((svr_host, svr_port)) = guard.top_server_endpoints.get(chosen_outbound) {
            if *svr_port == dst_port && svr_host == &dst_host {
                return true;
            }
        }
        if let Some(sub) = guard.subs_by_name.get(chosen_outbound) {
            if sub
                .server_endpoints
                .iter()
                .any(|(h, p)| *p == dst_port && h == &dst_host)
            {
                return true;
            }
        }
        false
    }

    /// Collects all unique public IPv4 upstream proxy server addresses (from both standalone
    /// `outbounds` and `subscriptions`) plus built-in bootstrap DNS IPs so TUN mode can install
    /// explicit `/32` direct gateway bypass routes alongside `-ifscope` socket binding.
    pub fn collect_upstream_ipv4_servers(&self) -> Vec<std::net::Ipv4Addr> {
        use std::collections::HashSet;
        use std::net::Ipv4Addr;

        let mut set = HashSet::new();
        // Built-in DoH / UDP bootstrap resolvers used to resolve domain-based proxy nodes
        set.insert(Ipv4Addr::new(223, 5, 5, 5));
        set.insert(Ipv4Addr::new(223, 6, 6, 6));
        set.insert(Ipv4Addr::new(1, 12, 12, 12));
        set.insert(Ipv4Addr::new(119, 29, 29, 29));

        let guard = self.table.load();
        for (host, _) in guard.top_server_endpoints.values() {
            if let Ok(v4) = host.trim().parse::<Ipv4Addr>() {
                set.insert(v4);
            }
        }
        for sub in guard.subs_by_id.values() {
            for (host, _) in &sub.server_endpoints {
                if let Ok(v4) = host.trim().parse::<Ipv4Addr>() {
                    set.insert(v4);
                }
            }
        }

        let mut out: Vec<Ipv4Addr> = set.into_iter().collect();
        out.sort();
        out
    }

    pub fn mark_node_success(&self, key: &str) {
        let mut guard = self.telemetry.write();
        let entry = guard.entry(key.to_string()).or_default();
        entry.consecutive_failures = 0;
    }

    pub fn mark_node_failure(&self, key: &str) {
        let mut guard = self.telemetry.write();
        let entry = guard.entry(key.to_string()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
    }

    pub fn is_sub_node_healthy(&self, sub_id: &str, node_name: &str) -> bool {
        let key = Self::sub_node_key(sub_id, node_name);
        self.telemetry
            .read()
            .get(&key)
            .map(|t| t.consecutive_failures < 2)
            .unwrap_or(true)
    }

    /// Returns the best known ISO country code for a node inside `sub_id`
    /// (live probed `country_code` -> persisted `country_code` -> name fallback).
    pub fn effective_sub_node_country(&self, sub_id: &str, node_name: &str) -> Option<String> {
        let key = Self::sub_node_key(sub_id, node_name);
        if let Some(cc) = self
            .telemetry
            .read()
            .get(&key)
            .and_then(|t| t.country_code.clone())
        {
            return Some(cc);
        }
        let guard = self.table.load();
        if let Some(sub) = guard.subs_by_id.get(sub_id) {
            if let Some(Some(cc)) = sub.persisted_countries.get(node_name) {
                return Some(cc.clone());
            }
        }
        core_config::region::infer_country_from_name(node_name)
    }

    /// Picks the active default exit node for a Subscription (`AutoFastest` vs `Manual`).
    pub fn pick_sub_default_node(
        &self,
        sub: &SubscriptionRuntime,
    ) -> Result<(Arc<dyn OutboundHandler>, String)> {
        if sub.node_order.is_empty() {
            bail!("订阅 '{}' 内部没有任何可用节点", sub.config.name);
        }
        match sub.config.default_mode {
            SubDefaultMode::Manual => {
                if let Some(ref sel) = sub.config.selected_node {
                    if let Some(h) = sub.nodes.get(sel) {
                        return Ok((h.clone(), sel.clone()));
                    }
                }
                let first = &sub.node_order[0];
                let h = sub.nodes.get(first).unwrap().clone();
                Ok((h, first.clone()))
            }
            SubDefaultMode::AutoFastest => {
                let (h, chosen_name) = self.pick_sub_fastest_node(sub)?;
                Ok((h, format!("自动最快 ({})", chosen_name)))
            }
        }
    }

    /// Picks the lowest-latency healthy node inside `sub`, honoring `tolerance_ms` stickiness.
    pub fn pick_sub_fastest_node(
        &self,
        sub: &SubscriptionRuntime,
    ) -> Result<(Arc<dyn OutboundHandler>, String)> {
        if sub.node_order.is_empty() {
            bail!("订阅 '{}' 内部没有任何节点", sub.config.name);
        }
        let sub_id = &sub.config.id;
        let tel_guard = self.telemetry.read();

        let mut best: Option<(&String, u64)> = None;
        for nname in &sub.node_order {
            let key = Self::sub_node_key(sub_id, nname);
            if let Some(t) = tel_guard.get(&key) {
                if t.consecutive_failures >= 2 {
                    continue;
                }
                if let Some(ms) = t.latency_ms {
                    if best.map(|(_, b_ms)| ms < b_ms).unwrap_or(true) {
                        best = Some((nname, ms));
                    }
                }
            }
        }
        drop(tel_guard);

        if let Some((fastest_name, fastest_ms)) = best {
            let mut sticky = self.sub_sticky_best.write();
            if let Some(prev) = sticky.get(sub_id) {
                if sub.nodes.contains_key(prev) {
                    let prev_key = Self::sub_node_key(sub_id, prev);
                    let tel_guard = self.telemetry.read();
                    if let Some(pt) = tel_guard.get(&prev_key) {
                        if pt.consecutive_failures == 0 {
                            if let Some(prev_ms) = pt.latency_ms {
                                if prev_ms <= fastest_ms.saturating_add(sub.config.tolerance_ms) {
                                    let h = sub.nodes.get(prev).unwrap().clone();
                                    return Ok((h, prev.clone()));
                                }
                            }
                        }
                    }
                }
            }
            sticky.insert(sub_id.clone(), fastest_name.clone());
            let h = sub.nodes.get(fastest_name).unwrap().clone();
            return Ok((h, fastest_name.clone()));
        }

        // Fallback to first node without consecutive failures
        let tel_guard = self.telemetry.read();
        for nname in &sub.node_order {
            let key = Self::sub_node_key(sub_id, nname);
            let bad = tel_guard
                .get(&key)
                .map(|t| t.consecutive_failures >= 2)
                .unwrap_or(false);
            if !bad {
                let h = sub.nodes.get(nname).unwrap().clone();
                return Ok((h, nname.clone()));
            }
        }
        let first = &sub.node_order[0];
        Ok((sub.nodes.get(first).unwrap().clone(), first.clone()))
    }

    /// Returns up to `limit` ordered candidate nodes for `AutoFastest` routing so that if the top
    /// unprobed or sticky node is dead/unreachable, `FINAL,<Sub>` seamlessly retries healthy peers.
    pub fn pick_sub_fastest_candidates(
        &self,
        sub: &SubscriptionRuntime,
        limit: usize,
    ) -> Vec<(Arc<dyn OutboundHandler>, String)> {
        if sub.node_order.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut out: Vec<(Arc<dyn OutboundHandler>, String)> = Vec::with_capacity(limit);
        if let Ok(primary) = self.pick_sub_fastest_node(sub) {
            out.push(primary);
        }
        if out.len() >= limit {
            return out;
        }

        let sub_id = &sub.config.id;
        let tel_guard = self.telemetry.read();
        let mut ranked: Vec<(u8, u64, &String)> = Vec::with_capacity(sub.node_order.len());
        for nname in &sub.node_order {
            if out.iter().any(|(_, existing)| existing == nname) {
                continue;
            }
            let key = Self::sub_node_key(sub_id, nname);
            let tel = tel_guard.get(&key);
            let failures = tel.map(|t| t.consecutive_failures).unwrap_or(0);
            let lat = tel.and_then(|t| t.latency_ms);
            let tier = match (failures >= 2, lat.is_some()) {
                (false, true) => 0,
                (false, false) => 1,
                (true, _) => 2,
            };
            ranked.push((tier, lat.unwrap_or(u64::MAX), nname));
        }
        drop(tel_guard);

        ranked.sort_by_key(|(tier, ms, _)| (*tier, *ms));
        for (_, _, nname) in ranked.into_iter().take(limit - out.len()) {
            if let Some(h) = sub.nodes.get(nname) {
                out.push((h.clone(), nname.clone()));
            }
        }
        out
    }

    pub fn set_sub_sticky_winner(&self, sub_id: &str, node_name: &str) {
        self.sub_sticky_best
            .write()
            .insert(sub_id.to_string(), node_name.to_string());
    }

    /// Returns ordered candidate nodes in `sub` matching `country_code` (excluding `exclude_node`).
    /// Healthy probed nodes sorted by latency come first, followed by unprobed same-country nodes.
    pub fn same_region_candidates(
        &self,
        sub: &SubscriptionRuntime,
        exclude_node: &str,
        country_code: &str,
    ) -> Vec<(String, Arc<dyn OutboundHandler>)> {
        let target_cc = country_code.trim().to_ascii_uppercase();
        let sub_id = &sub.config.id;

        let mut scored: Vec<(u8, u64, String, Arc<dyn OutboundHandler>)> = Vec::new();
        for nname in &sub.node_order {
            if nname == exclude_node {
                continue;
            }
            let Some(cc) = self.effective_sub_node_country(sub_id, nname) else {
                continue;
            };
            if cc.to_ascii_uppercase() != target_cc {
                continue;
            }
            let key = Self::sub_node_key(sub_id, nname);
            let tel = self.telemetry.read().get(&key).cloned().unwrap_or_default();
            if tel.consecutive_failures >= 2 {
                continue;
            }
            let tier = if tel.latency_ms.is_some() { 0 } else { 1 };
            let ms = tel.latency_ms.unwrap_or(u64::MAX);
            if let Some(h) = sub.nodes.get(nname) {
                scored.push((tier, ms, nname.clone(), h.clone()));
            }
        }

        scored.sort_by_key(|(tier, ms, _, _)| (*tier, *ms));
        scored
            .into_iter()
            .map(|(_, _, n, h)| (n, h))
            .collect()
    }

    /// Returns up to `limit` ordered candidate nodes inside `sub` matching `country_code`
    /// (`REGION:<CC>` dynamic region routing with `tolerance_ms` stickiness).
    pub fn pick_sub_region_candidates(
        &self,
        sub: &SubscriptionRuntime,
        country_code: &str,
        limit: usize,
    ) -> Vec<(Arc<dyn OutboundHandler>, String)> {
        if limit == 0 {
            return Vec::new();
        }
        let target_cc = country_code.trim().to_ascii_uppercase();
        let sub_id = &sub.config.id;
        let rkey = format!("{}::{}", sub_id, target_cc);

        let mut ranked = self.same_region_candidates(sub, "", &target_cc);

        // If all nodes in `target_cc` exceeded consecutive_failures >= 2, include them as last-resort retry
        if ranked.is_empty() {
            for nname in &sub.node_order {
                if self
                    .effective_sub_node_country(sub_id, nname)
                    .map(|c| c.eq_ignore_ascii_case(&target_cc))
                    .unwrap_or(false)
                {
                    if let Some(h) = sub.nodes.get(nname) {
                        ranked.push((nname.clone(), h.clone()));
                    }
                }
            }
        }

        if ranked.is_empty() {
            return Vec::new();
        }

        // Honor sticky winner within `tolerance_ms` if healthy
        let fastest_name = &ranked[0].0;
        let fastest_ms = self
            .telemetry
            .read()
            .get(&Self::sub_node_key(sub_id, fastest_name))
            .and_then(|t| t.latency_ms);

        let sticky_choice = {
            let guard = self.sub_sticky_region.read();
            guard.get(&rkey).cloned()
        };
        if let Some(prev_name) = sticky_choice {
            if let Some(pos) = ranked.iter().position(|(n, _)| n == &prev_name) {
                if pos > 0 {
                    let prev_tel = self
                        .telemetry
                        .read()
                        .get(&Self::sub_node_key(sub_id, &prev_name))
                        .cloned();
                    let keep_sticky = match (fastest_ms, prev_tel) {
                        (Some(f_ms), Some(pt)) if pt.consecutive_failures == 0 => pt
                            .latency_ms
                            .map(|p_ms| p_ms <= f_ms.saturating_add(sub.config.tolerance_ms))
                            .unwrap_or(false),
                        _ => false,
                    };
                    if keep_sticky {
                        let item = ranked.remove(pos);
                        ranked.insert(0, item);
                    }
                }
            }
        }

        ranked
            .into_iter()
            .take(limit)
            .map(|(n, h)| (h, n))
            .collect()
    }

    pub fn set_sub_region_sticky_winner(&self, sub_id: &str, country_code: &str, node_name: &str) {
        let rkey = format!("{}::{}", sub_id, country_code.trim().to_ascii_uppercase());
        self.sub_sticky_region
            .write()
            .insert(rkey, node_name.to_string());
    }

    /// Returns map of `subscription_id -> currently active default node name` for UI overview.
    pub fn subscription_active_defaults(&self) -> HashMap<String, String> {
        let guard = self.table.load();
        let mut out = HashMap::new();
        for (sub_id, sub) in &guard.subs_by_id {
            let chosen = match sub.config.default_mode {
                SubDefaultMode::Manual => sub
                    .config
                    .selected_node
                    .clone()
                    .or_else(|| sub.node_order.first().cloned()),
                SubDefaultMode::AutoFastest => {
                    self.pick_sub_fastest_node(sub).ok().map(|(_, n)| n)
                }
            };
            if let Some(c) = chosen {
                out.insert(sub_id.clone(), c);
            }
        }
        out
    }

    /// Probes a standalone top-level node (or active default node of a subscription) via `/cdn-cgi/trace`,
    /// honoring any configured `detour` chain (and clearing stale cooldowns so manual Ping re-tests the jump host).
    pub async fn probe_top_target(&self, name: &str) -> Result<(String, NodeProbeResult)> {
        if let Some(handler) = self.get_top_node(name) {
            let detour = self.get_top_detour(name);
            if let Some(ref d) = detour {
                self.clear_relay_cooldown_for_pair(name, d);
            }
            let key = Self::top_node_key(name);
            let probe_res = if let Some(ref d) = detour {
                let target = TargetAddr::Domain("cp.cloudflare.com".to_string(), 80);
                let cold_start = Instant::now();
                match tokio::time::timeout(
                    Duration::from_secs(9),
                    self.connect_handler_with_detour(
                        false,
                        name,
                        name,
                        name,
                        &handler,
                        Some(d.as_str()),
                        &target,
                        0,
                    ),
                )
                .await
                {
                    Ok(Ok((stream, _label))) => {
                        probe_established_stream_trace(stream, cold_start).await
                    }
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(anyhow!("链式节点测速连接超时")),
                }
            } else {
                probe_handler_trace(handler.as_ref()).await
            };

            match probe_res {
                Ok(res) => {
                    self.record_probe_result(&key, &res);
                    return Ok((name.to_string(), res));
                }
                Err(e) => {
                    self.mark_node_failure(&key);
                    return Err(e);
                }
            }
        }

        if let Some(sub) = self.get_subscription_by_name(name) {
            let (handler, _) = self.pick_sub_default_node(&sub)?;
            let node_name = handler.name().to_string();
            if let Some(ref d) = sub.config.detour {
                self.clear_relay_cooldown_for_pair(&sub.config.name, d);
            }
            let res = self.probe_sub_node(&sub.config.id, &node_name).await?;
            return Ok((node_name, res));
        }

        bail!("未找到顶层节点或订阅: '{}'", name)
    }

    /// Probes a single private node inside `sub_id` via `/cdn-cgi/trace`, honoring subscription `detour` if set.
    pub async fn probe_sub_node(&self, sub_id: &str, node_name: &str) -> Result<NodeProbeResult> {
        let sub = self
            .get_subscription_by_id(sub_id)
            .ok_or_else(|| anyhow!("未找到订阅 ID: '{}'", sub_id))?;
        let handler = sub
            .nodes
            .get(node_name)
            .cloned()
            .ok_or_else(|| anyhow!("订阅 '{}' 中不存在节点 '{}'", sub.config.name, node_name))?;
        let key = Self::sub_node_key(sub_id, node_name);
        let detour = sub
            .config
            .detour
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let probe_res = if let Some(d) = detour {
            let target = TargetAddr::Domain("cp.cloudflare.com".to_string(), 80);
            let cold_start = Instant::now();
            match tokio::time::timeout(
                Duration::from_secs(9),
                self.connect_handler_with_detour(
                    true,
                    &sub.config.id,
                    &sub.config.name,
                    node_name,
                    &handler,
                    Some(d),
                    &target,
                    0,
                ),
            )
            .await
            {
                Ok(Ok((stream, _))) => probe_established_stream_trace(stream, cold_start).await,
                Ok(Err(e)) => Err(e),
                Err(_) => Err(anyhow!("链式订阅节点测速连接超时")),
            }
        } else {
            probe_handler_trace(handler.as_ref()).await
        };

        match probe_res {
            Ok(res) => {
                self.record_probe_result(&key, &res);
                Ok(res)
            }
            Err(e) => {
                self.mark_node_failure(&key);
                Err(e)
            }
        }
    }

    /// Probes all private nodes inside `sub_id` concurrently (`Semaphore(10)`), returning `(fastest_winner, map)`.
    pub async fn probe_all_sub_nodes(
        &self,
        sub_id: &str,
    ) -> Result<(Option<String>, HashMap<String, Option<NodeProbeResult>>)> {
        let sub = self
            .get_subscription_by_id(sub_id)
            .ok_or_else(|| anyhow!("未找到订阅 ID: '{}'", sub_id))?;
        let names = sub.node_order.clone();
        let sem = Arc::new(Semaphore::new(10));

        let tasks = names.into_iter().map(|nname| {
            let sem = sem.clone();
            let sub_id = sub_id.to_string();
            async move {
                let _permit = sem.acquire().await.ok();
                let res = self.probe_sub_node(&sub_id, &nname).await.ok();
                (nname, res)
            }
        });

        let results: HashMap<String, Option<NodeProbeResult>> =
            join_all(tasks).await.into_iter().collect();

        let winner = self
            .get_subscription_by_id(sub_id)
            .and_then(|s| self.pick_sub_fastest_node(&s).ok().map(|(_, n)| n));
        Ok((winner, results))
    }

    fn record_probe_result(&self, key: &str, res: &NodeProbeResult) {
        let mut guard = self.telemetry.write();
        let entry = guard.entry(key.to_string()).or_default();
        entry.latency_ms = Some(res.latency_ms);
        entry.real_latency_ms = Some(res.real_latency_ms);
        entry.consecutive_failures = 0;
        if res.exit_ip.is_some() {
            entry.exit_ip = res.exit_ip.clone();
        }
        if res.country_code.is_some() {
            entry.country_code = res.country_code.clone();
        }
    }
}

/// Executes a single dual-metric probe through `handler`:
/// 1. Request #1 (`GET http://cp.cloudflare.com/cdn-cgi/trace`, `Connection: keep-alive`):
///    - Measures `real_latency_ms` (full cold-start TTFB including TCP + TLS/REALITY/WS handshake).
///    - Extracts true landing `exit_ip`, `country_code` (`loc=XX`), and `colo`.
/// 2. Request #2 (`HEAD /generate_204`, `Connection: close`) over the SAME warm tunnel:
///    - Measures `latency_ms` (balanced single-RTT HTTP latency comparable to Surge / Clash URL-Test,
///      eliminating protocol handshake penalty so SS / Trojan / VLESS-REALITY / WS-TLS compare fairly).
///    - Gracefully falls back to post-handshake HTTP TTFB if the server closes keep-alive early.
pub async fn probe_handler_trace(handler: &dyn OutboundHandler) -> Result<NodeProbeResult> {
    let host = "cp.cloudflare.com";
    let target = TargetAddr::Domain(host.to_string(), 80);

    let cold_start = Instant::now();
    let stream = tokio::time::timeout(Duration::from_secs(5), handler.connect_tcp(&target))
        .await
        .map_err(|_| anyhow!("节点测速连接超时"))??;

    probe_established_stream_trace(stream, cold_start).await
}

async fn probe_established_stream_trace(
    mut stream: BoxedStream,
    cold_start: Instant,
) -> Result<NodeProbeResult> {
    let host = "cp.cloudflare.com";
    let http1_start = Instant::now();
    let req1 = format!(
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nUser-Agent: Prometheus/0.2\r\n\r\n",
        host
    );
    stream.write_all(req1.as_bytes()).await?;
    stream.flush().await?;

    let resp1 = tokio::time::timeout(
        Duration::from_secs(4),
        read_http1_response(&mut stream, cold_start, http1_start),
    )
    .await
    .map_err(|_| anyhow!("节点探测响应超时"))??;

    let real_latency_ms = resp1.cold_ttfb_ms.max(1);
    let fallback_balanced = resp1.http_ttfb_ms.max(1).min(real_latency_ms);

    // Warm Keep-Alive Request #2: pure single-RTT measurement (Surge-style balanced latency)
    let balanced_latency_ms = if resp1.can_keep_alive {
        let req2 = format!(
            "HEAD /generate_204 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: Prometheus/0.2\r\n\r\n",
            host
        );
        let warm_start = Instant::now();
        let warm_res = tokio::time::timeout(Duration::from_secs(3), async {
            stream.write_all(req2.as_bytes()).await?;
            stream.flush().await?;
            let mut probe_buf = [0u8; 64];
            let n = stream.read(&mut probe_buf).await?;
            if n == 0 || !probe_buf[..n].starts_with(b"HTTP/") {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "keep-alive closed",
                ));
            }
            Ok::<u64, std::io::Error>(warm_start.elapsed().as_millis().max(1) as u64)
        })
        .await;

        match warm_res {
            Ok(Ok(warm_ms)) => warm_ms.min(real_latency_ms),
            _ => fallback_balanced,
        }
    } else {
        fallback_balanced
    };

    let text = String::from_utf8_lossy(&resp1.body);
    let mut exit_ip = None;
    let mut country_code = None;
    let mut colo = None;

    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.trim() {
                "ip" => exit_ip = Some(val.to_string()),
                "loc" => {
                    let up = val.to_ascii_uppercase();
                    if up != "XX" && up != "T1" && up.len() == 2 {
                        country_code = Some(up);
                    }
                }
                "colo" => colo = Some(val.to_string()),
                _ => {}
            }
        }
    }

    Ok(NodeProbeResult {
        latency_ms: balanced_latency_ms,
        real_latency_ms,
        exit_ip,
        country_code,
        colo,
    })
}

struct Http1ProbeResponse {
    cold_ttfb_ms: u64,
    http_ttfb_ms: u64,
    can_keep_alive: bool,
    body: Vec<u8>,
}

async fn read_http1_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    cold_start: Instant,
    http_start: Instant,
) -> Result<Http1ProbeResponse> {
    let mut raw = Vec::with_capacity(1024);
    let mut cold_ttfb_ms: Option<u64> = None;
    let mut http_ttfb_ms: Option<u64> = None;
    let mut chunk = [0u8; 512];

    // 1. Read until end of HTTP header block (`\r\n\r\n`)
    let hdr_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= 8192 {
            bail!("节点探测 HTTP 响应头过长");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("节点探测未收到有效 HTTP 响应");
        }
        if cold_ttfb_ms.is_none() {
            cold_ttfb_ms = Some(cold_start.elapsed().as_millis() as u64);
            http_ttfb_ms = Some(http_start.elapsed().as_millis() as u64);
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let hdr_str = std::str::from_utf8(&raw[..hdr_end]).unwrap_or("");
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;
    let is_http10 = hdr_str.starts_with("HTTP/1.0");

    for line in hdr_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            match key.as_str() {
                "content-length" => {
                    if let Ok(len) = val.parse::<usize>() {
                        content_length = Some(len);
                    }
                }
                "transfer-encoding" if val.contains("chunked") => {
                    is_chunked = true;
                }
                "connection" if val.contains("close") => {
                    conn_close = true;
                }
                _ => {}
            }
        }
    }

    let mut body_buf = raw.split_off(hdr_end);
    let mut can_keep_alive = !conn_close && !is_http10;

    // 2. Drain complete framed body so the stream sits cleanly at byte 0 of Keep-Alive Request #2
    let body = if is_chunked {
        loop {
            if let Some(decoded) = try_decode_complete_chunked(&body_buf) {
                break decoded;
            }
            if body_buf.len() >= 16 * 1024 {
                can_keep_alive = false;
                break body_buf;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                can_keep_alive = false;
                break body_buf;
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
    } else if let Some(expected_len) = content_length {
        if expected_len > 16 * 1024 {
            can_keep_alive = false;
        }
        let cap = expected_len.min(16 * 1024);
        while body_buf.len() < cap {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                can_keep_alive = false;
                break;
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        body_buf.truncate(cap);
        body_buf
    } else {
        // Unframed HTTP body -> cannot reuse connection for Keep-Alive
        can_keep_alive = false;
        while body_buf.len() < 4096 && !twoway_contains_loc_and_ip(&body_buf) {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        body_buf
    };

    Ok(Http1ProbeResponse {
        cold_ttfb_ms: cold_ttfb_ms.unwrap_or(1),
        http_ttfb_ms: http_ttfb_ms.unwrap_or(1),
        can_keep_alive,
        body,
    })
}

/// Decodes an HTTP/1.1 chunked body ONLY once the final `0\r\n...\r\n` terminator has fully arrived.
fn try_decode_complete_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input.windows(2).position(|w| w == b"\r\n")?;
        let sz_line = std::str::from_utf8(&input[..crlf]).ok()?;
        let sz_hex = sz_line.split(';').next()?.trim();
        let sz = usize::from_str_radix(sz_hex, 16).ok()?;
        input = &input[crlf + 2..];
        if sz == 0 {
            // Must contain the trailing `\r\n` (or trailer headers ending with `\r\n\r\n`)
            if input.starts_with(b"\r\n") || input.windows(4).any(|w| w == b"\r\n\r\n") {
                return Some(out);
            }
            return None;
        }
        if input.len() < sz + 2 {
            return None;
        }
        out.extend_from_slice(&input[..sz]);
        input = &input[sz + 2..];
    }
}

fn twoway_contains_loc_and_ip(buf: &[u8]) -> bool {
    let s = std::str::from_utf8(buf).unwrap_or("");
    s.contains("\nip=") && s.contains("\nloc=") && s.ends_with('\n')
}

fn seed_persisted_geo(
    top_configs: &[OutboundConfig],
    subscriptions: &[SubscriptionConfig],
    tel: &mut HashMap<String, NodeRuntimeTelemetry>,
) {
    for ob in top_configs {
        let key = OutboundManager::top_node_key(ob.name());
        let entry = tel.entry(key).or_default();
        if entry.exit_ip.is_none() {
            entry.exit_ip = ob.exit_ip().map(String::from);
        }
        if entry.country_code.is_none() {
            entry.country_code = ob.country_code().map(|s| s.to_ascii_uppercase());
        }
    }
    for sub in subscriptions {
        for ob in &sub.nodes {
            let key = OutboundManager::sub_node_key(&sub.id, ob.name());
            let entry = tel.entry(key).or_default();
            if entry.exit_ip.is_none() {
                entry.exit_ip = ob.exit_ip().map(String::from);
            }
            if entry.country_code.is_none() {
                entry.country_code = ob.country_code().map(|s| s.to_ascii_uppercase());
            }
        }
    }
}

fn key_still_exists(key: &str, table: &OutboundTable) -> bool {
    if let Some(top_name) = key.strip_prefix("top::") {
        return table.top_nodes.contains_key(top_name);
    }
    if let Some(rest) = key.strip_prefix("sub::") {
        if let Some((sub_id, node_name)) = rest.split_once("::") {
            return table
                .subs_by_id
                .get(sub_id)
                .map(|s| s.nodes.contains_key(node_name))
                .unwrap_or(false);
        }
    }
    false
}

fn build_single_handler(
    cfg: &OutboundConfig,
    dialer: &Arc<ProtectedDialer>,
    dns: &Arc<DnsEngine>,
) -> Result<Arc<dyn OutboundHandler>> {
    let handler: Arc<dyn OutboundHandler> = match cfg {
        OutboundConfig::Http {
            name,
            server,
            port,
            username,
            password,
            ..
        } => Arc::new(HttpOutbound::new(
            name.clone(),
            server.clone(),
            *port,
            username.clone(),
            password.clone(),
            dialer.clone(),
            dns.clone(),
        )),
        OutboundConfig::Socks5 {
            name,
            server,
            port,
            username,
            password,
            ..
        } => Arc::new(Socks5Outbound::new(
            name.clone(),
            server.clone(),
            *port,
            username.clone(),
            password.clone(),
            dialer.clone(),
            dns.clone(),
        )),
        OutboundConfig::Shadowsocks {
            name,
            server,
            port,
            cipher,
            password,
            ..
        } => Arc::new(ShadowsocksOutbound::new(
            name.clone(),
            server.clone(),
            *port,
            cipher,
            password.clone(),
            dialer.clone(),
            dns.clone(),
        )?),
        OutboundConfig::Trojan {
            name,
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            ws_path,
            ws_host,
            ..
        } => Arc::new(TrojanOutbound::new(
            name.clone(),
            server.clone(),
            *port,
            password,
            sni.clone(),
            *skip_cert_verify,
            ws_path.clone(),
            ws_host.clone(),
            dialer.clone(),
            dns.clone(),
        )),
        OutboundConfig::Vless {
            name,
            server,
            port,
            uuid,
            transport,
            flow,
            sni,
            reality_public_key,
            reality_short_id,
            fingerprint: _,
            ws_path,
            ws_host,
            skip_cert_verify,
            ..
        } => Arc::new(VlessOutbound::new(
            name.clone(),
            server.clone(),
            *port,
            *uuid,
            *transport,
            flow.clone(),
            sni.clone(),
            reality_public_key.clone(),
            reality_short_id.clone(),
            ws_path.clone(),
            ws_host.clone(),
            *skip_cert_verify,
            dialer.clone(),
            dns.clone(),
        )),
    };
    Ok(handler)
}

fn normalize_endpoint_host(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn build_outbound_table(
    top_configs: &[OutboundConfig],
    subscriptions: &[SubscriptionConfig],
    dialer: &Arc<ProtectedDialer>,
    dns: &Arc<DnsEngine>,
) -> Result<OutboundTable> {
    let mut top_nodes: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    let mut top_server_endpoints: HashMap<String, (String, u16)> = HashMap::new();
    let mut top_detours: HashMap<String, String> = HashMap::new();
    top_nodes.insert(
        "DIRECT".to_string(),
        Arc::new(DirectOutbound::new(dialer.clone(), dns.clone())),
    );
    top_nodes.insert("REJECT".to_string(), Arc::new(RejectOutbound));

    for cfg in top_configs {
        top_server_endpoints.insert(
            cfg.name().to_string(),
            (normalize_endpoint_host(cfg.server_host()), cfg.server_port()),
        );
        if let Some(d) = cfg.detour() {
            top_detours.insert(cfg.name().to_string(), d.to_string());
        }
        top_nodes.insert(
            cfg.name().to_string(),
            build_single_handler(cfg, dialer, dns)?,
        );
    }

    let mut subs_by_name = HashMap::with_capacity(subscriptions.len());
    let mut subs_by_id = HashMap::with_capacity(subscriptions.len());

    for sub in subscriptions {
        let mut nodes = HashMap::with_capacity(sub.nodes.len());
        let mut node_order = Vec::with_capacity(sub.nodes.len());
        let mut persisted_countries = HashMap::with_capacity(sub.nodes.len());
        let mut server_endpoints = Vec::with_capacity(sub.nodes.len());
        for ncfg in &sub.nodes {
            node_order.push(ncfg.name().to_string());
            persisted_countries.insert(ncfg.name().to_string(), ncfg.effective_country());
            server_endpoints.push((
                normalize_endpoint_host(ncfg.server_host()),
                ncfg.server_port(),
            ));
            nodes.insert(
                ncfg.name().to_string(),
                build_single_handler(ncfg, dialer, dns)?,
            );
        }
        let (compiled_rules, has_process_rules) = compile_sub_rules(&sub.internal_rules)?;
        let runtime = Arc::new(SubscriptionRuntime {
            config: sub.clone(),
            compiled_rules,
            has_process_rules,
            node_order,
            nodes,
            persisted_countries,
            server_endpoints,
        });
        subs_by_name.insert(sub.name.clone(), runtime.clone());
        subs_by_id.insert(sub.id.clone(), runtime);
    }

    Ok(OutboundTable {
        top_nodes,
        top_server_endpoints,
        top_detours,
        subs_by_name,
        subs_by_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[derive(Clone, Copy)]
    enum MockHttpMode {
        KeepAliveContentLength,
        KeepAliveChunked,
        ConnectionClose,
    }

    struct MockTraceHandler {
        handshake_delay: Duration,
        req1_delay: Duration,
        req2_delay: Duration,
        mode: MockHttpMode,
    }

    #[async_trait]
    impl OutboundHandler for MockTraceHandler {
        fn name(&self) -> &str {
            "mock-node"
        }

        fn protocol(&self) -> &'static str {
            "mock"
        }

        async fn connect_tcp(&self, _target: &TargetAddr) -> Result<BoxedStream> {
            tokio::time::sleep(self.handshake_delay).await;
            let (client, mut server) = duplex(4096);
            let req1_delay = self.req1_delay;
            let req2_delay = self.req2_delay;
            let mode = self.mode;

            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                // Read Request #1 (GET /cdn-cgi/trace)
                let Ok(n1) = server.read(&mut buf).await else {
                    return;
                };
                if n1 == 0 {
                    return;
                }
                tokio::time::sleep(req1_delay).await;

                let body = "fl=123f45\nh=cp.cloudflare.com\nip=1.2.3.4\nts=1700000000.000\ncolo=HKG\nloc=HK\n";
                match mode {
                    MockHttpMode::KeepAliveContentLength => {
                        let resp1 = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = server.write_all(resp1.as_bytes()).await;
                        let _ = server.flush().await;
                    }
                    MockHttpMode::KeepAliveChunked => {
                        let split = body.len() / 2;
                        let p1 = &body[..split];
                        let p2 = &body[split..];
                        let part1 = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{}\r\n",
                            p1.len(),
                            p1
                        );
                        let part2 = format!("{:x}\r\n{}\r\n0\r\n", p2.len(), p2);
                        let _ = server.write_all(part1.as_bytes()).await;
                        let _ = server.flush().await;
                        let _ = server.write_all(part2.as_bytes()).await;
                        let _ = server.flush().await;
                        let _ = server.write_all(b"\r\n").await;
                        let _ = server.flush().await;
                    }
                    MockHttpMode::ConnectionClose => {
                        let resp1 = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = server.write_all(resp1.as_bytes()).await;
                        let _ = server.flush().await;
                        return;
                    }
                }

                // Read Request #2 (HEAD /generate_204) over same Keep-Alive tunnel
                let Ok(n2) = server.read(&mut buf).await else {
                    return;
                };
                if n2 == 0 {
                    return;
                }
                assert!(
                    std::str::from_utf8(&buf[..n2])
                        .unwrap_or("")
                        .starts_with("HEAD /generate_204 "),
                    "expected second warm Keep-Alive request to be HEAD /generate_204"
                );
                tokio::time::sleep(req2_delay).await;
                let resp2 = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                let _ = server.write_all(resp2.as_bytes()).await;
                let _ = server.flush().await;
            });

            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn test_probe_dual_latency_keep_alive_content_length() {
        let handler = MockTraceHandler {
            handshake_delay: Duration::from_millis(140),
            req1_delay: Duration::from_millis(25),
            req2_delay: Duration::from_millis(25),
            mode: MockHttpMode::KeepAliveContentLength,
        };
        let res = probe_handler_trace(&handler).await.expect("probe should succeed");
        assert_eq!(res.exit_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(res.country_code.as_deref(), Some("HK"));
        assert_eq!(res.colo.as_deref(), Some("HKG"));
        assert!(
            res.real_latency_ms >= 140,
            "real latency {}ms should include handshake + first response",
            res.real_latency_ms
        );
        assert!(
            res.latency_ms < res.real_latency_ms,
            "balanced latency {}ms must be lower than real latency {}ms",
            res.latency_ms,
            res.real_latency_ms
        );
        assert!(
            res.latency_ms <= 120,
            "balanced latency {}ms should exclude 140ms cold handshake",
            res.latency_ms
        );
    }

    #[tokio::test]
    async fn test_probe_dual_latency_keep_alive_chunked() {
        let handler = MockTraceHandler {
            handshake_delay: Duration::from_millis(140),
            req1_delay: Duration::from_millis(20),
            req2_delay: Duration::from_millis(20),
            mode: MockHttpMode::KeepAliveChunked,
        };
        let res = probe_handler_trace(&handler).await.expect("chunked probe should succeed");
        assert_eq!(res.exit_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(res.country_code.as_deref(), Some("HK"));
        assert_eq!(res.colo.as_deref(), Some("HKG"));
        assert!(res.real_latency_ms >= 140);
        assert!(res.latency_ms < res.real_latency_ms);
        assert!(res.latency_ms <= 120);
    }

    #[tokio::test]
    async fn test_probe_dual_latency_connection_close_fallback() {
        let handler = MockTraceHandler {
            handshake_delay: Duration::from_millis(130),
            req1_delay: Duration::from_millis(20),
            req2_delay: Duration::from_millis(20),
            mode: MockHttpMode::ConnectionClose,
        };
        let res = probe_handler_trace(&handler)
            .await
            .expect("connection-close fallback should succeed");
        assert_eq!(res.exit_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(res.country_code.as_deref(), Some("HK"));
        assert!(res.real_latency_ms >= 130);
        assert!(res.latency_ms < res.real_latency_ms);
        assert!(res.latency_ms <= 110);
    }
}
