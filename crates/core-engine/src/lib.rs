pub mod events;
pub mod sniff;
pub mod subscription;

pub use crate::events::{EventKind, EventSeverity, EventStore, RouterEvent};
use crate::subscription::{fetch_subscription_url, fetch_text_url_via_proxy_or_direct};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use core_config::clash::parse_clash_subscription;
use core_config::region::country_display_name;
#[cfg(not(target_os = "ios"))]
use core_config::spawn_config_watcher;
use core_config::{
    parse_region_target, AppConfig, BuiltinRulesConfig, OutboundConfig, RoutingMode,
    RuleFailoverPolicy, SubDefaultMode, SubInternalRule, SubscriptionConfig, TargetAddr,
    SUB_AUTO_FASTEST,
};
use core_dns::{DnsEngine, FakeIpPool};
use core_inbound::macos_net::{detect_lan_ipv4, MacosNetManager};
use core_inbound::mixed::{start_mixed_inbound, MixedInboundHandle};
use core_inbound::packet_inbound::{start_packet_tunnel_stack, PacketTunnelHandle};
#[cfg(not(target_os = "ios"))]
use core_inbound::tun_inbound::{start_tun_inbound, TunHandle};
use core_inbound::InboundDispatcher;
use core_outbound::dialer::{as_udp_exchange, host_still_owns_ipv4, ProtectedDialer};
pub use core_outbound::NodeProbeResult;
use core_outbound::{
    BoxedStream, NodeRuntimeTelemetry, OutboundHandler, OutboundManager, SubscriptionRuntime,
};
pub use core_router::{BuiltinRulesetStatus, RouteDecision};
use core_router::{match_sub_rules, BuiltinRulesetDb, RouteContext, RouteStep, Router};
#[cfg(not(target_os = "ios"))]
use notify::RecommendedWatcher;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex, Notify};
use tracing::{info, warn};
use uuid::Uuid;

#[cfg(target_os = "ios")]
const MAX_RECENT_CONNECTIONS: usize = 80;
#[cfg(not(target_os = "ios"))]
const MAX_RECENT_CONNECTIONS: usize = 200;

#[cfg(target_os = "ios")]
const FAKE_IP_POOL_CAPACITY: usize = 2048;
#[cfg(not(target_os = "ios"))]
const FAKE_IP_POOL_CAPACITY: usize = 8192;

#[cfg(target_os = "ios")]
const RELAY_BUF_SIZE: usize = 8192;
#[cfg(not(target_os = "ios"))]
const RELAY_BUF_SIZE: usize = 16384;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: u64,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at_ms: Option<u64>,
    pub inbound: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_pid: Option<u32>,
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    pub matched_rule: String,
    pub outbound: String,
    /// Connection lifecycle state: `"connecting"` | `"active"` | `"closed"` | `"error"` | `"rejected"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

struct ActiveConnectionEntry {
    record: ConnectionRecord,
    upload_bytes: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
    cancel: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
}

/// Ensures an in-flight connection entry is never leaked in `active_conn_entries` if a task aborts.
struct ActiveConnDropGuard<'a> {
    engine: &'a Engine,
    id: u64,
    finished: bool,
}

impl<'a> ActiveConnDropGuard<'a> {
    fn new(engine: &'a Engine, id: u64) -> Self {
        Self {
            engine,
            id,
            finished: false,
        }
    }

    fn finish(mut self, up: u64, down: u64, status: &str, error_message: Option<String>) {
        self.finished = true;
        self.engine
            .finish_connection_metrics(self.id, up, down, status, error_message);
    }
}

impl Drop for ActiveConnDropGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.engine.finish_connection_metrics(
                self.id,
                0,
                0,
                "closed",
                Some("连接已中断".to_string()),
            );
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficSnapshot {
    pub upload_total: u64,
    pub download_total: u64,
    pub upload_speed: u64,
    pub download_speed: u64,
    pub active_connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub running: bool,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub version: String,
    pub is_root: bool,
    #[serde(default)]
    pub service_mode: bool,
    #[serde(default)]
    pub standby: bool,
    pub config_path: String,
    pub mixed_port: u16,
    pub bind_address: String,
    pub allow_lan: bool,
    pub lan_ip: Option<String>,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub tun_interface: Option<String>,
    pub physical_interface: Option<String>,
    pub mode: RoutingMode,
    pub selected_global: Option<String>,
    /// Top-level first-class targets ONLY (`DIRECT`, `REJECT`, standalone `outbounds`, and `subscriptions`).
    pub outbound_names: Vec<String>,
    /// Active default exit node per `subscription_id`.
    pub sub_active_defaults: HashMap<String, String>,
    /// Live telemetry keyed by `top::<name>` or `sub::<sub_id>::<node_name>`.
    pub node_telemetry: HashMap<String, NodeRuntimeTelemetry>,
    pub unresolved_events: usize,
    pub builtin_ruleset: BuiltinRulesetStatus,
    pub traffic: TrafficSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub status: EngineStatus,
    pub recent_connections: Vec<ConnectionRecord>,
    /// Populated on initial WebSocket connect and whenever `EventStore` mutates; omitted on
    /// steady-state 1 Hz ticks to avoid re-serializing ~145 KB of resolved history every second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<RouterEvent>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionSyncSummary {
    pub subscription: SubscriptionConfig,
    pub imported_nodes: usize,
    pub skipped_proxies: usize,
    pub config: AppConfig,
}

pub struct Engine {
    config_path: PathBuf,
    config: RwLock<AppConfig>,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
    events: Arc<EventStore>,
    net_mgr: Arc<MacosNetManager>,

    mixed_handle: AsyncMutex<Option<MixedInboundHandle>>,
    #[cfg(not(target_os = "ios"))]
    tun_handle: AsyncMutex<Option<TunHandle>>,
    packet_tunnel_handle: AsyncMutex<Option<Arc<PacketTunnelHandle>>>,
    lifecycle_lock: AsyncMutex<()>,
    service_mode: bool,
    standby: AtomicBool,
    system_proxy_active: Mutex<bool>,
    #[cfg(not(target_os = "ios"))]
    _watcher: Mutex<Option<RecommendedWatcher>>,
    last_self_save_ms: AtomicU64,

    next_conn_id: AtomicU64,
    active_conns: AtomicUsize,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    upload_speed: AtomicU64,
    download_speed: AtomicU64,
    active_conn_entries: Mutex<HashMap<u64, ActiveConnectionEntry>>,
    connections: Mutex<VecDeque<ConnectionRecord>>,
    event_tx: broadcast::Sender<TelemetryEvent>,
}

impl Engine {
    pub async fn start_from_path(config_path: PathBuf, watch_file: bool) -> Result<Arc<Self>> {
        Self::start_from_path_with_options(config_path, watch_file, false, false).await
    }

    pub async fn start_from_path_with_options(
        config_path: PathBuf,
        watch_file: bool,
        service_mode: bool,
        start_in_standby: bool,
    ) -> Result<Arc<Self>> {
        let cfg = AppConfig::load_from_path(&config_path)?;
        Self::start_with_config_options(
            config_path,
            cfg,
            watch_file,
            service_mode,
            start_in_standby,
        )
        .await
    }

    pub async fn start_with_config(
        config_path: PathBuf,
        cfg: AppConfig,
        watch_file: bool,
    ) -> Result<Arc<Self>> {
        Self::start_with_config_options(config_path, cfg, watch_file, false, false).await
    }

    pub async fn start_with_config_options(
        config_path: PathBuf,
        cfg: AppConfig,
        watch_file: bool,
        service_mode: bool,
        start_in_standby: bool,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;

        let dialer = Arc::new(ProtectedDialer::new());
        let fakeip_cache_path = config_path.parent().map(|p| p.join("fakeip-cache.json"));
        let fake_pool = Arc::new(FakeIpPool::new_with_persistence(
            cfg.inbound.tun.fake_ip_range,
            FAKE_IP_POOL_CAPACITY,
            fakeip_cache_path,
        ));
        let dns = Arc::new(DnsEngine::new(
            fake_pool.clone(),
            &cfg.dns.nameservers,
            as_udp_exchange(&dialer),
        ));
        dns.update_policies(&merged_dns_policies(&cfg));
        dns.update_fake_ip_filter(&cfg.dns.fake_ip_filter);

        let ruleset_dir = config_path.parent().map(|p| p.join("rulesets"));
        let router = Arc::new(Router::from_config_with_ruleset_dir(
            &cfg,
            ruleset_dir.as_deref(),
        )?);
        let outbounds = Arc::new(OutboundManager::new(
            &cfg.outbounds,
            &cfg.subscriptions,
            dialer.clone(),
            dns.clone(),
        )?);
        let events = Arc::new(EventStore::load_for_config_path(&config_path));
        {
            let events_for_hook = events.clone();
            outbounds.set_relay_fallback_hook(Arc::new(move |notice| {
                events_for_hook.upsert_relay_fallback_event(
                    notice.owner_is_sub,
                    &notice.owner_id,
                    &notice.owner_name,
                    &notice.detour_name,
                    &notice.error_summary,
                    true,
                );
            }));
        }
        let net_mgr = Arc::new(MacosNetManager::new());

        // Only recover stale TUN DNS during real daemon startups (`watch_file == true`) so
        // isolated unit/E2E tests NEVER mutate live macOS network settings!
        if watch_file {
            net_mgr.recover_stale_dns(&fake_pool.dns_server_ip().to_string());
        }

        let (event_tx, _) = broadcast::channel(64);

        let engine = Arc::new(Self {
            config_path: config_path.clone(),
            config: RwLock::new(cfg.clone()),
            dialer,
            dns,
            router,
            outbounds,
            events,
            net_mgr,
            mixed_handle: AsyncMutex::new(None),
            #[cfg(not(target_os = "ios"))]
            tun_handle: AsyncMutex::new(None),
            packet_tunnel_handle: AsyncMutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
            service_mode,
            standby: AtomicBool::new(start_in_standby),
            system_proxy_active: Mutex::new(false),
            #[cfg(not(target_os = "ios"))]
            _watcher: Mutex::new(None),
            last_self_save_ms: AtomicU64::new(0),
            next_conn_id: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            upload_speed: AtomicU64::new(0),
            download_speed: AtomicU64::new(0),
            active_conn_entries: Mutex::new(HashMap::with_capacity(64)),
            connections: Mutex::new(VecDeque::with_capacity(MAX_RECENT_CONNECTIONS)),
            event_tx,
        });

        if watch_file {
            engine.refresh_system_dns();
        }

        if start_in_standby {
            info!("Prometheus Engine 已进入系统服务待命模式（未接管网络，等待桌面客户端激活）");
        } else {
            engine.restart_mixed_listener().await?;

            if cfg.inbound.system_proxy {
                if let Err(e) = engine.set_system_proxy(true).await {
                    warn!("启动时自动开启系统代理失败: {:#}", e);
                }
            }
            if cfg.inbound.tun.enabled && MacosNetManager::is_root() {
                if let Err(e) = engine.set_tun_enabled(true).await {
                    warn!("启动时自动开启 TUN 失败: {:#}", e);
                }
            }
        }

        Self::spawn_telemetry_loop(Arc::downgrade(&engine));

        #[cfg(not(target_os = "ios"))]
        if watch_file {
            if let Ok((watcher, mut rx)) = spawn_config_watcher(config_path) {
                *engine._watcher.lock() = Some(watcher);
                let weak_eng = Arc::downgrade(&engine);
                tokio::spawn(async move {
                    while let Some(new_cfg) = rx.recv().await {
                        let Some(eng) = weak_eng.upgrade() else {
                            break;
                        };
                        // Ignore file-system events triggered by `Engine`'s own atomic saves
                        if current_epoch_ms()
                            .saturating_sub(eng.last_self_save_ms.load(Ordering::Relaxed))
                            < 800
                        {
                            continue;
                        }
                        if let Err(e) = eng.apply_config_in_memory(new_cfg).await {
                            warn!("应用热重载配置失败: {:#}", e);
                        }
                    }
                });
            }
        }

        Ok(engine)
    }

    /// Lightweight engine constructor tailored for iOS `NEPacketTunnelProvider` & in-app manager:
    /// loads config + rulesets from the App Group shared directory without touching macOS system
    /// proxy/DNS settings or spawning an FSEvents watcher.
    pub async fn start_for_mobile(config_path: PathBuf, start_mixed_listener: bool) -> Result<Arc<Self>> {
        let cfg = AppConfig::load_from_path(&config_path)?;
        cfg.validate()?;

        let dialer = Arc::new(ProtectedDialer::new());
        let fakeip_cache_path = config_path.parent().map(|p| p.join("fakeip-cache.json"));
        let fake_pool = Arc::new(FakeIpPool::new_with_persistence(
            cfg.inbound.tun.fake_ip_range,
            FAKE_IP_POOL_CAPACITY,
            fakeip_cache_path,
        ));
        let dns = Arc::new(DnsEngine::new(
            fake_pool.clone(),
            &cfg.dns.nameservers,
            as_udp_exchange(&dialer),
        ));
        dns.update_policies(&merged_dns_policies(&cfg));
        dns.update_fake_ip_filter(&cfg.dns.fake_ip_filter);

        let ruleset_dir = config_path.parent().map(|p| p.join("rulesets"));
        let router = Arc::new(Router::from_config_with_ruleset_dir(
            &cfg,
            ruleset_dir.as_deref(),
        )?);
        let outbounds = Arc::new(OutboundManager::new(
            &cfg.outbounds,
            &cfg.subscriptions,
            dialer.clone(),
            dns.clone(),
        )?);
        let events = Arc::new(EventStore::load_for_config_path(&config_path));
        {
            let events_for_hook = events.clone();
            outbounds.set_relay_fallback_hook(Arc::new(move |notice| {
                events_for_hook.upsert_relay_fallback_event(
                    notice.owner_is_sub,
                    &notice.owner_id,
                    &notice.owner_name,
                    &notice.detour_name,
                    &notice.error_summary,
                    true,
                );
            }));
        }
        let net_mgr = Arc::new(MacosNetManager::new());
        let (event_tx, _) = broadcast::channel(32);

        let engine = Arc::new(Self {
            config_path,
            config: RwLock::new(cfg),
            dialer,
            dns,
            router,
            outbounds,
            events,
            net_mgr,
            mixed_handle: AsyncMutex::new(None),
            #[cfg(not(target_os = "ios"))]
            tun_handle: AsyncMutex::new(None),
            packet_tunnel_handle: AsyncMutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
            service_mode: false,
            standby: AtomicBool::new(false),
            system_proxy_active: Mutex::new(false),
            #[cfg(not(target_os = "ios"))]
            _watcher: Mutex::new(None),
            last_self_save_ms: AtomicU64::new(0),
            next_conn_id: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            upload_speed: AtomicU64::new(0),
            download_speed: AtomicU64::new(0),
            active_conn_entries: Mutex::new(HashMap::with_capacity(32)),
            connections: Mutex::new(VecDeque::with_capacity(MAX_RECENT_CONNECTIONS)),
            event_tx,
        });

        if start_mixed_listener {
            engine.restart_mixed_listener().await?;
        }
        Self::spawn_telemetry_loop(Arc::downgrade(&engine));
        Ok(engine)
    }

    /// Starts the userspace `netstack-smoltcp` packet tunnel stack for iOS `NEPacketTunnelProvider`.
    pub async fn start_packet_tunnel(
        self: &Arc<Self>,
        mtu: u16,
        egress_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<Arc<PacketTunnelHandle>> {
        let mut guard = self.packet_tunnel_handle.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let disp: Arc<dyn InboundDispatcher> = self.clone();
        let handle = Arc::new(start_packet_tunnel_stack(
            mtu,
            self.dialer.clone(),
            self.dns.clone(),
            disp,
            egress_tx,
        )?);
        *guard = Some(handle.clone());
        Ok(handle)
    }

    pub async fn stop_packet_tunnel(&self) {
        if let Some(handle) = self.packet_tunnel_handle.lock().await.take() {
            if let Ok(owned) = Arc::try_unwrap(handle) {
                owned.stop().await;
            }
        }
    }

    /// Returns `(gateway_ip, dns_server_ip, prefix_len, network_ip, mtu)` for configuring iOS
    /// `NEPacketTunnelNetworkSettings` directly from the active Fake-IP pool & TUN config.
    pub fn packet_tunnel_network_params(&self) -> (Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, u16) {
        let pool = self.dns.fake_pool();
        let mtu = self.config.read().inbound.tun.mtu.max(1280);
        (
            pool.gateway_ip(),
            pool.dns_server_ip(),
            pool.network().prefix_len(),
            pool.network().network(),
            mtu,
        )
    }

    /// Injects host DNS servers & search domains discovered externally (e.g. iOS NetworkExtension).
    pub fn set_external_system_dns(&self, servers: Vec<SocketAddr>, search_domains: Vec<String>) {
        self.router.update_local_search_domains(search_domains.clone());
        self.dns.update_system_dns(servers, search_domains, Vec::new());
    }

    fn refresh_system_dns(&self) {
        let phys_if = self.dialer.current_interface().map(|i| i.name);
        let fake_net = Some(self.dns.fake_pool().network());
        let disc = self
            .net_mgr
            .discover_system_dns(phys_if.as_deref(), fake_net);
        if !disc.servers.is_empty()
            || !disc.search_domains.is_empty()
            || !disc.scoped_domain_servers.is_empty()
        {
            info!(
                "已同步宿主机/企业内网 DNS: servers={:?}, search_domains={:?}, scoped_domains={}",
                disc.servers,
                disc.search_domains,
                disc.scoped_domain_servers.len()
            );
        }
        self.router
            .update_local_search_domains(disc.search_domains.clone());
        self.dns.update_system_dns(
            disc.servers,
            disc.search_domains,
            disc.scoped_domain_servers,
        );
    }

    fn spawn_telemetry_loop(weak: std::sync::Weak<Self>) {
        tokio::spawn(async move {
            let mut prev_up = 0u64;
            let mut prev_down = 0u64;
            let mut prev_phys_ip = weak
                .upgrade()
                .and_then(|e| e.dialer.current_bound_ipv4());
            let mut last_events_ver = weak
                .upgrade()
                .map(|e| e.events.version())
                .unwrap_or(0);
            let mut tick = 0u64;
            // 1 Hz tick matches 1-second speed sampling and avoids flooding WKWebView WebSockets
            // with redundant multi-hundred-KB snapshots when the window is idle or App-Napped.
            let mut interval = tokio::time::interval(Duration::from_millis(1000));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;
                let Some(eng) = weak.upgrade() else {
                    break;
                };
                tick = tick.wrapping_add(1);
                let cur_up = eng.upload_total.load(Ordering::Relaxed);
                let cur_down = eng.download_total.load(Ordering::Relaxed);
                eng.upload_speed
                    .store(cur_up.saturating_sub(prev_up), Ordering::Relaxed);
                eng.download_speed
                    .store(cur_down.saturating_sub(prev_down), Ordering::Relaxed);
                prev_up = cur_up;
                prev_down = cur_down;

                #[cfg(target_os = "ios")]
                let flush_mod = 4u64;
                #[cfg(not(target_os = "ios"))]
                let flush_mod = 2u64;
                if tick % flush_mod == 0 {
                    eng.dns.fake_pool().flush_if_dirty();
                }
                // Detect Wi-Fi / corporate office <-> home IP roam (every 5s) and periodic 30s DNS refresh
                #[cfg(not(target_os = "ios"))]
                if tick % 5 == 0 && eng._watcher.lock().is_some() && !eng.is_standby() {
                    let cur_ip = eng.dialer.current_bound_ipv4();
                    let ip_changed = cur_ip != prev_phys_ip;
                    if ip_changed || tick % 30 == 0 {
                        prev_phys_ip = cur_ip;
                        let eng_net = eng.clone();
                        tokio::task::spawn_blocking(move || {
                            if ip_changed {
                                let phys = eng_net.dialer.current_interface();
                                eng_net.net_mgr.rebind_tun_gateway_if_changed(phys.as_ref());
                            }
                            eng_net.refresh_system_dns();
                        });
                    }
                }
                #[cfg(target_os = "ios")]
                let _ = &mut prev_phys_ip;

                if eng.event_tx.receiver_count() > 0 {
                    let cur_ver = eng.events.version();
                    let events = if cur_ver != last_events_ver {
                        last_events_ver = cur_ver;
                        Some(eng.events.list())
                    } else {
                        None
                    };
                    let evt = TelemetryEvent {
                        status: eng.status().await,
                        recent_connections: eng.recent_connections(),
                        events,
                    };
                    let _ = eng.event_tx.send(evt);
                }
            }
        });
    }

    async fn restart_mixed_listener(self: &Arc<Self>) -> Result<SocketAddr> {
        let (bind_addr, port) = {
            let cfg = self.config.read();
            (cfg.inbound.effective_bind_address(), cfg.inbound.mixed_port)
        };
        let mut guard = self.mixed_handle.lock().await;
        if let Some(old) = guard.take() {
            old.stop_and_wait().await;
        }
        let disp: Arc<dyn InboundDispatcher> = self.clone();
        let handle = start_mixed_inbound(&bind_addr, port, disp).await?;
        let addr = handle.listen_addr();
        *guard = Some(handle);
        Ok(addr)
    }

    pub async fn mixed_listen_addr(&self) -> Option<SocketAddr> {
        self.mixed_handle.lock().await.as_ref().map(|h| h.listen_addr())
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<TelemetryEvent> {
        self.event_tx.subscribe()
    }

    pub fn list_events(&self) -> Vec<RouterEvent> {
        self.events.list()
    }

    pub fn clear_resolved_events(&self) -> Vec<RouterEvent> {
        self.events.clear_resolved();
        self.events.list()
    }

    pub fn dismiss_event(&self, event_id: &str) -> Vec<RouterEvent> {
        self.events.resolve_by_id(event_id);
        self.events.list()
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn get_config(&self) -> AppConfig {
        self.config.read().clone()
    }

    pub fn get_raw_config_text(&self) -> Result<String> {
        if self.config_path.exists() {
            Ok(fs::read_to_string(&self.config_path)?)
        } else {
            self.config.read().to_formatted_string(false)
        }
    }

    fn save_config_file(&self, cfg: &AppConfig) -> Result<()> {
        self.last_self_save_ms
            .store(current_epoch_ms(), Ordering::Relaxed);
        let res = cfg.save_to_path(&self.config_path);
        self.last_self_save_ms
            .store(current_epoch_ms(), Ordering::Relaxed);
        res
    }

    pub async fn update_raw_config_text(self: &Arc<Self>, raw_text: &str) -> Result<AppConfig> {
        let is_toml = self
            .config_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("toml"))
            .unwrap_or(false);
        let parsed = AppConfig::parse_str(raw_text, is_toml)?;
        self.last_self_save_ms
            .store(current_epoch_ms(), Ordering::Relaxed);
        core_config::write_file_atomic_preserving_user(&self.config_path, raw_text.as_bytes())?;
        if !parsed.outbounds.is_empty() || !parsed.subscriptions.is_empty() {
            let bak = AppConfig::backup_config_path(&self.config_path);
            let _ = core_config::write_file_atomic_preserving_user(&bak, raw_text.as_bytes());
        } else {
            AppConfig::clear_backup_for_path(&self.config_path);
        }
        self.last_self_save_ms
            .store(current_epoch_ms(), Ordering::Relaxed);
        self.apply_config_in_memory(parsed.clone()).await?;
        Ok(parsed)
    }

    pub async fn update_config(self: &Arc<Self>, new_cfg: AppConfig) -> Result<()> {
        self.save_config_file(&new_cfg)?;
        self.apply_config_in_memory(new_cfg).await
    }

    /// Atomically creates or updates a standalone top-level node directly on `Engine`'s authoritative
    /// `AppConfig` so concurrent frontend tabs can never overwrite `subscriptions` or `rules`.
    pub async fn upsert_standalone_outbound(
        self: &Arc<Self>,
        original_name: Option<String>,
        outbound: OutboundConfig,
    ) -> Result<AppConfig> {
        let new_name = outbound.name().trim().to_string();
        if new_name.is_empty() {
            bail!("节点名称不能为空");
        }

        let mut cfg = self.get_config();
        if let Some(orig) = original_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(slot) = cfg.outbounds.iter_mut().find(|o| o.name() == orig) {
                *slot = outbound;
            } else {
                cfg.outbounds.push(outbound);
            }

            if new_name != orig {
                if cfg.selected_global.as_deref() == Some(orig) {
                    cfg.selected_global = Some(new_name.clone());
                }
                for ob in &mut cfg.outbounds {
                    if ob.detour() == Some(orig) {
                        ob.set_detour(Some(new_name.clone()));
                    }
                }
                for sub in &mut cfg.subscriptions {
                    if sub.detour.as_deref() == Some(orig) {
                        sub.detour = Some(new_name.clone());
                    }
                }
                cfg.rules = cfg
                    .rules
                    .into_iter()
                    .map(|r| rewrite_top_rule_target(&r, orig, &new_name))
                    .collect();
            }
            self.events
                .resolve_relay_events_for_owner(&OutboundManager::top_node_key(orig));
        } else {
            cfg.outbounds.push(outbound);
        }

        self.events
            .resolve_relay_events_for_owner(&OutboundManager::top_node_key(&new_name));
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    /// Atomically deletes a standalone top-level node and sanitizes any rules / detours referencing it.
    pub async fn delete_standalone_outbound(self: &Arc<Self>, name: &str) -> Result<AppConfig> {
        let mut cfg = self.get_config();
        cfg.outbounds.retain(|o| o.name() != name);
        self.events
            .resolve_relay_events_for_owner(&OutboundManager::top_node_key(name));
        sanitize_top_level_rules(&mut cfg);
        if cfg.outbounds.is_empty() && cfg.subscriptions.is_empty() {
            AppConfig::clear_backup_for_path(&self.config_path);
        }
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    /// Atomically updates ONLY user custom top-level `rules` on the authoritative `AppConfig`,
    /// guaranteeing zero accidental loss of `outbounds`, `subscriptions`, or `BUILTIN-GROUP`!
    pub async fn set_custom_rules(self: &Arc<Self>, mut rules: Vec<String>) -> Result<AppConfig> {
        core_config::ensure_builtin_group_in_rules(&mut rules);
        let mut cfg = self.get_config();
        cfg.rules = rules;
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    pub async fn apply_config_in_memory(self: &Arc<Self>, mut new_cfg: AppConfig) -> Result<()> {
        core_config::ensure_builtin_group_in_rules(&mut new_cfg.rules);
        new_cfg.validate()?;
        let port_changed = {
            let old = self.config.read();
            old.inbound.mixed_port != new_cfg.inbound.mixed_port
                || old.inbound.effective_bind_address() != new_cfg.inbound.effective_bind_address()
        };

        self.dns.update_nameservers(&new_cfg.dns.nameservers);
        self.dns.update_policies(&merged_dns_policies(&new_cfg));
        self.dns.update_fake_ip_filter(&new_cfg.dns.fake_ip_filter);
        self.outbounds
            .reload(&new_cfg.outbounds, &new_cfg.subscriptions)?;
        self.net_mgr
            .sync_tun_bypass_ips(&self.outbounds.collect_upstream_ipv4_servers());
        self.router.update_from_config(&new_cfg)?;
        *self.config.write() = new_cfg;

        if port_changed && !self.is_standby() {
            self.restart_mixed_listener().await?;
            if *self.system_proxy_active.lock() {
                let port = self.config.read().inbound.mixed_port;
                let _ = self.net_mgr.enable_system_proxy("127.0.0.1", port);
            }
        }
        info!("两级路由与订阅配置已完成无损热更新");
        Ok(())
    }

    pub async fn set_routing_mode(
        self: &Arc<Self>,
        mode: RoutingMode,
        selected_global: Option<String>,
    ) -> Result<()> {
        let mut cfg = self.get_config();
        cfg.mode = mode;
        if selected_global.is_some() {
            cfg.selected_global = selected_global;
        }
        self.update_config(cfg).await
    }

    // ========================================================================
    // Encapsulated Subscription Management & Internal Sub-Router Controls
    // ========================================================================

    pub async fn import_subscription(
        self: &Arc<Self>,
        url: &str,
        custom_name: Option<String>,
    ) -> Result<SubscriptionSyncSummary> {
        let trimmed_url = url.trim();
        if trimmed_url.is_empty() {
            bail!("订阅链接不能为空");
        }
        let existing_id = {
            let cfg = self.config.read();
            cfg.subscriptions
                .iter()
                .find(|s| s.url == trimmed_url)
                .map(|s| s.id.clone())
        };
        let sub_id =
            existing_id.unwrap_or_else(|| format!("sub-{}", &Uuid::new_v4().to_string()[..8]));

        let summary = self
            .sync_subscription_internal(&sub_id, trimmed_url, custom_name)
            .await?;

        // Kick off non-blocking background `/cdn-cgi/trace` probe across the subscription's nodes
        let eng_bg = self.clone();
        let sid_bg = summary.subscription.id.clone();
        tokio::spawn(async move {
            let _ = eng_bg.probe_subscription_nodes(&sid_bg).await;
        });

        Ok(summary)
    }

    pub async fn refresh_subscription(
        self: &Arc<Self>,
        sub_id: &str,
    ) -> Result<SubscriptionSyncSummary> {
        let (url, existing_name) = {
            let cfg = self.config.read();
            let sub = cfg
                .subscriptions
                .iter()
                .find(|s| s.id == sub_id)
                .ok_or_else(|| anyhow!("未找到订阅 ID: '{}'", sub_id))?;
            (sub.url.clone(), Some(sub.name.clone()))
        };
        let summary = self
            .sync_subscription_internal(sub_id, &url, existing_name)
            .await?;

        let eng_bg = self.clone();
        let sid_bg = sub_id.to_string();
        tokio::spawn(async move {
            let _ = eng_bg.probe_subscription_nodes(&sid_bg).await;
        });

        Ok(summary)
    }

    async fn sync_subscription_internal(
        self: &Arc<Self>,
        sub_id: &str,
        url: &str,
        preferred_name: Option<String>,
    ) -> Result<SubscriptionSyncSummary> {
        let fetched = fetch_subscription_url(url, &self.dialer, &self.dns).await?;
        let mut parsed = parse_clash_subscription(&fetched.body)?;

        let mut cfg = self.get_config();
        let old_sub = cfg
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .cloned();

        // Carry over previously probed `(exit_ip, country_code)` onto matching refreshed nodes
        if let Some(ref prev) = old_sub {
            let prev_geo: HashMap<&str, (Option<String>, Option<String>)> = prev
                .nodes
                .iter()
                .map(|n| {
                    (
                        n.name(),
                        (
                            n.exit_ip().map(String::from),
                            n.country_code().map(String::from),
                        ),
                    )
                })
                .collect();
            for n in &mut parsed.nodes {
                if let Some((ip, cc)) = prev_geo.get(n.name()) {
                    n.set_probe_geo(ip.clone(), cc.clone());
                }
            }
        }

        // Ensure unique top-level subscription name
        let mut taken_top: HashSet<String> = HashSet::new();
        taken_top.insert("DIRECT".to_string());
        taken_top.insert("REJECT".to_string());
        taken_top.insert(SUB_AUTO_FASTEST.to_string());
        for ob in &cfg.outbounds {
            taken_top.insert(ob.name().to_string());
        }
        for s in &cfg.subscriptions {
            if s.id != sub_id {
                taken_top.insert(s.name.clone());
            }
        }

        let base_name = preferred_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(fetched.suggested_name)
            .unwrap_or_else(|| "Clash订阅".to_string());
        let mut sub_name = base_name.clone();
        let mut sfx = 2usize;
        while taken_top.contains(&sub_name) {
            sub_name = format!("{}-{}", base_name, sfx);
            sfx += 1;
        }

        let new_node_names: HashSet<String> =
            parsed.nodes.iter().map(|n| n.name().to_string()).collect();

        // Preserve user's internal rules & evaluate offline transitions if upstream dropped any bound node!
        let mut internal_rules = old_sub
            .as_ref()
            .map(|s| s.internal_rules.clone())
            .unwrap_or_default();

        for ir in &mut internal_rules {
            if ir.target == SUB_AUTO_FASTEST {
                ir.target_offline = false;
                continue;
            }
            if let Some(region_cc) = parse_region_target(&ir.target) {
                ir.target_country = Some(region_cc.clone());
                let has_any_in_region = parsed.nodes.iter().any(|n| {
                    n.effective_country()
                        .map(|c| c.eq_ignore_ascii_case(&region_cc))
                        .unwrap_or(false)
                });
                if has_any_in_region {
                    ir.target_offline = false;
                    self.events.resolve_by_rule(sub_id, &ir.id);
                } else {
                    ir.target_offline = true;
                    let expr = format!("{},{}", ir.kind, ir.pattern);
                    let cc_label = country_display_name(&region_cc);
                    self.events.upsert_rule_event(
                        EventKind::SameRegionExhausted,
                        EventSeverity::Critical,
                        sub_id,
                        &sub_name,
                        &ir.id,
                        &expr,
                        &ir.target,
                        Some(region_cc),
                        None,
                        false,
                        format!(
                            "订阅「{}」刷新后已无任何 {} 可用节点，内部规则 ({}) 已进入阻断保护态",
                            sub_name, cc_label, expr
                        ),
                    );
                }
                continue;
            }
            if new_node_names.contains(&ir.target) {
                ir.target_offline = false;
                self.events.resolve_by_rule(sub_id, &ir.id);
                continue;
            }

            // Target node disappeared from upstream subscription!
            let expected_cc = ir.target_country.clone().or_else(|| {
                old_sub
                    .as_ref()
                    .and_then(|s| s.nodes.iter().find(|n| n.name() == ir.target))
                    .and_then(|n| n.effective_country())
            });
            ir.target_country = expected_cc.clone();
            ir.target_offline = true;
            let expr = format!("{},{}", ir.kind, ir.pattern);

            match ir.failover {
                RuleFailoverPolicy::Reject => {
                    self.events.upsert_rule_event(
                        EventKind::RuleTargetOffline,
                        EventSeverity::Critical,
                        sub_id,
                        &sub_name,
                        &ir.id,
                        &expr,
                        &ir.target,
                        expected_cc,
                        None,
                        false,
                        format!(
                            "订阅「{}」刷新后节点「{}」已下线，内部规则 ({}) 默认进入阻断保护态，请在下方指定新节点或开启同国家容灾",
                            sub_name, ir.target, expr
                        ),
                    );
                }
                RuleFailoverPolicy::SameRegion => {
                    let replacement = expected_cc.as_deref().and_then(|cc| {
                        parsed.nodes.iter().find(|n| {
                            n.effective_country()
                                .map(|c| c.eq_ignore_ascii_case(cc))
                                .unwrap_or(false)
                        })
                    });
                    if let Some(rep_node) = replacement {
                        let old_target = ir.target.clone();
                        let new_target = rep_node.name().to_string();
                        let cc_str = expected_cc.clone().unwrap_or_default();
                        ir.target = new_target.clone();
                        ir.target_offline = false;
                        self.events.upsert_rule_event(
                            EventKind::SameRegionFailover,
                            EventSeverity::Info,
                            sub_id,
                            &sub_name,
                            &ir.id,
                            &expr,
                            &old_target,
                            expected_cc,
                            Some(new_target.clone()),
                            false,
                            format!(
                                "订阅「{}」刷新后原节点「{}」已下线，已按同国家策略 ({}) 自动切换至「{}」",
                                sub_name,
                                old_target,
                                country_display_name(&cc_str),
                                new_target
                            ),
                        );
                    } else {
                        let cc_label = expected_cc
                            .as_deref()
                            .map(country_display_name)
                            .unwrap_or("未知地区");
                        self.events.upsert_rule_event(
                            EventKind::SameRegionExhausted,
                            EventSeverity::Critical,
                            sub_id,
                            &sub_name,
                            &ir.id,
                            &expr,
                            &ir.target,
                            expected_cc,
                            None,
                            false,
                            format!(
                                "订阅「{}」原节点「{}」已下线，且同地区 ({}) 无任何可用节点，已阻断该规则流量",
                                sub_name, ir.target, cc_label
                            ),
                        );
                    }
                }
            }
        }

        let prev_mode = old_sub
            .as_ref()
            .map(|s| s.default_mode)
            .unwrap_or(SubDefaultMode::AutoFastest);
        let prev_selected = old_sub.as_ref().and_then(|s| s.selected_node.clone()).filter(|sel| {
            new_node_names.contains(sel)
        });
        let default_mode = if prev_mode == SubDefaultMode::Manual && prev_selected.is_none() {
            SubDefaultMode::AutoFastest
        } else {
            prev_mode
        };

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let imported_nodes = parsed.nodes.len();
        let skipped_proxies = parsed.skipped_proxies;

        let prev_detour = old_sub.as_ref().and_then(|s| s.detour.clone());
        let sub_record = SubscriptionConfig {
            id: sub_id.to_string(),
            name: sub_name,
            url: url.to_string(),
            updated_at_ms: now_ms,
            update_interval_hours: fetched.update_interval_hours,
            user_info: fetched.user_info,
            nameserver_policy: parsed.nameserver_policy,
            nodes: parsed.nodes,
            internal_rules,
            default_mode,
            selected_node: prev_selected,
            tolerance_ms: old_sub.map(|s| s.tolerance_ms).unwrap_or(50),
            detour: prev_detour,
        };

        if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            *slot = sub_record.clone();
        } else {
            cfg.subscriptions.push(sub_record.clone());
        }

        sanitize_top_level_rules(&mut cfg);
        self.update_config(cfg.clone()).await?;

        Ok(SubscriptionSyncSummary {
            subscription: sub_record,
            imported_nodes,
            skipped_proxies,
            config: cfg,
        })
    }

    pub async fn delete_subscription(self: &Arc<Self>, sub_id: &str) -> Result<AppConfig> {
        let mut cfg = self.get_config();
        let before = cfg.subscriptions.len();
        cfg.subscriptions.retain(|s| s.id != sub_id);
        if cfg.subscriptions.len() == before {
            bail!("未找到订阅 ID: '{}'", sub_id);
        }
        self.events.remove_by_subscription(sub_id);
        sanitize_top_level_rules(&mut cfg);
        if cfg.outbounds.is_empty() && cfg.subscriptions.is_empty() {
            AppConfig::clear_backup_for_path(&self.config_path);
        }
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    pub async fn set_subscription_default_exit(
        self: &Arc<Self>,
        sub_id: &str,
        default_mode: SubDefaultMode,
        selected_node: Option<String>,
    ) -> Result<AppConfig> {
        let mut cfg = self.get_config();
        let sub = cfg
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| anyhow!("未找到订阅 ID: '{}'", sub_id))?;

        sub.default_mode = default_mode;
        if let Some(sel) = selected_node {
            if !sub.nodes.iter().any(|n| n.name() == sel) {
                bail!("节点 '{}' 不属于订阅 '{}'", sel, sub.name);
            }
            sub.selected_node = Some(sel);
        } else if default_mode == SubDefaultMode::Manual && sub.selected_node.is_none() {
            sub.selected_node = sub.nodes.first().map(|n| n.name().to_string());
        }

        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    pub async fn update_subscription_internal_rules(
        self: &Arc<Self>,
        sub_id: &str,
        mut rules: Vec<SubInternalRule>,
    ) -> Result<AppConfig> {
        let mut cfg = self.get_config();
        let sub = cfg
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| anyhow!("未找到订阅 ID: '{}'", sub_id))?;

        for r in &mut rules {
            if r.id.trim().is_empty() {
                r.id = format!("ir-{}", &Uuid::new_v4().to_string()[..8]);
            }
            if let Some(region_cc) = parse_region_target(&r.target) {
                r.target = format!("REGION:{}", region_cc);
                r.target_country = Some(region_cc);
                r.target_offline = false;
            } else if r.target != SUB_AUTO_FASTEST {
                let inferred = self
                    .outbounds
                    .effective_sub_node_country(sub_id, &r.target)
                    .or_else(|| {
                        sub.nodes
                            .iter()
                            .find(|n| n.name() == r.target)
                            .and_then(|n| n.effective_country())
                    });
                if inferred.is_some() {
                    r.target_country = inferred;
                }
                if sub.nodes.iter().any(|n| n.name() == r.target) {
                    r.target_offline = false;
                }
            } else {
                r.target_offline = false;
            }
        }

        sub.internal_rules = rules;
        cfg.validate()?;
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    pub async fn set_subscription_detour(
        self: &Arc<Self>,
        sub_id: &str,
        detour: Option<String>,
    ) -> Result<AppConfig> {
        let mut cfg = self.get_config();
        let sub = cfg
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| anyhow!("未找到订阅 ID: '{}'", sub_id))?;

        sub.detour = detour
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        cfg.validate()?;
        self.events.resolve_relay_events_for_owner(sub_id);
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    pub async fn set_builtin_rules(
        self: &Arc<Self>,
        builtin: BuiltinRulesConfig,
    ) -> Result<AppConfig> {
        let mut cfg = self.get_config();
        cfg.builtin_rules = builtin;
        self.update_config(cfg.clone()).await?;
        Ok(cfg)
    }

    pub fn builtin_ruleset_status(&self) -> BuiltinRulesetStatus {
        self.router.builtin_ruleset_status()
    }

    /// Downloads fresh authoritative `Loyalsoldier` GeoIP & GeoSite rulesets, runs anti-pollution
    /// canary + entry-count checks, persists compressed snapshots to `<config_dir>/rulesets/`,
    /// and atomically swaps the in-memory `Router` database.
    pub async fn refresh_builtin_rulesets(self: &Arc<Self>) -> Result<BuiltinRulesetStatus> {
        const GEOIP_CN_URL: &str =
            "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt";
        const GEOSITE_CN_URL: &str =
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/direct-list.txt";
        const APPLE_CN_URL: &str =
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/apple-cn.txt";
        const ADS_URL: &str =
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/reject-list.txt";

        let preferred_proxy = self.pick_preferred_download_proxy();
        let pref = preferred_proxy.as_deref();

        let (geoip_txt, cn_txt, apple_txt, ads_txt) = tokio::try_join!(
            fetch_text_url_via_proxy_or_direct(
                GEOIP_CN_URL,
                pref,
                &self.outbounds,
                &self.dialer,
                &self.dns
            ),
            fetch_text_url_via_proxy_or_direct(
                GEOSITE_CN_URL,
                pref,
                &self.outbounds,
                &self.dialer,
                &self.dns
            ),
            fetch_text_url_via_proxy_or_direct(
                APPLE_CN_URL,
                pref,
                &self.outbounds,
                &self.dialer,
                &self.dns
            ),
            fetch_text_url_via_proxy_or_direct(
                ADS_URL,
                pref,
                &self.outbounds,
                &self.dialer,
                &self.dns
            ),
        )?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let ruleset_dir = self
            .config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("rulesets");

        let db = BuiltinRulesetDb::compile_verify_and_persist(
            &geoip_txt,
            &cn_txt,
            &apple_txt,
            &ads_txt,
            "Loyalsoldier 在线权威库".to_string(),
            now_ms,
            &ruleset_dir,
        )?;

        Ok(self.router.swap_builtin_ruleset(Arc::new(db)))
    }

    fn pick_preferred_download_proxy(&self) -> Option<String> {
        let cfg = self.config.read();
        if let Some(ref g) = cfg.selected_global {
            if !matches!(g.as_str(), "DIRECT" | "REJECT") {
                return Some(g.clone());
            }
        }
        for r in cfg.rules.iter().rev() {
            let t = r.trim();
            if let Some(rest) = t.strip_prefix("FINAL,").or_else(|| t.strip_prefix("MATCH,")) {
                let target = rest.trim();
                if !matches!(target, "DIRECT" | "REJECT") {
                    return Some(target.to_string());
                }
            }
        }
        cfg.subscriptions
            .first()
            .map(|s| s.name.clone())
            .or_else(|| cfg.outbounds.first().map(|o| o.name().to_string()))
    }

    /// Probes all nodes inside `sub_id` via `/cdn-cgi/trace` and persists `(exit_ip, country_code)` to disk.
    pub async fn probe_subscription_nodes(
        self: &Arc<Self>,
        sub_id: &str,
    ) -> Result<(Option<String>, HashMap<String, Option<NodeProbeResult>>)> {
        let (winner, results) = self.outbounds.probe_all_sub_nodes(sub_id).await?;
        self.persist_sub_probe_results(sub_id, &results);
        Ok((winner, results))
    }

    pub async fn probe_single_sub_node(
        self: &Arc<Self>,
        sub_id: &str,
        node_name: &str,
    ) -> Result<NodeProbeResult> {
        let res = self.outbounds.probe_sub_node(sub_id, node_name).await?;
        let mut single = HashMap::new();
        single.insert(node_name.to_string(), Some(res.clone()));
        self.persist_sub_probe_results(sub_id, &single);
        Ok(res)
    }

    fn persist_sub_probe_results(
        &self,
        sub_id: &str,
        results: &HashMap<String, Option<NodeProbeResult>>,
    ) {
        let mut cfg = self.config.write();
        let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        let mut changed = false;
        let mut discovered_cc: HashMap<String, String> = HashMap::new();

        for node in &mut sub.nodes {
            if let Some(Some(probe)) = results.get(node.name()) {
                if probe.exit_ip.is_some() || probe.country_code.is_some() {
                    if node.exit_ip() != probe.exit_ip.as_deref()
                        || node.country_code() != probe.country_code.as_deref()
                    {
                        node.set_probe_geo(probe.exit_ip.clone(), probe.country_code.clone());
                        changed = true;
                    }
                    if let Some(ref cc) = probe.country_code {
                        discovered_cc.insert(node.name().to_string(), cc.clone());
                    }
                }
            }
        }

        for ir in &mut sub.internal_rules {
            if let Some(cc) = discovered_cc.get(&ir.target) {
                if ir.target_country.as_ref() != Some(cc) {
                    ir.target_country = Some(cc.clone());
                    changed = true;
                }
            }
        }

        if changed {
            let _ = self.save_config_file(&cfg);
        }
    }

    // ========================================================================
    // Event Center Remediation Actions
    // ========================================================================

    /// User action 1 in Event Center: Reassign a broken internal rule to `new_target`.
    pub async fn resolve_event_rebind_node(
        self: &Arc<Self>,
        event_id: &str,
        new_target: &str,
    ) -> Result<(AppConfig, Vec<RouterEvent>)> {
        let evt = self
            .events
            .get(event_id)
            .ok_or_else(|| anyhow!("未找到事件 ID: '{}'", event_id))?;

        let mut cfg = self.get_config();
        let sub = cfg
            .subscriptions
            .iter_mut()
            .find(|s| s.id == evt.subscription_id)
            .ok_or_else(|| anyhow!("关联订阅已不存在"))?;

        if new_target != SUB_AUTO_FASTEST
            && parse_region_target(new_target).is_none()
            && !sub.nodes.iter().any(|n| n.name() == new_target)
        {
            bail!("节点 '{}' 不属于订阅 '{}'", new_target, sub.name);
        }

        let new_cc = if new_target == SUB_AUTO_FASTEST {
            None
        } else if let Some(rcc) = parse_region_target(new_target) {
            Some(rcc)
        } else {
            self.outbounds
                .effective_sub_node_country(&evt.subscription_id, new_target)
        };

        let rule = sub
            .internal_rules
            .iter_mut()
            .find(|r| r.id == evt.rule_id)
            .ok_or_else(|| anyhow!("关联的订阅内部规则已不存在"))?;

        rule.target = new_target.to_string();
        rule.target_offline = false;
        rule.target_country = new_cc;

        self.update_config(cfg.clone()).await?;
        // Reset failure counter on newly assigned target so it gets a fresh chance
        self.outbounds
            .mark_node_success(&OutboundManager::sub_node_key(&evt.subscription_id, new_target));
        self.events.resolve_by_rule(&evt.subscription_id, &evt.rule_id);

        Ok((cfg, self.events.list()))
    }

    /// User action 2 in Event Center: Enable `SameRegion` automatic failover for the rule & switch immediately.
    pub async fn resolve_event_enable_same_region(
        self: &Arc<Self>,
        event_id: &str,
    ) -> Result<(AppConfig, Vec<RouterEvent>, Option<String>)> {
        let evt = self
            .events
            .get(event_id)
            .ok_or_else(|| anyhow!("未找到事件 ID: '{}'", event_id))?;

        let mut cfg = self.get_config();
        let sub_rt = self
            .outbounds
            .get_subscription_by_id(&evt.subscription_id)
            .ok_or_else(|| anyhow!("关联订阅已不存在"))?;

        let expected_cc = evt
            .expected_country
            .clone()
            .or_else(|| {
                self.outbounds
                    .effective_sub_node_country(&evt.subscription_id, &evt.failed_node)
            });

        let chosen_backup = expected_cc.as_deref().and_then(|cc| {
            self.outbounds
                .same_region_candidates(&sub_rt, &evt.failed_node, cc)
                .into_iter()
                .next()
                .map(|(n, _)| n)
        });

        let sub = cfg
            .subscriptions
            .iter_mut()
            .find(|s| s.id == evt.subscription_id)
            .ok_or_else(|| anyhow!("关联订阅已不存在"))?;
        let rule = sub
            .internal_rules
            .iter_mut()
            .find(|r| r.id == evt.rule_id)
            .ok_or_else(|| anyhow!("关联的订阅内部规则已不存在"))?;

        rule.failover = RuleFailoverPolicy::SameRegion;
        if expected_cc.is_some() {
            rule.target_country = expected_cc.clone();
        }

        if let Some(ref backup_name) = chosen_backup {
            // If original node was permanently removed on refresh, rebind to the chosen same-region node
            if rule.target_offline {
                rule.target = backup_name.clone();
                rule.target_offline = false;
            }
            self.events.resolve_by_rule(&evt.subscription_id, &evt.rule_id);
            let cc_label = expected_cc
                .as_deref()
                .map(country_display_name)
                .unwrap_or("同地区");
            self.events.upsert_rule_event(
                EventKind::SameRegionFailover,
                EventSeverity::Info,
                &evt.subscription_id,
                &evt.subscription_name,
                &evt.rule_id,
                &evt.rule_expr,
                &evt.failed_node,
                expected_cc,
                Some(backup_name.clone()),
                false,
                format!(
                    "已为规则 ({}) 开启同国家自动容灾，当前由 {} 节点「{}」接管",
                    evt.rule_expr, cc_label, backup_name
                ),
            );
        }

        self.update_config(cfg.clone()).await?;
        Ok((cfg, self.events.list(), chosen_backup))
    }

    /// User action 3 in Event Center: Clear cooldown for a degraded relay jump host and probe it immediately.
    pub async fn retry_relay_event(self: &Arc<Self>, event_id: &str) -> Result<Vec<RouterEvent>> {
        let evt = self
            .events
            .get(event_id)
            .ok_or_else(|| anyhow!("未找到事件 ID: '{}'", event_id))?;

        self.outbounds
            .clear_relay_cooldown_for_pair(&evt.subscription_name, &evt.failed_node);

        match self.outbounds.probe_top_target(&evt.failed_node).await {
            Ok(_) => {
                self.events
                    .resolve_relay_events_for_pair(&evt.subscription_id, &evt.failed_node);
                Ok(self.events.list())
            }
            Err(e) => bail!("前置跳板「{}」探测仍不可达: {:#}", evt.failed_node, e),
        }
    }

    // ========================================================================
    // System Network Controls & Top-Level Probes
    // ========================================================================

    pub async fn set_allow_lan(self: &Arc<Self>, enabled: bool) -> Result<()> {
        let prev_inbound = self.config.read().inbound.clone();
        let next_bind = if enabled {
            "0.0.0.0".to_string()
        } else {
            "127.0.0.1".to_string()
        };

        {
            let mut cfg = self.config.write();
            cfg.inbound.allow_lan = enabled;
            cfg.inbound.bind_address = next_bind.clone();
        }

        if !self.is_standby() {
            if let Err(err) = self.restart_mixed_listener().await {
                self.config.write().inbound = prev_inbound;
                let _ = self.restart_mixed_listener().await;
                return Err(err);
            }
        }

        let cfg = self.config.read().clone();
        self.save_config_file(&cfg)?;
        info!(
            "局域网连接已{} (监听地址: {}:{})",
            if enabled { "开启" } else { "关闭" },
            next_bind,
            cfg.inbound.mixed_port
        );
        Ok(())
    }

    pub fn is_service_mode(&self) -> bool {
        self.service_mode
    }

    pub fn is_standby(&self) -> bool {
        self.standby.load(Ordering::SeqCst)
    }

    /// Leaves LaunchDaemon standby mode (idempotent), reloading latest config from disk,
    /// starting the Mixed inbound listener, and restoring System Proxy & TUN without prompting.
    pub async fn activate_from_standby(
        self: &Arc<Self>,
        #[cfg_attr(target_os = "ios", allow(unused_variables))] override_tun: Option<bool>,
    ) -> Result<EngineStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        let was_standby = self.is_standby();
        let has_mixed = self.mixed_handle.lock().await.is_some();

        if was_standby || !has_mixed {
            if self.config_path.exists() {
                if let Ok(fresh_cfg) = AppConfig::load_from_path(&self.config_path) {
                    if let Err(e) = self.apply_config_in_memory(fresh_cfg).await {
                        warn!("激活服务模式时重载配置失败，沿用内存配置: {:#}", e);
                    }
                }
            }
            if self.mixed_handle.lock().await.is_none() {
                self.restart_mixed_listener().await?;
            }
            self.standby.store(false, Ordering::SeqCst);
            self.refresh_system_dns();

            let cfg = self.config.read().clone();
            if cfg.inbound.system_proxy && !*self.system_proxy_active.lock() {
                if let Err(e) = self.set_system_proxy(true).await {
                    warn!("激活服务模式时恢复系统代理失败: {:#}", e);
                }
            }
            #[cfg(not(target_os = "ios"))]
            {
                let want_tun = override_tun.unwrap_or(cfg.inbound.tun.enabled);
                if want_tun && MacosNetManager::is_root() && self.tun_handle.lock().await.is_none() {
                    if let Err(e) = self.set_tun_enabled(true).await {
                        warn!("激活服务模式时开启 TUN 失败: {:#}", e);
                    }
                }
            }
            info!("Prometheus Engine 已从待命态激活");
        } else {
            #[cfg(not(target_os = "ios"))]
            if override_tun == Some(true)
                && MacosNetManager::is_root()
                && self.tun_handle.lock().await.is_none()
            {
                if let Err(e) = self.set_tun_enabled(true).await {
                    warn!("服务激活请求补启 TUN 失败: {:#}", e);
                }
            }
        }

        Ok(self.status().await)
    }

    /// Enters LaunchDaemon standby mode: cleanly disables System Proxy, stops TUN & Mixed inbound
    /// without mutating persisted `system_proxy`/`tun.enabled` preferences, while keeping `:19090` alive.
    pub async fn enter_standby(self: &Arc<Self>) -> Result<EngineStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        self.standby.store(true, Ordering::SeqCst);
        let _ = self.close_all_connections();
        self.dns.fake_pool().flush_if_dirty();
        if let Some(mixed) = self.mixed_handle.lock().await.take() {
            mixed.stop_and_wait().await;
        }
        if *self.system_proxy_active.lock() {
            let _ = self.net_mgr.disable_system_proxy();
            *self.system_proxy_active.lock() = false;
        }
        #[cfg(not(target_os = "ios"))]
        if let Some(tun) = self.tun_handle.lock().await.take() {
            self.dialer.set_tun_active(false);
            tun.stop().await;
        }
        self.stop_packet_tunnel().await;
        info!("Prometheus Engine 已进入待命态，系统代理与 TUN 路由已安全回滚");
        Ok(self.status().await)
    }

    pub async fn set_system_proxy(self: &Arc<Self>, enabled: bool) -> Result<()> {
        if enabled {
            if self.is_standby() {
                if self.mixed_handle.lock().await.is_none() {
                    self.restart_mixed_listener().await?;
                }
                self.standby.store(false, Ordering::SeqCst);
            }
            let port = self
                .mixed_listen_addr()
                .await
                .map(|a| a.port())
                .unwrap_or_else(|| self.config.read().inbound.mixed_port);
            self.net_mgr.enable_system_proxy("127.0.0.1", port)?;
            *self.system_proxy_active.lock() = true;
        } else {
            self.net_mgr.disable_system_proxy()?;
            *self.system_proxy_active.lock() = false;
        }
        let mut cfg = self.config.write();
        cfg.inbound.system_proxy = enabled;
        let _ = self.save_config_file(&cfg);
        Ok(())
    }

    pub async fn set_tun_enabled(self: &Arc<Self>, enabled: bool) -> Result<()> {
        #[cfg(target_os = "ios")]
        {
            let mut cfg = self.config.write();
            cfg.inbound.tun.enabled = enabled;
            let _ = self.save_config_file(&cfg);
            return Ok(());
        }
        #[cfg(not(target_os = "ios"))]
        {
            if enabled && self.is_standby() {
                if self.mixed_handle.lock().await.is_none() {
                    self.restart_mixed_listener().await?;
                }
                self.standby.store(false, Ordering::SeqCst);
                self.refresh_system_dns();
            }
            let mut guard = self.tun_handle.lock().await;
            if enabled {
                if guard.is_some() {
                    return Ok(());
                }
                let tun_cfg = self.config.read().inbound.tun.clone();
                let bypass_ips = self.outbounds.collect_upstream_ipv4_servers();
                let disp: Arc<dyn InboundDispatcher> = self.clone();
                self.dialer.set_tun_active(true);
                match start_tun_inbound(
                    &tun_cfg,
                    self.dialer.clone(),
                    self.dns.clone(),
                    self.net_mgr.clone(),
                    &bypass_ips,
                    disp,
                )
                .await
                {
                    Ok(handle) => {
                        *guard = Some(handle);
                        self.refresh_system_dns();
                    }
                    Err(e) => {
                        self.dialer.set_tun_active(false);
                        return Err(e);
                    }
                }
            } else if let Some(handle) = guard.take() {
                self.dialer.set_tun_active(false);
                handle.stop().await;
            }

            let mut cfg = self.config.write();
            cfg.inbound.tun.enabled = enabled;
            let _ = self.save_config_file(&cfg);
            Ok(())
        }
    }

    pub fn test_rule(&self, raw_target: &str, process_name: Option<String>) -> RouteDecision {
        let trimmed = raw_target.trim();
        let host = if trimmed.contains("://") {
            url::Url::parse(trimmed)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_else(|| trimmed.to_string())
        } else {
            trimmed.split(':').next().unwrap_or(trimmed).to_string()
        };

        let (proc_name, proc_path) = match process_name {
            Some(raw_p) => {
                let p = raw_p.trim().to_string();
                if p.is_empty() {
                    (None, None)
                } else if p.contains('/') {
                    (
                        Some(core_router::process::display_name_from_path(&p)),
                        Some(p),
                    )
                } else {
                    (Some(p), None)
                }
            }
            None => (None, None),
        };

        let mut ctx = if let Ok(ip) = host.parse::<IpAddr>() {
            RouteContext {
                domain: None,
                dst_ip: Some(ip),
                dst_port: 443,
                is_udp: false,
                process_pid: None,
                process_name: proc_name,
                process_path: proc_path,
                src_addr: None,
            }
        } else {
            RouteContext {
                domain: Some(host),
                dst_ip: None,
                dst_port: 443,
                is_udp: false,
                process_pid: None,
                process_name: proc_name,
                process_path: proc_path,
                src_addr: None,
            }
        };

        let mut dec = self.router.route(&mut ctx);
        // If top-level routes to a Subscription, also preview its Stage-2 internal resolution (& optional jump chain)!
        if let Some(sub_rt) = self.outbounds.get_subscription_by_name(&dec.target) {
            if let Some(ir) =
                match_sub_rules(&sub_rt.compiled_rules, sub_rt.has_process_rules, &mut ctx)
            {
                if let Some(rcc) = parse_region_target(&ir.target) {
                    let chosen = self
                        .outbounds
                        .pick_sub_region_candidates(&sub_rt, &rcc, 1)
                        .into_iter()
                        .next()
                        .map(|(_, n)| n)
                        .unwrap_or_else(|| "无同地区节点".to_string());
                    dec.target = format!(
                        "{} → [{}自动] {}",
                        sub_rt.config.name,
                        country_display_name(&rcc),
                        chosen
                    );
                } else {
                    dec.target = format!("{} → [内部规则] {}", sub_rt.config.name, ir.target);
                }
            } else if let Ok((_, desc)) = self.outbounds.pick_sub_default_node(&sub_rt) {
                dec.target = format!("{} → {}", sub_rt.config.name, desc);
            }
            if let Some(ref detour_name) = sub_rt.config.detour {
                dec.target = format!("{} (前置跳板) → {}", detour_name, dec.target);
            }
        } else if let Some(detour_name) = self.outbounds.get_top_detour(&dec.target) {
            dec.target = format!("{} (前置跳板) → {}", detour_name, dec.target);
        }
        dec
    }

    pub async fn ping_outbound(&self, name: &str) -> Result<(String, NodeProbeResult)> {
        let (resolved_node, res) = self.outbounds.probe_top_target(name).await?;
        // Persist `(exit_ip, country_code)` if `name` is a standalone top-level node
        {
            let mut cfg = self.config.write();
            if let Some(ob) = cfg.outbounds.iter_mut().find(|o| o.name() == name) {
                if res.exit_ip.is_some() || res.country_code.is_some() {
                    ob.set_probe_geo(res.exit_ip.clone(), res.country_code.clone());
                    let _ = self.save_config_file(&cfg);
                }
            }
        }
        Ok((resolved_node, res))
    }

    pub async fn status(&self) -> EngineStatus {
        let cfg = self.config.read().clone();
        #[cfg(not(target_os = "ios"))]
        let mut tun_if = self
            .tun_handle
            .lock()
            .await
            .as_ref()
            .map(|t| t.interface_name().to_string());
        #[cfg(target_os = "ios")]
        let mut tun_if: Option<String> = None;
        if tun_if.is_none() && self.packet_tunnel_handle.lock().await.is_some() {
            tun_if = Some("utun-ios".to_string());
        }
        let phys_if = self.dialer.current_interface().map(|i| i.name);
        let lan_ip = detect_lan_ipv4(phys_if.as_deref()).map(|ip| ip.to_string());
        let (bind_address, mixed_port) = self
            .mixed_handle
            .lock()
            .await
            .as_ref()
            .map(|h| {
                let addr = h.listen_addr();
                (addr.ip().to_string(), addr.port())
            })
            .unwrap_or_else(|| (cfg.inbound.effective_bind_address(), cfg.inbound.mixed_port));
        let allow_lan = cfg.inbound.lan_enabled();

        // Top-level peers ONLY!
        let mut outbound_names = vec!["DIRECT".to_string(), "REJECT".to_string()];
        for ob in &cfg.outbounds {
            outbound_names.push(ob.name().to_string());
        }
        for sub in &cfg.subscriptions {
            outbound_names.push(sub.name.clone());
        }

        EngineStatus {
            running: true,
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            is_root: MacosNetManager::is_root(),
            service_mode: self.service_mode,
            standby: self.is_standby(),
            config_path: self.config_path.display().to_string(),
            mixed_port,
            bind_address,
            allow_lan,
            lan_ip,
            system_proxy_enabled: *self.system_proxy_active.lock(),
            tun_enabled: tun_if.is_some(),
            tun_interface: tun_if,
            physical_interface: phys_if,
            mode: cfg.mode,
            selected_global: cfg.selected_global,
            outbound_names,
            sub_active_defaults: self.outbounds.subscription_active_defaults(),
            node_telemetry: self.outbounds.telemetry_snapshot(),
            unresolved_events: self.events.unresolved_count(),
            builtin_ruleset: self.router.builtin_ruleset_status(),
            traffic: TrafficSnapshot {
                upload_total: self.upload_total.load(Ordering::Relaxed),
                download_total: self.download_total.load(Ordering::Relaxed),
                upload_speed: self.upload_speed.load(Ordering::Relaxed),
                download_speed: self.download_speed.load(Ordering::Relaxed),
                active_connections: self.active_conn_entries.lock().len(),
            },
        }
    }

    /// Returns ALL live in-flight connections (`connecting` / `active`, with real-time ticking byte
    /// counters, guaranteed never evicted by history limits) followed by up to 200 completed records.
    pub fn recent_connections(&self) -> Vec<ConnectionRecord> {
        let mut active_list: Vec<ConnectionRecord> = {
            let guard = self.active_conn_entries.lock();
            guard
                .values()
                .map(|entry| {
                    let mut rec = entry.record.clone();
                    rec.upload_bytes = entry.upload_bytes.load(Ordering::Relaxed);
                    rec.download_bytes = entry.download_bytes.load(Ordering::Relaxed);
                    rec
                })
                .collect()
        };
        active_list.sort_by(|a, b| b.id.cmp(&a.id));

        let history_list: Vec<ConnectionRecord> = self.connections.lock().iter().cloned().collect();
        active_list.extend(history_list);
        active_list
    }

    /// Signals a specific active or connecting flow to terminate immediately.
    pub fn close_connection(&self, id: u64) -> bool {
        let guard = self.active_conn_entries.lock();
        if let Some(entry) = guard.get(&id) {
            entry.cancelled.store(true, Ordering::SeqCst);
            entry.cancel.notify_waiters();
            return true;
        }
        false
    }

    /// Signals ALL currently active or connecting flows to terminate immediately.
    pub fn close_all_connections(&self) -> usize {
        let guard = self.active_conn_entries.lock();
        let count = guard.len();
        for entry in guard.values() {
            entry.cancelled.store(true, Ordering::SeqCst);
            entry.cancel.notify_waiters();
        }
        count
    }

    pub async fn shutdown(&self) {
        info!("正在执行 Prometheus Engine 安全停机与系统网络回滚...");
        let _ = self.close_all_connections();
        self.dns.fake_pool().flush_if_dirty();
        // Release Mixed HTTP/SOCKS5 inbound port (`7890`) FIRST so a relaunched daemon
        // never hits `Address already in use` while TUN routes/IPv6 are being restored!
        if let Some(mixed) = self.mixed_handle.lock().await.take() {
            mixed.stop_and_wait().await;
        }
        if *self.system_proxy_active.lock() {
            let _ = self.net_mgr.disable_system_proxy();
            *self.system_proxy_active.lock() = false;
        }
        #[cfg(not(target_os = "ios"))]
        if let Some(tun) = self.tun_handle.lock().await.take() {
            self.dialer.set_tun_active(false);
            tun.stop().await;
        }
        self.stop_packet_tunnel().await;
    }

    fn record_history_connection(&self, rec: ConnectionRecord) {
        let mut guard = self.connections.lock();
        if guard.len() >= MAX_RECENT_CONNECTIONS {
            guard.pop_back();
        }
        guard.push_front(rec);
    }

    fn register_active_connection(
        &self,
        rec: ConnectionRecord,
    ) -> (Arc<AtomicU64>, Arc<AtomicU64>, Arc<Notify>, Arc<AtomicBool>) {
        let id = rec.id;
        let up = Arc::new(AtomicU64::new(rec.upload_bytes));
        let down = Arc::new(AtomicU64::new(rec.download_bytes));
        let cancel = Arc::new(Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let entry = ActiveConnectionEntry {
            record: rec,
            upload_bytes: up.clone(),
            download_bytes: down.clone(),
            cancel: cancel.clone(),
            cancelled: cancelled.clone(),
        };
        let mut guard = self.active_conn_entries.lock();
        guard.insert(id, entry);
        self.active_conns.store(guard.len(), Ordering::Relaxed);
        (up, down, cancel, cancelled)
    }

    fn update_connection_outbound(&self, id: u64, outbound_chain: &str, status: &str) {
        let mut active_guard = self.active_conn_entries.lock();
        if let Some(entry) = active_guard.get_mut(&id) {
            entry.record.outbound = outbound_chain.to_string();
            entry.record.status = status.to_string();
            return;
        }
        drop(active_guard);

        let mut guard = self.connections.lock();
        if let Some(item) = guard.iter_mut().find(|r| r.id == id) {
            item.outbound = outbound_chain.to_string();
            item.status = status.to_string();
        }
    }

    fn finish_connection_metrics(
        &self,
        id: u64,
        up: u64,
        down: u64,
        status: &str,
        error_message: Option<String>,
    ) {
        let finished_rec = {
            let mut active_guard = self.active_conn_entries.lock();
            let removed = active_guard.remove(&id);
            self.active_conns
                .store(active_guard.len(), Ordering::Relaxed);
            removed.map(|mut entry| {
                let live_up = entry.upload_bytes.load(Ordering::Relaxed);
                let live_down = entry.download_bytes.load(Ordering::Relaxed);
                entry.record.upload_bytes = up.max(live_up);
                entry.record.download_bytes = down.max(live_down);
                entry.record.status = status.to_string();
                entry.record.closed_at_ms = Some(current_epoch_ms());
                entry.record.error_message = error_message.clone();
                entry.record
            })
        };

        if let Some(rec) = finished_rec {
            self.record_history_connection(rec);
            return;
        }

        let mut guard = self.connections.lock();
        if let Some(item) = guard.iter_mut().find(|r| r.id == id) {
            item.upload_bytes = up;
            item.download_bytes = down;
            item.status = status.to_string();
            item.closed_at_ms = Some(current_epoch_ms());
            if error_message.is_some() {
                item.error_message = error_message;
            }
        }
    }

    async fn dial_sub_member_node(
        &self,
        sub: &SubscriptionRuntime,
        handler: &Arc<dyn OutboundHandler>,
        leaf_desc: String,
        target: &TargetAddr,
        timeout_secs: u64,
    ) -> Result<(BoxedStream, String)> {
        let res = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            self.outbounds.connect_handler_with_detour(
                true,
                &sub.config.id,
                &sub.config.name,
                &leaf_desc,
                handler,
                sub.config.detour.as_deref(),
                target,
                0,
            ),
        )
        .await
        .map_err(|_| anyhow!("连接订阅节点 '{}' 握手超时", leaf_desc))??;

        if let Some(ref dname) = sub.config.detour {
            if !res.1.starts_with("DIRECT (跳板降级)") {
                self.events
                    .resolve_relay_events_for_pair(&sub.config.id, dname);
            }
        }
        Ok(res)
    }

    /// Stage-2 Subscription Sub-Router execution (with Fail-Closed `REJECT` + Same-Region Failover + Chained Relay + Event Center).
    async fn connect_via_subscription(
        &self,
        sub: &SubscriptionRuntime,
        ctx: &mut RouteContext,
        target: &TargetAddr,
    ) -> std::result::Result<(BoxedStream, String), (anyhow::Error, String, &'static str)> {
        let sub_id = &sub.config.id;
        let sub_name = &sub.config.name;

        if let Some(ir) = match_sub_rules(&sub.compiled_rules, sub.has_process_rules, ctx) {
            let expr = format!("{},{}", ir.kind, ir.pattern);

            if ir.target == SUB_AUTO_FASTEST {
                let cands = self.outbounds.pick_sub_fastest_candidates(sub, 3);
                if cands.is_empty() {
                    return Err((
                        anyhow!("订阅 '{}' 内部没有任何可用节点", sub_name),
                        format!("{} [规则 {}] → 无可用节点", sub_name, expr),
                        "error",
                    ));
                }
                let mut last_err = None;
                let mut last_chosen = String::new();
                for (handler, chosen) in cands {
                    let key = OutboundManager::sub_node_key(sub_id, &chosen);
                    let leaf_desc = format!("{} [规则 {}] → 自动最快 ({})", sub_name, expr, chosen);
                    match self
                        .dial_sub_member_node(sub, &handler, leaf_desc, target, 8)
                        .await
                    {
                        Ok((s, chain_label)) => {
                            self.outbounds.mark_node_success(&key);
                            self.outbounds.set_sub_sticky_winner(sub_id, &chosen);
                            return Ok((s, chain_label));
                        }
                        Err(e) => {
                            self.outbounds.mark_node_failure(&key);
                            self.outbounds.mark_node_failure(&key);
                            last_chosen = chosen;
                            last_err = Some(e);
                        }
                    }
                }
                return Err((
                    last_err.unwrap_or_else(|| anyhow!("订阅自动最快节点连接失败")),
                    format!("{} [规则 {}] → 自动最快 ({})", sub_name, expr, last_chosen),
                    "error",
                ));
            }

            // Dynamic Region Group target (`REGION:US`, `REGION:JP`, etc.)
            if let Some(region_cc) = parse_region_target(&ir.target) {
                let cc_label = country_display_name(&region_cc);
                let cands = self
                    .outbounds
                    .pick_sub_region_candidates(sub, &region_cc, 3);
                for (handler, chosen) in cands {
                    let key = OutboundManager::sub_node_key(sub_id, &chosen);
                    let leaf_desc = format!("{} [{}自动] → {}", sub_name, cc_label, chosen);
                    if let Ok((stream, chain_label)) = self
                        .dial_sub_member_node(sub, &handler, leaf_desc, target, 8)
                        .await
                    {
                        self.outbounds.mark_node_success(&key);
                        self.outbounds
                            .set_sub_region_sticky_winner(sub_id, &region_cc, &chosen);
                        self.events.resolve_by_rule(sub_id, &ir.id);
                        return Ok((stream, chain_label));
                    } else {
                        self.outbounds.mark_node_failure(&key);
                        self.outbounds.mark_node_failure(&key);
                    }
                }

                self.events.upsert_rule_event(
                    EventKind::SameRegionExhausted,
                    EventSeverity::Critical,
                    sub_id,
                    sub_name,
                    &ir.id,
                    &expr,
                    &ir.target,
                    Some(region_cc.clone()),
                    None,
                    true,
                    format!(
                        "订阅「{}」内部规则 ({}) 指定的地区 ({}) 当前无可用健康节点，已安全阻断流量",
                        sub_name, expr, cc_label
                    ),
                );
                return Err((
                    anyhow!("订阅 '{}' 内地区 ({}) 无可用节点", sub_name, cc_label),
                    format!("{} [{}无可用节点 → REJECT]", sub_name, cc_label),
                    "rejected",
                ));
            }

            // Specific internal node targeted by `ir`
            let primary_healthy =
                !ir.target_offline && self.outbounds.is_sub_node_healthy(sub_id, &ir.target);
            if primary_healthy {
                if let Some(primary_handler) = sub.nodes.get(&ir.target) {
                    let key = OutboundManager::sub_node_key(sub_id, &ir.target);
                    let leaf_desc = format!("{} [规则 {}] → {}", sub_name, expr, ir.target);
                    if let Ok((stream, chain_label)) = self
                        .dial_sub_member_node(sub, primary_handler, leaf_desc, target, 8)
                        .await
                    {
                        self.outbounds.mark_node_success(&key);
                        return Ok((stream, chain_label));
                    } else {
                        self.outbounds.mark_node_failure(&key);
                        self.outbounds.mark_node_failure(&key); // Mark immediately down for failover
                    }
                }
            }

            // Primary target node is either removed (`target_offline`) or unreachable!
            let expected_cc = ir
                .target_country
                .clone()
                .or_else(|| self.outbounds.effective_sub_node_country(sub_id, &ir.target));

            match ir.failover {
                RuleFailoverPolicy::Reject => {
                    self.events.upsert_rule_event(
                        EventKind::RuleTargetOffline,
                        EventSeverity::Critical,
                        sub_id,
                        sub_name,
                        &ir.id,
                        &expr,
                        &ir.target,
                        expected_cc,
                        None,
                        true,
                        format!(
                            "订阅「{}」内部规则 ({}) 绑定的节点「{}」已下线或无法连接，流量已被安全阻断",
                            sub_name, expr, ir.target
                        ),
                    );
                    return Err((
                        anyhow!(
                            "订阅 '{}' 内部规则 ({}) 目标节点 '{}' 不可用，已执行 Fail-Closed 阻断",
                            sub_name,
                            expr,
                            ir.target
                        ),
                        format!("{} [规则阻断: {} 不可用] → REJECT", sub_name, ir.target),
                        "rejected",
                    ));
                }
                RuleFailoverPolicy::SameRegion => {
                    if let Some(ref cc) = expected_cc {
                        let cands = self.outbounds.same_region_candidates(sub, &ir.target, cc);
                        for (cand_name, cand_handler) in cands.into_iter().take(3) {
                            let ckey = OutboundManager::sub_node_key(sub_id, &cand_name);
                            let leaf_desc = format!(
                                "{} [同国容灾 {}: {} → {}]",
                                sub_name, cc, ir.target, cand_name
                            );
                            if let Ok((stream, chain_label)) = self
                                .dial_sub_member_node(sub, &cand_handler, leaf_desc, target, 8)
                                .await
                            {
                                self.outbounds.mark_node_success(&ckey);
                                self.events.upsert_rule_event(
                                    EventKind::SameRegionFailover,
                                    EventSeverity::Info,
                                    sub_id,
                                    sub_name,
                                    &ir.id,
                                    &expr,
                                    &ir.target,
                                    expected_cc.clone(),
                                    Some(cand_name.clone()),
                                    false,
                                    format!(
                                        "订阅「{}」内部规则 ({}) 原节点「{}」不可用，已自动切换至同地区 ({}) 节点「{}」",
                                        sub_name,
                                        expr,
                                        ir.target,
                                        country_display_name(cc),
                                        cand_name
                                    ),
                                );
                                return Ok((stream, chain_label));
                            } else {
                                self.outbounds.mark_node_failure(&ckey);
                            }
                        }
                    }

                    let cc_label = expected_cc
                        .as_deref()
                        .map(country_display_name)
                        .unwrap_or("未知地区");
                    self.events.upsert_rule_event(
                        EventKind::SameRegionExhausted,
                        EventSeverity::Critical,
                        sub_id,
                        sub_name,
                        &ir.id,
                        &expr,
                        &ir.target,
                        expected_cc,
                        None,
                        true,
                        format!(
                            "订阅「{}」内部规则 ({}) 原节点「{}」不可用，且同地区 ({}) 无可用后备节点，已阻断流量",
                            sub_name, expr, ir.target, cc_label
                        ),
                    );
                    return Err((
                        anyhow!("同地区 ({}) 无可用后备节点，已阻断流量", cc_label),
                        format!(
                            "{} [同国无可用节点 ({}) → REJECT]",
                            sub_name, cc_label
                        ),
                        "rejected",
                    ));
                }
            }
        }

        // No internal rule matched -> route via subscription's default exit (`AutoFastest` or `Manual`)
        if sub.config.default_mode == SubDefaultMode::AutoFastest {
            let cands = self.outbounds.pick_sub_fastest_candidates(sub, 3);
            if cands.is_empty() {
                return Err((
                    anyhow!("订阅 '{}' 内部没有任何可用节点", sub_name),
                    format!("{} → 无可用节点", sub_name),
                    "error",
                ));
            }
            let mut last_err = None;
            let mut last_chosen = String::new();
            for (handler, chosen) in cands {
                let node_key = OutboundManager::sub_node_key(sub_id, &chosen);
                let leaf_desc = format!("{} → 自动最快 ({})", sub_name, chosen);
                match self
                    .dial_sub_member_node(sub, &handler, leaf_desc, target, 8)
                    .await
                {
                    Ok((s, chain_label)) => {
                        self.outbounds.mark_node_success(&node_key);
                        self.outbounds.set_sub_sticky_winner(sub_id, &chosen);
                        return Ok((s, chain_label));
                    }
                    Err(e) => {
                        self.outbounds.mark_node_failure(&node_key);
                        self.outbounds.mark_node_failure(&node_key);
                        last_chosen = chosen;
                        last_err = Some(e);
                    }
                }
            }
            return Err((
                last_err.unwrap_or_else(|| anyhow!("订阅默认出口连接失败")),
                format!("{} → 自动最快 ({})", sub_name, last_chosen),
                "error",
            ));
        }

        let (handler, desc) = self
            .outbounds
            .pick_sub_default_node(sub)
            .map_err(|e| (e, format!("{} → 无可用节点", sub_name), "error"))?;
        let node_key = OutboundManager::sub_node_key(sub_id, handler.name());
        let leaf_desc = format!("{} → {}", sub_name, desc);
        match self
            .dial_sub_member_node(sub, &handler, leaf_desc.clone(), target, 12)
            .await
        {
            Ok((s, chain_label)) => {
                self.outbounds.mark_node_success(&node_key);
                Ok((s, chain_label))
            }
            Err(e) => {
                self.outbounds.mark_node_failure(&node_key);
                Err((e, leaf_desc, "error"))
            }
        }
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn rewrite_top_rule_target(raw_rule: &str, old_target: &str, new_target: &str) -> String {
    let trimmed = raw_rule.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return raw_rule.to_string();
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    match parts.as_slice() {
        [k @ ("FINAL" | "MATCH"), tgt] if *tgt == old_target => format!("{},{}", k, new_target),
        [kind, pat, tgt] if *tgt == old_target => format!("{},{},{}", kind, pat, new_target),
        [kind, pat, tgt, opt] if *tgt == old_target => {
            format!("{},{},{},{}", kind, pat, new_target, opt)
        }
        _ => raw_rule.to_string(),
    }
}

fn merged_dns_policies(cfg: &AppConfig) -> HashMap<String, String> {
    let mut merged = HashMap::new();
    for sub in &cfg.subscriptions {
        for (k, v) in &sub.nameserver_policy {
            merged.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &cfg.dns.nameserver_policy {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn sanitize_top_level_rules(cfg: &mut AppConfig) {
    let mut valid_top = HashSet::new();
    let mut valid_relay_peers = HashSet::new();
    valid_top.insert("DIRECT".to_string());
    valid_top.insert("REJECT".to_string());
    for ob in &cfg.outbounds {
        valid_top.insert(ob.name().to_string());
        valid_relay_peers.insert(ob.name().to_string());
    }
    for sub in &cfg.subscriptions {
        valid_top.insert(sub.name.clone());
        valid_relay_peers.insert(sub.name.clone());
    }

    // Clear dangling `detour` references if a jump peer was deleted
    for ob in &mut cfg.outbounds {
        let self_name = ob.name().to_string();
        if let Some(d) = ob.detour() {
            if !valid_relay_peers.contains(d) || d == self_name {
                ob.set_detour(None);
            }
        }
    }
    for sub in &mut cfg.subscriptions {
        if let Some(ref d) = sub.detour {
            if !valid_relay_peers.contains(d) || d == &sub.name {
                sub.detour = None;
            }
        }
    }

    if let Some(ref g) = cfg.selected_global {
        if !valid_top.contains(g) {
            cfg.selected_global = None;
        }
    }

    let mut cleaned = Vec::with_capacity(cfg.rules.len() + 1);
    for rule in &cfg.rules {
        let trimmed = rule.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            cleaned.push(rule.clone());
            continue;
        }
        if core_config::is_builtin_group_rule(trimmed) {
            cleaned.push(core_config::BUILTIN_RULES_GROUP_TOKEN.to_string());
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        match parts.as_slice() {
            ["FINAL" | "MATCH", target, ..] => {
                if valid_top.contains(*target) {
                    cleaned.push(rule.clone());
                } else {
                    cleaned.push("FINAL,DIRECT".to_string());
                }
            }
            [_, _, target, ..] => {
                if valid_top.contains(*target) {
                    cleaned.push(rule.clone());
                }
            }
            _ => {}
        }
    }
    if !cleaned
        .iter()
        .any(|r| r.trim().starts_with("FINAL,") || r.trim().starts_with("MATCH,"))
    {
        cleaned.push("FINAL,DIRECT".to_string());
    }
    core_config::ensure_builtin_group_in_rules(&mut cleaned);
    cfg.rules = cleaned;
}

fn is_target_self_inbound(
    target: &TargetAddr,
    listen_addr: Option<SocketAddr>,
    fallback_port: u16,
    lan_ip: Option<std::net::Ipv4Addr>,
) -> bool {
    let self_port = listen_addr.map(|a| a.port()).unwrap_or(fallback_port);
    if target.port() != self_port {
        return false;
    }
    match target {
        TargetAddr::Ip(ip, _) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || listen_addr.map(|a| a.ip() == *ip).unwrap_or(false)
                || (listen_addr.map(|a| !a.ip().is_loopback()).unwrap_or(false)
                    && lan_ip.map(|l| IpAddr::V4(l) == *ip).unwrap_or(false))
        }
        TargetAddr::Domain(d, _) => {
            let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
            clean == "localhost" || clean == "ip6-localhost" || clean.ends_with(".localhost")
        }
    }
}

#[async_trait]
impl InboundDispatcher for Engine {
    fn allow_udp_datagram(&self, src_addr: SocketAddr, dst_addr: SocketAddr) -> bool {
        let domain = match dst_addr.ip() {
            IpAddr::V4(v4) => {
                let found = self.dns.fake_pool().lookup_domain(v4);
                if found.is_none() && self.dns.fake_pool().is_fake_ip(IpAddr::V4(v4)) {
                    return false;
                }
                found
            }
            IpAddr::V6(_) => None,
        };
        let mut ctx = RouteContext {
            domain,
            dst_ip: Some(dst_addr.ip()),
            dst_port: dst_addr.port(),
            is_udp: true,
            process_pid: None,
            process_name: None,
            process_path: None,
            src_addr: Some(src_addr),
        };
        self.router.route(&mut ctx).target != "REJECT"
    }

    async fn dispatch_tcp(
        &self,
        inbound_tag: &'static str,
        mut client_stream: BoxedStream,
        src_addr: SocketAddr,
        mut target: TargetAddr,
    ) -> Result<()> {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let ts_ms = current_epoch_ms();

        if let TargetAddr::Ip(IpAddr::V4(v4), port) = target {
            if let Some(domain) = self.dns.fake_pool().lookup_domain(v4) {
                target = TargetAddr::Domain(domain, port);
            } else if self.dns.fake_pool().is_fake_ip(IpAddr::V4(v4)) {
                // Unmapped Fake-IP (`198.18.0.0/15`):
                // 1. On TUN TCP flows, peek TLS ClientHello SNI / HTTP Host to seamlessly recover
                //    the real domain and heal the Fake-IP pool without dropping the connection!
                if inbound_tag == "TUN" {
                    let (sniffed, rewound) =
                        crate::sniff::sniff_domain_and_rewind(client_stream).await;
                    client_stream = rewound;
                    if let Some(domain) = sniffed {
                        self.dns.fake_pool().bind_existing_ip(v4, &domain);
                        target = TargetAddr::Domain(domain, port);
                    }
                }

                // 2. If still an unmapped Fake-IP, NEVER fall through to `FINAL` (`198.18.0.0/15`
                //    is non-routable on the public Internet): fast-fail immediately so the client
                //    triggers a fresh DNS lookup in milliseconds instead of hanging until timeout!
                if matches!(target, TargetAddr::Ip(_, _)) {
                    let mut ctx = RouteContext::from_target(&target, Some(src_addr));
                    ctx.populate_process_info();
                    self.record_history_connection(ConnectionRecord {
                        id,
                        timestamp_ms: ts_ms,
                        closed_at_ms: Some(ts_ms),
                        inbound: inbound_tag.to_string(),
                        source: src_addr.to_string(),
                        process_pid: ctx.process_pid,
                        process_name: ctx.process_name,
                        process_path: ctx.process_path,
                        destination: target.to_string(),
                        resolved_ip: None,
                        matched_rule: "STALE-FAKEIP (过期虚拟IP快速重解析)".to_string(),
                        outbound: "REJECT".to_string(),
                        status: "rejected".to_string(),
                        error_message: Some("过期虚拟 IP 快速断开以触发重解析".to_string()),
                        upload_bytes: 0,
                        download_bytes: 0,
                    });
                    write_inbound_connect_error(inbound_tag, &mut client_stream, true).await;
                    bail!(
                        "拦截未映射的残留 Fake-IP 连接 ({})，已快速断开以触发客户端立即重新解析 DNS",
                        target
                    );
                }
            }
        }

        // Guard 1: Prevent inbound -> own MixedInbound (`127.0.0.1:7890` / `localhost:7890` / LAN IP:7890) infinite loop!
        let current_mixed = self.mixed_listen_addr().await;
        let cfg_mixed_port = self.config.read().inbound.mixed_port;
        let current_lan_ip = if current_mixed.map(|a| !a.ip().is_loopback()).unwrap_or(false) {
            let phys = self.dialer.current_interface().map(|i| i.name);
            detect_lan_ipv4(phys.as_deref())
        } else {
            None
        };
        if is_target_self_inbound(&target, current_mixed, cfg_mixed_port, current_lan_ip) {
            self.record_history_connection(ConnectionRecord {
                id,
                timestamp_ms: ts_ms,
                closed_at_ms: Some(ts_ms),
                inbound: inbound_tag.to_string(),
                source: src_addr.to_string(),
                process_pid: None,
                process_name: None,
                process_path: None,
                destination: target.to_string(),
                resolved_ip: None,
                matched_rule: "LOOP-GUARD (自身代理端口)".to_string(),
                outbound: "REJECT".to_string(),
                status: "rejected".to_string(),
                error_message: Some("检测到指向自身代理监听端口的回环请求".to_string()),
                upload_bytes: 0,
                download_bytes: 0,
            });
            write_inbound_connect_error(inbound_tag, &mut client_stream, true).await;
            bail!(
                "检测到指向 Prometheus 自身混合代理监听端口 ({}) 的回环请求，已安全拦截",
                target
            );
        }

        // Guard 2: O(1) detection if one of `ProtectedDialer`'s own outbound sockets re-entered Inbound (e.g. TUN)!
        if self.dialer.is_own_outbound_flow(src_addr.port(), target.port()) {
            let _ = self.dialer.refresh_physical_interface();
            self.record_history_connection(ConnectionRecord {
                id,
                timestamp_ms: ts_ms,
                closed_at_ms: Some(ts_ms),
                inbound: inbound_tag.to_string(),
                source: src_addr.to_string(),
                process_pid: None,
                process_name: None,
                process_path: None,
                destination: target.to_string(),
                resolved_ip: None,
                matched_rule: "LOOP-GUARD (出站回流拦截)".to_string(),
                outbound: "REJECT".to_string(),
                status: "rejected".to_string(),
                error_message: Some("引擎自身出站流量回流拦截".to_string()),
                upload_bytes: 0,
                download_bytes: 0,
            });
            write_inbound_connect_error(inbound_tag, &mut client_stream, true).await;
            bail!(
                "检测到引擎自身出站流量回流 ({} -> {})，已自动刷新物理网卡绑定并阻断回环",
                src_addr,
                target
            );
        }

        // Stage 1: Top-Level Router (always attribute local client process via zero-subprocess `pcblist_n` + `proc_pidpath`).
        // Built-in rules are evaluated strictly WITHOUT local DNS resolution (`no-resolve` invariant)
        // so uncertain domains never leak DNS queries locally!
        let mut ctx = RouteContext::from_target(&target, Some(src_addr));
        ctx.populate_process_info();

        // Evaluate rules strictly in order: zero local DNS lookup for domains unless evaluation
        // falls past all earlier rules and hits an explicit `,resolve` `IP-CIDR` rule.
        let mut decision = match self.router.route_step(&mut ctx) {
            RouteStep::Matched(dec) => dec,
            RouteStep::NeedsDnsResolve => {
                if let Some(ref dom) = ctx.domain {
                    if !dom.eq_ignore_ascii_case("localhost") && !dom.ends_with(".localhost") {
                        if let Ok(resolved_ip) = self.dns.resolve_real_ip(dom).await {
                            ctx.dst_ip = Some(resolved_ip);
                        }
                    }
                }
                self.router.route(&mut ctx)
            }
        };

        // Guard 3: Never route traffic targeting a proxy server's own `(host, port)` through that same proxy!
        if self
            .outbounds
            .is_proxy_server_endpoint(&decision.target, &target)
        {
            decision = RouteDecision {
                target: "DIRECT".to_string(),
                matched_rule: "PROXY-SERVER-BYPASS,DIRECT".to_string(),
            };
        }

        // If routing DIRECT for a domain target, resolve real IP (preferring host/DHCP corporate DNS,
        // warmed in DNS cache for DirectOutbound) so UI displays both Domain & real intranet/CDN IP
        if decision.target == "DIRECT" && ctx.dst_ip.is_none() {
            if let TargetAddr::Domain(ref host, _) = target {
                if let Ok(real_ip) = self.dns.resolve_direct_ip(host).await {
                    ctx.dst_ip = Some(real_ip);
                }
            }
        }

        let resolved_ip_str = match (&target, ctx.dst_ip) {
            (TargetAddr::Domain(_, _), Some(ip)) => Some(ip.to_string()),
            _ => None,
        };

        // Fast-path REJECT rule straight to completed history without entering the active pool
        if decision.target == "REJECT" {
            self.record_history_connection(ConnectionRecord {
                id,
                timestamp_ms: ts_ms,
                closed_at_ms: Some(ts_ms),
                inbound: inbound_tag.to_string(),
                source: src_addr.to_string(),
                process_pid: ctx.process_pid,
                process_name: ctx.process_name.clone(),
                process_path: ctx.process_path.clone(),
                destination: target.to_string(),
                resolved_ip: resolved_ip_str,
                matched_rule: decision.matched_rule.clone(),
                outbound: decision.target.clone(),
                status: "rejected".to_string(),
                error_message: Some("被分流规则 REJECT 拦截".to_string()),
                upload_bytes: 0,
                download_bytes: 0,
            });
            write_inbound_connect_error(inbound_tag, &mut client_stream, true).await;
            bail!("连接已被规则 REJECT 拦截: {}", target);
        }

        let (conn_up, conn_down, conn_cancel, conn_cancelled) =
            self.register_active_connection(ConnectionRecord {
                id,
                timestamp_ms: ts_ms,
                closed_at_ms: None,
                inbound: inbound_tag.to_string(),
                source: src_addr.to_string(),
                process_pid: ctx.process_pid,
                process_name: ctx.process_name.clone(),
                process_path: ctx.process_path.clone(),
                destination: target.to_string(),
                resolved_ip: resolved_ip_str,
                matched_rule: decision.matched_rule.clone(),
                outbound: decision.target.clone(),
                status: "connecting".to_string(),
                error_message: None,
                upload_bytes: 0,
                download_bytes: 0,
            });
        let conn_guard = ActiveConnDropGuard::new(self, id);

        // Dispatch either to a Stage-2 Subscription Sub-Router OR a Top-Level Standalone Node!
        let mut remote_stream =
            if let Some(sub_rt) = self.outbounds.get_subscription_by_name(&decision.target) {
                let connect_fut = self.connect_via_subscription(&sub_rt, &mut ctx, &target);
                let cancel_wait = conn_cancel.notified();
                tokio::pin!(cancel_wait);
                let res = tokio::select! {
                    r = connect_fut => Some(r),
                    _ = &mut cancel_wait => None,
                };
                match res {
                    None => {
                        conn_guard.finish(0, 0, "closed", Some("已手动断开".to_string()));
                        write_inbound_connect_error(inbound_tag, &mut client_stream, false).await;
                        return Ok(());
                    }
                    Some(Ok((s, chain_label))) => {
                        self.update_connection_outbound(id, &chain_label, "active");
                        s
                    }
                    Some(Err((err, chain_label, status_label))) => {
                        self.update_connection_outbound(id, &chain_label, status_label);
                        conn_guard.finish(
                            0,
                            0,
                            status_label,
                            Some(truncate_error_summary(&format!("{:#}", err))),
                        );
                        write_inbound_connect_error(
                            inbound_tag,
                            &mut client_stream,
                            status_label == "rejected",
                        )
                        .await;
                        return Err(err);
                    }
                }
            } else if let Some(top_handler) = self.outbounds.get_top_node(&decision.target) {
                let top_key = OutboundManager::top_node_key(&decision.target);
                let top_detour = self.outbounds.get_top_detour(&decision.target);
                let connect_fut = tokio::time::timeout(
                    Duration::from_secs(12),
                    self.outbounds.connect_handler_with_detour(
                        false,
                        &top_key,
                        &decision.target,
                        &decision.target,
                        &top_handler,
                        top_detour.as_deref(),
                        &target,
                        0,
                    ),
                );
                let cancel_wait = conn_cancel.notified();
                tokio::pin!(cancel_wait);
                let connect_res = tokio::select! {
                    r = connect_fut => Some(r),
                    _ = &mut cancel_wait => None,
                };
                match connect_res {
                    None => {
                        conn_guard.finish(0, 0, "closed", Some("已手动断开".to_string()));
                        write_inbound_connect_error(inbound_tag, &mut client_stream, false).await;
                        return Ok(());
                    }
                    Some(Ok(Ok((s, chain_label)))) => {
                        self.outbounds.mark_node_success(&top_key);
                        if let Some(ref dname) = top_detour {
                            if !chain_label.starts_with("DIRECT (跳板降级)") {
                                self.events.resolve_relay_events_for_pair(&top_key, dname);
                            }
                        }
                        self.update_connection_outbound(id, &chain_label, "active");
                        s
                    }
                    Some(Ok(Err(err))) => {
                        let is_rejected = decision.target == "REJECT";
                        let status_label = if is_rejected {
                            "rejected"
                        } else {
                            self.outbounds.mark_node_failure(&top_key);
                            "error"
                        };
                        conn_guard.finish(
                            0,
                            0,
                            status_label,
                            Some(truncate_error_summary(&format!("{:#}", err))),
                        );
                        write_inbound_connect_error(inbound_tag, &mut client_stream, is_rejected)
                            .await;
                        return Err(err).with_context(|| {
                            format!("通过 '{}' 连接目标 '{}' 失败", decision.target, target)
                        });
                    }
                    Some(Err(_)) => {
                        self.outbounds.mark_node_failure(&top_key);
                        conn_guard.finish(0, 0, "error", Some("远端建连握手超时 (12s)".to_string()));
                        write_inbound_connect_error(inbound_tag, &mut client_stream, false).await;
                        bail!("通过 '{}' 连接目标 '{}' 握手超时", decision.target, target);
                    }
                }
            } else {
                conn_guard.finish(
                    0,
                    0,
                    "error",
                    Some(format!("未找到顶层节点或订阅: {}", decision.target)),
                );
                write_inbound_connect_error(inbound_tag, &mut client_stream, false).await;
                bail!("未找到顶层节点或订阅: '{}'", decision.target);
            };

        if conn_cancelled.load(Ordering::SeqCst) {
            conn_guard.finish(0, 0, "closed", Some("已手动断开".to_string()));
            return Ok(());
        }

        // Send HTTP CONNECT `200 Connection Established` or SOCKS5 `0x05 0x00` ONLY AFTER
        // the upstream tunnel is genuinely established so downstream proxies (e.g. Surge) never
        // see false-positive `200 OK` followed by abrupt EOF when an outbound dial fails.
        if let Err(e) = write_inbound_connect_success(inbound_tag, &mut client_stream).await {
            conn_guard.finish(
                0,
                0,
                "error",
                Some(truncate_error_summary(&format!("入站响应失败: {}", e))),
            );
            return Err(e.into());
        }

        // Snapshot local physical interface IPv4 for non-loopback flows so Wi-Fi disconnect / DHCP IP
        // changes immediately evict stale blackholed tunnels within <= 2 seconds.
        let is_local_target = match &target {
            TargetAddr::Ip(ip, _) => ip.is_loopback(),
            TargetAddr::Domain(d, _) => {
                let c = d.trim().trim_end_matches('.').to_ascii_lowercase();
                c == "localhost" || c.ends_with(".localhost")
            }
        };
        let bound_local_ipv4 = if is_local_target && decision.target == "DIRECT" {
            None
        } else {
            self.dialer.current_bound_ipv4()
        };

        let cancel_notified = conn_cancel.notified();
        tokio::pin!(cancel_notified);
        if conn_cancelled.load(Ordering::SeqCst) {
            conn_guard.finish(0, 0, "closed", Some("已手动断开".to_string()));
            return Ok(());
        }

        let relay_fut = relay_bidirectional_counted_with_conn(
            &mut client_stream,
            &mut remote_stream,
            &self.upload_total,
            &self.download_total,
            Some(conn_up.as_ref()),
            Some(conn_down.as_ref()),
            Duration::from_secs(15),
        );
        tokio::pin!(relay_fut);

        enum RelayOutcome {
            Done(std::result::Result<(u64, u64), (std::io::Error, u64, u64)>),
            ManualClose,
        }

        let outcome = if let Some(expected_ip) = bound_local_ipv4 {
            let mut net_watch = tokio::time::interval(Duration::from_secs(2));
            net_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume initial immediate tick
            net_watch.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut cancel_notified => break RelayOutcome::ManualClose,
                    res = &mut relay_fut => break RelayOutcome::Done(res),
                    _ = net_watch.tick() => {
                        if !host_still_owns_ipv4(expected_ip) {
                            let _ = self.dialer.refresh_physical_interface();
                            warn!(
                                "检测到物理网卡原 IP ({}) 已失效或断连，主动回收僵尸长连接 #{} ({})",
                                expected_ip, id, target
                            );
                            break RelayOutcome::Done(Err((
                                std::io::Error::new(
                                    std::io::ErrorKind::AddrNotAvailable,
                                    format!("本地网卡 IP {} 已变更或断连", expected_ip),
                                ),
                                conn_up.load(Ordering::Relaxed),
                                conn_down.load(Ordering::Relaxed),
                            )));
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = &mut cancel_notified => RelayOutcome::ManualClose,
                res = &mut relay_fut => RelayOutcome::Done(res),
            }
        };

        match outcome {
            RelayOutcome::ManualClose => {
                let up = conn_up.load(Ordering::Relaxed);
                let down = conn_down.load(Ordering::Relaxed);
                conn_guard.finish(up, down, "closed", Some("已手动断开".to_string()));
                Ok(())
            }
            RelayOutcome::Done(Ok((up, down))) => {
                conn_guard.finish(up, down, "closed", None);
                Ok(())
            }
            RelayOutcome::Done(Err((e, up, down))) => {
                if is_benign_post_transfer_teardown(&e, up, down) {
                    conn_guard.finish(up, down, "closed", None);
                    Ok(())
                } else {
                    conn_guard.finish(
                        up,
                        down,
                        "error",
                        Some(truncate_error_summary(&e.to_string())),
                    );
                    Err(e.into())
                }
            }
        }
    }
}

/// Distinguishes normal peer/CDN keep-alive teardown (`BrokenPipe`, `ConnectionReset`,
/// `ConnectionAborted`, `NotConnected`, or post-transfer idle keepalive `TimedOut`) on
/// connections that already completed bidirectional data transfer (`up > 0 && down > 0`)
/// from genuine failures (dial errors, handshake errors, crypto `InvalidData`, zero-response drops).
fn is_benign_post_transfer_teardown(err: &std::io::Error, up: u64, down: u64) -> bool {
    if up == 0 || down == 0 {
        return false;
    }
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut
    )
}

fn truncate_error_summary(raw: &str) -> String {
    let cleaned = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let chars: Vec<char> = cleaned.chars().collect();
    if chars.len() > 160 {
        format!("{}…", chars[..160].iter().collect::<String>())
    } else {
        cleaned
    }
}

async fn write_inbound_connect_success<S>(inbound_tag: &str, client: &mut S) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    match inbound_tag {
        "HTTP-CONNECT" => {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            client.flush().await?;
        }
        "SOCKS5" => {
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            client.flush().await?;
        }
        _ => {}
    }
    Ok(())
}

async fn write_inbound_connect_error<S>(inbound_tag: &str, client: &mut S, is_rejected: bool)
where
    S: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    match inbound_tag {
        "HTTP-CONNECT" => {
            let resp: &[u8] = if is_rejected {
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = client.write_all(resp).await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
        }
        "SOCKS5" => {
            let rep = if is_rejected { 0x02 } else { 0x05 };
            let _ = client
                .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
        }
        _ => {
            let _ = client.shutdown().await;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HalfState {
    Transferring,
    ShuttingDown,
    Done,
}

struct TransferHalf {
    buf: Box<[u8; RELAY_BUF_SIZE]>,
    pos: usize,
    cap: usize,
    need_flush: bool,
    state: HalfState,
    transferred: u64,
}

impl TransferHalf {
    fn new() -> Self {
        Self {
            buf: Box::new([0u8; RELAY_BUF_SIZE]),
            pos: 0,
            cap: 0,
            need_flush: false,
            state: HalfState::Transferring,
            transferred: 0,
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        reader: &mut R,
        writer: &mut W,
        global_counter: &AtomicU64,
        conn_counter: Option<&AtomicU64>,
        made_progress: &mut bool,
    ) -> std::task::Poll<std::io::Result<()>>
    where
        R: tokio::io::AsyncRead + Unpin + ?Sized,
        W: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        use std::pin::Pin;
        use std::task::Poll;
        use tokio::io::ReadBuf;

        let mut coop_budget = 0usize;

        while self.state == HalfState::Transferring {
            // 1. Drain any buffered plaintext into `writer` first
            while self.pos < self.cap {
                match Pin::new(&mut *writer).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "relay write returned 0 bytes",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.need_flush = true;
                        self.transferred += n as u64;
                        global_counter.fetch_add(n as u64, Ordering::Relaxed);
                        if let Some(cc) = conn_counter {
                            cc.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        *made_progress = true;
                    }
                }
            }

            // Cooperative yield after 32 chunks (512 KiB) so one high-rate flow never starves peers
            if coop_budget >= 32 {
                if self.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => self.need_flush = false,
                    }
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            coop_budget += 1;

            // 2. Buffer empty -> attempt reading next chunk from `reader`
            let mut rbuf = ReadBuf::new(&mut *self.buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut rbuf) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        // Reader reached clean EOF -> flush & half-close `writer`
                        self.state = HalfState::ShuttingDown;
                        break;
                    }
                    self.pos = 0;
                    self.cap = n;
                    *made_progress = true;
                }
                Poll::Pending => {
                    // CRITICAL FIX: When `reader` has no more bytes (e.g. end of a 55k-token HTTP POST
                    // burst), we MUST drive `writer.poll_flush(cx)` to completion so zero encrypted bytes
                    // remain stranded in user-space buffers (`RealityTlsStream`, `VisionStream`,
                    // `VlessClientStream`, `TrojanClientStream`, `TlsStream`, `Shadowsocks`)!
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                self.need_flush = false;
                            }
                        }
                    }
                    return Poll::Pending;
                }
            }
        }

        if self.state == HalfState::ShuttingDown {
            if self.need_flush {
                match Pin::new(&mut *writer).poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => self.need_flush = false,
                }
            }
            match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if e.kind() != std::io::ErrorKind::NotConnected {
                        return Poll::Ready(Err(e));
                    }
                    self.state = HalfState::Done;
                }
                Poll::Ready(Ok(())) => {
                    self.state = HalfState::Done;
                }
            }
        }

        Poll::Ready(Ok(()))
    }
}

/// Flush-aware, half-close-bounded bidirectional stream relay.
///
/// Guarantees:
/// 1. Every write burst is completely flushed (`poll_flush`) to the underlying socket whenever
///    the reader yields `Poll::Pending`, eliminating tail-frame user-space buffer deadlocks.
/// 2. Immediate symmetric teardown when either side returns an I/O error.
/// 3. Once one side reaches EOF (`FIN`), the remaining half-open direction is allowed to keep
///    draining as long as bytes actively flow, and is cleanly reaped if idle for `half_close_idle_timeout`.
pub async fn relay_bidirectional_counted<A, B>(
    client: &mut A,
    remote: &mut B,
    global_up: &AtomicU64,
    global_down: &AtomicU64,
    half_close_idle_timeout: Duration,
) -> std::result::Result<(u64, u64), (std::io::Error, u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    relay_bidirectional_counted_with_conn(
        client,
        remote,
        global_up,
        global_down,
        None,
        None,
        half_close_idle_timeout,
    )
    .await
}

pub async fn relay_bidirectional_counted_with_conn<A, B>(
    client: &mut A,
    remote: &mut B,
    global_up: &AtomicU64,
    global_down: &AtomicU64,
    conn_up: Option<&AtomicU64>,
    conn_down: Option<&AtomicU64>,
    half_close_idle_timeout: Duration,
) -> std::result::Result<(u64, u64), (std::io::Error, u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;

    let mut c_to_r = TransferHalf::new();
    let mut r_to_c = TransferHalf::new();
    let mut half_close_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;

    let res = std::future::poll_fn(|cx| {
        let mut made_progress = false;

        let a_poll = c_to_r.poll_transfer(
            cx,
            client,
            remote,
            global_up,
            conn_up,
            &mut made_progress,
        );
        if let Poll::Ready(Err(e)) = a_poll {
            return Poll::Ready(Err(e));
        }

        let b_poll = r_to_c.poll_transfer(
            cx,
            remote,
            client,
            global_down,
            conn_down,
            &mut made_progress,
        );
        if let Poll::Ready(Err(e)) = b_poll {
            return Poll::Ready(Err(e));
        }

        let a_done = matches!(a_poll, Poll::Ready(Ok(())));
        let b_done = matches!(b_poll, Poll::Ready(Ok(())));

        if a_done && b_done {
            return Poll::Ready(Ok(()));
        }

        if a_done || b_done {
            if half_close_sleep.is_none() || made_progress {
                half_close_sleep = Some(Box::pin(tokio::time::sleep(half_close_idle_timeout)));
            }
            if let Some(ref mut timer) = half_close_sleep {
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(()));
                }
            }
        }

        Poll::Pending
    })
    .await;

    match res {
        Ok(()) => Ok((c_to_r.transferred, r_to_c.transferred)),
        Err(e) => Err((e, c_to_r.transferred, r_to_c.transferred)),
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use base64::Engine as _;
    use tokio::io::AsyncReadExt;
    use core_outbound::reality::{
        accept_reality_for_test, connect_reality, decode_short_id, RealityClientConfig,
    };
    use core_outbound::vision::VisionStream;
    use core_outbound::vless::{encode_vless_request_header, VlessClientStream};
    use rand::rngs::OsRng;
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

    /// Reproduces the exact 55k-token (~256 KiB) cold-start SSE burst over a constrained socket
    /// buffer (`duplex(4096)` forcing repeated `Poll::Pending` backpressure inside
    /// `VisionStream -> VlessClientStream -> RealityTlsStream::poll_write`), where the client keeps
    /// its write half OPEN waiting for SSE chunks after a silent prefill thinking delay.
    #[tokio::test]
    async fn test_relay_large_55k_token_burst_backpressure_then_silent_sse() {
        let uuid = Uuid::new_v4();
        let server_sk = X25519StaticSecret::random_from_rng(OsRng);
        let server_pk = X25519PublicKey::from(&server_sk);
        let pbk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pk.as_bytes());
        let expected_sid = decode_short_id(Some("6ba85179e30d4fc2")).unwrap();

        // Constrained 4 KiB wire buffer guarantees `inner.poll_write` hits `Poll::Pending` dozens of times!
        let (wire_c, wire_s) = tokio::io::duplex(4096);
        // Client <-> Relay pipe (simulating Surge HTTP CONNECT tunnel to `prometheus-daemon`)
        let (mut app_client, mut relay_inbound) = tokio::io::duplex(64 * 1024);

        let payload_size = 256 * 1024; // 256 KiB (~60k tokens JSON POST)
        let tail_marker = b"<<END_OF_55K_SSE_REQUEST>>";
        let mut request_payload = vec![b'X'; payload_size - tail_marker.len()];
        request_payload.extend_from_slice(tail_marker);

        let expected_len = request_payload.len();
        let server_task = tokio::spawn(async move {
            let mut s_reality = accept_reality_for_test(wire_s, &server_sk, expected_sid)
                .await
                .unwrap();

            // Read VLESS v0 request header (`[0x00, uuid(16B), addons_len, addons..., cmd(1B), port(2B), atyp(1B), ipv4(4B)]`)
            let mut fixed_prefix = [0u8; 18];
            s_reality.read_exact(&mut fixed_prefix).await.unwrap();
            assert_eq!(fixed_prefix[0], 0x00);
            let addons_len = fixed_prefix[17] as usize;
            let mut addons_and_addr = vec![0u8; addons_len + 1 + 2 + 1 + 4];
            s_reality.read_exact(&mut addons_and_addr).await.unwrap();

            // Send VLESS v0 response header `[0x00, 0x00]` right before wrapping `VisionStream`
            s_reality.write_all(&[0x00, 0x00]).await.unwrap();
            s_reality.flush().await.unwrap();

            let mut s_vision = VisionStream::new(s_reality, uuid);
            let mut received = Vec::with_capacity(expected_len);
            let mut chunk = [0u8; 8192];
            while received.len() < expected_len {
                let n = s_vision.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF before receiving full 55k-token request");
                received.extend_from_slice(&chunk[..n]);
            }
            assert!(received.ends_with(b"<<END_OF_55K_SSE_REQUEST>>"));

            // Simulate silent XHigh prefill thinking window (zero bytes on wire while client write half is STILL OPEN!)
            tokio::time::sleep(Duration::from_millis(200)).await;

            let sse_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"delta\":\"hello\"}\n\ndata: [DONE]\n\n";
            s_vision.write_all(sse_resp).await.unwrap();
            s_vision.flush().await.unwrap();
            s_vision.shutdown().await.unwrap();
        });

        let r_cfg = RealityClientConfig {
            server_name: "www.apple.com".to_string(),
            public_key_b64: pbk_b64,
            short_id_hex: Some("6ba85179e30d4fc2".to_string()),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        };
        let c_reality = connect_reality(wire_c, &r_cfg).await.unwrap();
        let target = TargetAddr::Ip("130.12.40.63".parse().unwrap(), 443);
        let req_hdr = encode_vless_request_header(uuid, 0x01, &target, true).unwrap();
        let vless_stream = VlessClientStream::new(c_reality, req_hdr);
        let mut relay_outbound = VisionStream::new(vless_stream, uuid);

        let up_counter = Arc::new(AtomicU64::new(0));
        let down_counter = Arc::new(AtomicU64::new(0));
        let up_c = up_counter.clone();
        let down_c = down_counter.clone();

        let relay_task = tokio::spawn(async move {
            relay_bidirectional_counted(
                &mut relay_inbound,
                &mut relay_outbound,
                &up_c,
                &down_c,
                Duration::from_secs(5),
            )
            .await
        });

        // Client sends 256 KiB request WITHOUT closing write half (exact HTTP/2 SSE behavior!)
        let client_flow = tokio::time::timeout(Duration::from_secs(5), async {
            app_client.write_all(&request_payload).await.unwrap();
            app_client.flush().await.unwrap();

            // Wait for SSE response while keeping `app_client` write half open!
            let mut sse_buf = Vec::new();
            app_client.read_to_end(&mut sse_buf).await.unwrap();
            let sse_text = String::from_utf8_lossy(&sse_buf).into_owned();
            assert!(sse_text.contains("data: [DONE]"));

            // Now client closes its write half after receiving `[DONE]`
            app_client.shutdown().await.unwrap();
        })
        .await;

        assert!(
            client_flow.is_ok(),
            "55k-token burst + silent SSE prefill must NOT deadlock on un-flushed write_cipher_buf!"
        );
        server_task.await.unwrap();
        let (up_bytes, down_bytes) = relay_task.await.unwrap().expect("relay succeeded");
        assert_eq!(up_bytes, payload_size as u64);
        assert!(down_bytes > 50);
    }

    /// Verifies that if one side reaches EOF (`FIN`) while the other peer stays silent/blackholed,
    /// `relay_bidirectional_counted` propagates `shutdown()` AND reaps the half-open zombie tunnel
    /// promptly once `half_close_idle_timeout` elapses.
    #[tokio::test]
    async fn test_relay_half_close_zombie_reaped_both_directions() {
        let up = AtomicU64::new(0);
        let down = AtomicU64::new(0);

        // Case 1: Client closes write half (`EOF`), upstream server is blackholed (never sends data or FIN)
        let (mut app_client, mut relay_in1) = tokio::io::duplex(4096);
        let (mut relay_out1, _blackholed_upstream) = tokio::io::duplex(4096);

        app_client.write_all(b"PING").await.unwrap();
        app_client.shutdown().await.unwrap();

        let res1 = tokio::time::timeout(
            Duration::from_secs(2),
            relay_bidirectional_counted(
                &mut relay_in1,
                &mut relay_out1,
                &up,
                &down,
                Duration::from_millis(120),
            ),
        )
        .await
        .expect("half-open zombie upstream must be reaped by half_close_idle_timeout")
        .expect("clean reap");
        assert_eq!(res1.0, 4);

        // Case 2: Upstream sends response + `EOF`, pooled client forgets to close its write half
        let (mut silent_client, mut relay_in2) = tokio::io::duplex(4096);
        let (mut relay_out2, mut upstream2) = tokio::io::duplex(4096);

        tokio::spawn(async move {
            upstream2.write_all(b"DATA-FIN").await.unwrap();
            upstream2.shutdown().await.unwrap();
        });

        let relay_handle = tokio::spawn(async move {
            let u = AtomicU64::new(0);
            let d = AtomicU64::new(0);
            relay_bidirectional_counted(
                &mut relay_in2,
                &mut relay_out2,
                &u,
                &d,
                Duration::from_millis(120),
            )
            .await
        });

        // Client immediately receives `DATA-FIN` AND `EOF` (`read_to_end` returns without hanging!)
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), silent_client.read_to_end(&mut got))
            .await
            .expect("client must immediately receive FIN from relay")
            .unwrap();
        assert_eq!(got, b"DATA-FIN");

        // Even though `silent_client` never called `shutdown()`, relay reaps itself after 120ms!
        let res2 = tokio::time::timeout(Duration::from_secs(2), relay_handle)
            .await
            .expect("relay must reap half-open client within timeout")
            .unwrap()
            .unwrap();
        assert_eq!(res2.1, 8);
    }

    #[tokio::test]
    async fn test_http_connect_and_socks5_status_replies() {
        let (mut c1, mut s1) = tokio::io::duplex(512);
        write_inbound_connect_error("HTTP-CONNECT", &mut s1, false).await;
        drop(s1);
        let mut b1 = Vec::new();
        c1.read_to_end(&mut b1).await.unwrap();
        assert!(String::from_utf8_lossy(&b1).starts_with("HTTP/1.1 502 Bad Gateway"));

        let (mut c2, mut s2) = tokio::io::duplex(512);
        write_inbound_connect_error("HTTP-CONNECT", &mut s2, true).await;
        drop(s2);
        let mut b2 = Vec::new();
        c2.read_to_end(&mut b2).await.unwrap();
        assert!(String::from_utf8_lossy(&b2).starts_with("HTTP/1.1 403 Forbidden"));

        let (mut c3, mut s3) = tokio::io::duplex(512);
        write_inbound_connect_success("HTTP-CONNECT", &mut s3).await.unwrap();
        drop(s3);
        let mut b3 = Vec::new();
        c3.read_to_end(&mut b3).await.unwrap();
        assert_eq!(b3, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    }

    #[test]
    fn test_benign_post_transfer_teardown_classification() {
        use std::io::{Error, ErrorKind};

        // Post-transfer peer/CDN keep-alive closures should classify as clean `closed`
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::NotConnected,
            ErrorKind::TimedOut,
        ] {
            let err = Error::new(kind, "peer closed");
            assert!(is_benign_post_transfer_teardown(&err, 1024, 2048));
            // Zero upload or zero download MUST remain `error`
            assert!(!is_benign_post_transfer_teardown(&err, 0, 2048));
            assert!(!is_benign_post_transfer_teardown(&err, 1024, 0));
            assert!(!is_benign_post_transfer_teardown(&err, 0, 0));
        }

        // Real protocol/crypto/network errors MUST stay `error` even after data transfer
        for kind in [
            ErrorKind::InvalidData,
            ErrorKind::UnexpectedEof,
            ErrorKind::AddrNotAvailable,
            ErrorKind::WriteZero,
            ErrorKind::Other,
        ] {
            let err = Error::new(kind, "protocol failure");
            assert!(!is_benign_post_transfer_teardown(&err, 1656, 4276));
        }
    }
}
