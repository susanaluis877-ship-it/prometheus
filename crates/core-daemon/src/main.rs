use anyhow::Result;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use core_config::uri::parse_proxy_uri;
use core_config::{
    AppConfig, BuiltinRulesConfig, OutboundConfig, RoutingMode, SubDefaultMode, SubInternalRule,
    SUB_AUTO_FASTEST,
};
use core_engine::{
    BuiltinRulesetStatus, ConnectionRecord, Engine, EngineStatus, NodeProbeResult, RouterEvent,
    SubscriptionSyncSummary, TelemetryEvent,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tower::ServiceExt as _;
use tower_http::cors::{Any, CorsLayer};
use tracing::{error, info};

#[derive(Debug, Clone)]
struct HandoffPlan {
    target_daemon_bin: PathBuf,
    preserve_tun: bool,
}

#[derive(Clone)]
struct DaemonState {
    engine: Arc<Engine>,
    shutdown_notify: Arc<Notify>,
    initial_exe_path: PathBuf,
    service_mode: bool,
    handoff_plan: Arc<Mutex<Option<HandoffPlan>>>,
}

/// Raises `RLIMIT_NOFILE` on startup so macOS `LaunchDaemon` instances (whose default soft limit
/// is only 256 file descriptors) never hit `EMFILE (Too many open files)` under concurrent traffic.
#[cfg(unix)]
fn raise_open_file_limit(desired: u64) {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let prev_cur = rl.rlim_cur;
    if prev_cur >= desired as libc::rlim_t {
        return;
    }
    let target_max = if rl.rlim_max == libc::RLIM_INFINITY {
        desired as libc::rlim_t
    } else {
        rl.rlim_max.max(desired as libc::rlim_t)
    };
    for cand in [desired as libc::rlim_t, 32768, 16384, 10240, 4096] {
        if cand <= prev_cur {
            break;
        }
        let try_both = libc::rlimit {
            rlim_cur: cand,
            rlim_max: target_max.max(cand),
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &try_both) } == 0 {
            info!(
                "已提升进程文件描述符上限 RLIMIT_NOFILE: {} -> {}",
                prev_cur, cand
            );
            return;
        }
        let capped_cur = if rl.rlim_max == libc::RLIM_INFINITY {
            cand
        } else {
            cand.min(rl.rlim_max)
        };
        if capped_cur > prev_cur {
            let try_soft = libc::rlimit {
                rlim_cur: capped_cur,
                rlim_max: rl.rlim_max,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &try_soft) } == 0 {
                info!(
                    "已提升进程文件描述符软上限 RLIMIT_NOFILE: {} -> {}",
                    prev_cur, capped_cur
                );
                return;
            }
        }
    }
}

#[cfg(not(unix))]
fn raise_open_file_limit(_desired: u64) {}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,core_engine=info,core_inbound=info".into()),
        )
        .init();

    raise_open_file_limit(65536);

    let args: Vec<String> = std::env::args().collect();
    let mut api_port: u16 = 19090;
    let mut config_path = AppConfig::default_config_path();
    let mut enable_tun = false;
    let mut service_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                api_port = args[i + 1].parse().unwrap_or(19090);
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--enable-tun" => {
                enable_tun = true;
                i += 1;
            }
            "--service-mode" => {
                service_mode = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let start_in_standby = service_mode && !enable_tun;
    let engine = Engine::start_from_path_with_options(
        config_path.clone(),
        true,
        service_mode,
        start_in_standby,
    )
    .await?;
    if enable_tun {
        if let Err(e) = engine.set_tun_enabled(true).await {
            error!("--enable-tun 启动失败: {:#}", e);
        }
    }

    let initial_exe_path = std::env::args_os()
        .next()
        .map(PathBuf::from)
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("/Applications/Prometheus.app/Contents/MacOS/prometheus-daemon"));
    let shutdown_notify = Arc::new(Notify::new());
    let handoff_plan = Arc::new(Mutex::new(None));
    let state = DaemonState {
        engine: engine.clone(),
        shutdown_notify: shutdown_notify.clone(),
        initial_exe_path,
        service_mode,
        handoff_plan: handoff_plan.clone(),
    };

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/api/status", get(get_status))
        .route("/api/connections", get(get_connections))
        .route("/api/connections/close", post(post_close_connection))
        .route("/api/connections/close-all", post(post_close_all_connections))
        .route("/api/config", get(get_config).put(put_config))
        .route("/api/config/raw", get(get_raw_config).put(put_raw_config))
        .route("/api/mode", post(post_mode))
        .route("/api/allow-lan", post(post_allow_lan))
        .route("/api/system-proxy", post(post_system_proxy))
        .route("/api/tun", post(post_tun))
        .route("/api/outbounds/import-uri", post(post_import_uri))
        .route("/api/outbounds/upsert", post(post_upsert_outbound))
        .route("/api/outbounds/delete", post(post_delete_outbound))
        .route("/api/outbounds/ping", post(post_ping_outbound))
        // Subscription Sub-Router APIs
        .route("/api/subscriptions/import", post(post_import_subscription))
        .route("/api/subscriptions/refresh", post(post_refresh_subscription))
        .route("/api/subscriptions/delete", post(post_delete_subscription))
        .route("/api/subscriptions/probe", post(post_probe_subscription))
        .route(
            "/api/subscriptions/default-exit",
            post(post_sub_default_exit),
        )
        .route("/api/subscriptions/rules", post(post_sub_internal_rules))
        .route("/api/subscriptions/detour", post(post_sub_detour))
        // Event Center APIs
        .route("/api/events", get(get_events))
        .route("/api/events/resolve-rebind", post(post_event_rebind))
        .route(
            "/api/events/resolve-same-region",
            post(post_event_same_region),
        )
        .route("/api/events/retry-relay", post(post_event_retry_relay))
        .route("/api/events/dismiss", post(post_event_dismiss))
        .route("/api/events/clear-resolved", post(post_events_clear))
        .route("/api/rules/custom", post(post_custom_rules))
        .route("/api/rules/builtin", post(post_builtin_rules))
        .route(
            "/api/rules/builtin/refresh",
            post(post_refresh_builtin_rulesets),
        )
        .route("/api/rules/test", post(post_test_rule))
        .route("/api/service/activate", post(post_service_activate))
        .route("/api/service/standby", post(post_service_standby))
        .route("/api/shutdown", post(post_shutdown))
        .route("/api/handoff-update", post(post_handoff_update))
        .route("/ws/events", get(ws_events))
        .layer(cors)
        .with_state(state);

    let bind_addr = SocketAddr::from(([127, 0, 0, 1], api_port));
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(
        "prometheus-daemon 控制面已就绪: http://{} (PID={}, euid={}, service_mode={}, standby={}, 配置文件: {})",
        bind_addr,
        std::process::id(),
        current_euid(),
        service_mode,
        start_in_standby,
        config_path.display()
    );

    let sig_notify = shutdown_notify.clone();
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("register SIGTERM");
            tokio::select! {
                _ = ctrl_c => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
        sig_notify.notify_waiters();
    });

    serve_control_plane(listener, app, shutdown_notify).await?;

    engine.shutdown().await;

    if let Some(plan) = handoff_plan.lock().take() {
        spawn_handoff_successor(&plan, &config_path);
    }

    info!("prometheus-daemon 已安全退出");
    Ok(())
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(err: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "BAD_REQUEST",
            message: err.to_string(),
        }
    }

    fn from_anyhow(err: anyhow::Error) -> Self {
        let msg = format!("{:#}", err);
        if msg.contains("REQUIRES_ROOT") {
            Self {
                status: StatusCode::FORBIDDEN,
                code: "REQUIRES_ROOT",
                message: msg,
            }
        } else {
            Self {
                status: StatusCode::BAD_REQUEST,
                code: "ENGINE_ERROR",
                message: msg,
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": self.message,
                "code": self.code,
            })),
        )
            .into_response()
    }
}

async fn get_status(State(st): State<DaemonState>) -> Json<EngineStatus> {
    Json(st.engine.status().await)
}

async fn get_connections(State(st): State<DaemonState>) -> Json<Vec<ConnectionRecord>> {
    Json(st.engine.recent_connections())
}

#[derive(Deserialize)]
struct CloseConnectionReq {
    id: u64,
}

async fn post_close_connection(
    State(st): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<CloseConnectionReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    verify_local_origin(&headers)?;
    let closed = st.engine.close_connection(req.id);
    Ok(Json(json!({ "ok": true, "closed": closed })))
}

async fn post_close_all_connections(
    State(st): State<DaemonState>,
    headers: HeaderMap,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    verify_local_origin(&headers)?;
    let closed_count = st.engine.close_all_connections();
    Ok(Json(json!({ "ok": true, "closed_count": closed_count })))
}

async fn get_events(State(st): State<DaemonState>) -> Json<Vec<RouterEvent>> {
    Json(st.engine.list_events())
}

async fn get_config(State(st): State<DaemonState>) -> Json<AppConfig> {
    Json(st.engine.get_config())
}

async fn put_config(
    State(st): State<DaemonState>,
    Json(new_cfg): Json<AppConfig>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    st.engine
        .update_config(new_cfg.clone())
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(new_cfg))
}

#[derive(Serialize, Deserialize)]
struct RawConfigDto {
    content: String,
}

async fn get_raw_config(
    State(st): State<DaemonState>,
) -> std::result::Result<Json<RawConfigDto>, ApiError> {
    let content = st
        .engine
        .get_raw_config_text()
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(RawConfigDto { content }))
}

async fn put_raw_config(
    State(st): State<DaemonState>,
    Json(dto): Json<RawConfigDto>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let parsed = st
        .engine
        .update_raw_config_text(&dto.content)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(parsed))
}

#[derive(Deserialize)]
struct ModeReq {
    mode: RoutingMode,
    selected_global: Option<String>,
}

async fn post_mode(
    State(st): State<DaemonState>,
    Json(req): Json<ModeReq>,
) -> std::result::Result<Json<EngineStatus>, ApiError> {
    st.engine
        .set_routing_mode(req.mode, req.selected_global)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(st.engine.status().await))
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: bool,
}

async fn post_allow_lan(
    State(st): State<DaemonState>,
    Json(req): Json<ToggleReq>,
) -> std::result::Result<Json<EngineStatus>, ApiError> {
    st.engine
        .set_allow_lan(req.enabled)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(st.engine.status().await))
}

async fn post_system_proxy(
    State(st): State<DaemonState>,
    Json(req): Json<ToggleReq>,
) -> std::result::Result<Json<EngineStatus>, ApiError> {
    st.engine
        .set_system_proxy(req.enabled)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(st.engine.status().await))
}

async fn post_tun(
    State(st): State<DaemonState>,
    Json(req): Json<ToggleReq>,
) -> std::result::Result<Json<EngineStatus>, ApiError> {
    st.engine
        .set_tun_enabled(req.enabled)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(st.engine.status().await))
}

#[derive(Deserialize)]
struct ImportUriReq {
    uri: String,
}

async fn post_import_uri(
    State(st): State<DaemonState>,
    Json(req): Json<ImportUriReq>,
) -> std::result::Result<Json<OutboundConfig>, ApiError> {
    let mut outbound = parse_proxy_uri(&req.uri).map_err(ApiError::bad_request)?;
    let mut cfg = st.engine.get_config();

    let base_name = outbound.name().to_string();
    let mut unique_name = base_name.clone();
    let mut suffix = 2usize;
    while unique_name == SUB_AUTO_FASTEST
        || cfg.outbounds.iter().any(|o| o.name() == unique_name)
        || cfg.subscriptions.iter().any(|s| s.name == unique_name)
    {
        unique_name = format!("{}-{}", base_name, suffix);
        suffix += 1;
    }
    if unique_name != base_name {
        outbound.set_name(unique_name);
    }

    cfg.outbounds.push(outbound.clone());
    st.engine
        .update_config(cfg)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(outbound))
}

#[derive(Deserialize)]
struct UpsertOutboundReq {
    #[serde(default)]
    original_name: Option<String>,
    outbound: OutboundConfig,
}

async fn post_upsert_outbound(
    State(st): State<DaemonState>,
    Json(req): Json<UpsertOutboundReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .upsert_standalone_outbound(req.original_name, req.outbound)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

#[derive(Deserialize)]
struct DeleteOutboundReq {
    name: String,
}

async fn post_delete_outbound(
    State(st): State<DaemonState>,
    Json(req): Json<DeleteOutboundReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .delete_standalone_outbound(&req.name)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

#[derive(Deserialize)]
struct PingReq {
    name: String,
}

#[derive(Serialize)]
struct PingResp {
    name: String,
    resolved_node: String,
    latency_ms: u64,
    real_latency_ms: u64,
    exit_ip: Option<String>,
    country_code: Option<String>,
}

async fn post_ping_outbound(
    State(st): State<DaemonState>,
    Json(req): Json<PingReq>,
) -> std::result::Result<Json<PingResp>, ApiError> {
    let (resolved_node, probe) = st
        .engine
        .ping_outbound(&req.name)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(PingResp {
        name: req.name,
        resolved_node,
        latency_ms: probe.latency_ms,
        real_latency_ms: probe.real_latency_ms,
        exit_ip: probe.exit_ip,
        country_code: probe.country_code,
    }))
}

#[derive(Deserialize)]
struct ImportSubReq {
    url: String,
    #[serde(default)]
    name: Option<String>,
}

async fn post_import_subscription(
    State(st): State<DaemonState>,
    Json(req): Json<ImportSubReq>,
) -> std::result::Result<Json<SubscriptionSyncSummary>, ApiError> {
    let summary = st
        .engine
        .import_subscription(&req.url, req.name)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct SubIdReq {
    id: String,
}

async fn post_refresh_subscription(
    State(st): State<DaemonState>,
    Json(req): Json<SubIdReq>,
) -> std::result::Result<Json<SubscriptionSyncSummary>, ApiError> {
    let summary = st
        .engine
        .refresh_subscription(&req.id)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(summary))
}

async fn post_delete_subscription(
    State(st): State<DaemonState>,
    Json(req): Json<SubIdReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .delete_subscription(&req.id)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

#[derive(Deserialize)]
struct ProbeSubReq {
    id: String,
    #[serde(default)]
    node_name: Option<String>,
}

#[derive(Serialize)]
struct ProbeSubResp {
    id: String,
    winner: Option<String>,
    results: HashMap<String, Option<NodeProbeResult>>,
    config: AppConfig,
}

async fn post_probe_subscription(
    State(st): State<DaemonState>,
    Json(req): Json<ProbeSubReq>,
) -> std::result::Result<Json<ProbeSubResp>, ApiError> {
    if let Some(node) = req.node_name {
        let single = st
            .engine
            .probe_single_sub_node(&req.id, &node)
            .await
            .map_err(ApiError::from_anyhow)?;
        let mut results = HashMap::new();
        results.insert(node, Some(single));
        Ok(Json(ProbeSubResp {
            id: req.id,
            winner: None,
            results,
            config: st.engine.get_config(),
        }))
    } else {
        let (winner, results) = st
            .engine
            .probe_subscription_nodes(&req.id)
            .await
            .map_err(ApiError::from_anyhow)?;
        Ok(Json(ProbeSubResp {
            id: req.id,
            winner,
            results,
            config: st.engine.get_config(),
        }))
    }
}

#[derive(Deserialize)]
struct SubDefaultExitReq {
    id: String,
    default_mode: SubDefaultMode,
    #[serde(default)]
    selected_node: Option<String>,
}

async fn post_sub_default_exit(
    State(st): State<DaemonState>,
    Json(req): Json<SubDefaultExitReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .set_subscription_default_exit(&req.id, req.default_mode, req.selected_node)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

#[derive(Deserialize)]
struct SubRulesReq {
    id: String,
    internal_rules: Vec<SubInternalRule>,
}

async fn post_sub_internal_rules(
    State(st): State<DaemonState>,
    Json(req): Json<SubRulesReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .update_subscription_internal_rules(&req.id, req.internal_rules)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

#[derive(Deserialize)]
struct SubDetourReq {
    id: String,
    #[serde(default)]
    detour: Option<String>,
}

async fn post_sub_detour(
    State(st): State<DaemonState>,
    Json(req): Json<SubDetourReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .set_subscription_detour(&req.id, req.detour)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

#[derive(Deserialize)]
struct ResolveRebindReq {
    event_id: String,
    new_target: String,
}

#[derive(Serialize)]
struct EventActionResp {
    config: AppConfig,
    events: Vec<RouterEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chosen_backup: Option<String>,
}

async fn post_event_rebind(
    State(st): State<DaemonState>,
    Json(req): Json<ResolveRebindReq>,
) -> std::result::Result<Json<EventActionResp>, ApiError> {
    let (config, events) = st
        .engine
        .resolve_event_rebind_node(&req.event_id, &req.new_target)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(EventActionResp {
        config,
        events,
        chosen_backup: None,
    }))
}

#[derive(Deserialize)]
struct EventIdReq {
    event_id: String,
}

async fn post_event_same_region(
    State(st): State<DaemonState>,
    Json(req): Json<EventIdReq>,
) -> std::result::Result<Json<EventActionResp>, ApiError> {
    let (config, events, chosen_backup) = st
        .engine
        .resolve_event_enable_same_region(&req.event_id)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(EventActionResp {
        config,
        events,
        chosen_backup,
    }))
}

async fn post_event_dismiss(
    State(st): State<DaemonState>,
    Json(req): Json<EventIdReq>,
) -> Json<Vec<RouterEvent>> {
    Json(st.engine.dismiss_event(&req.event_id))
}

async fn post_event_retry_relay(
    State(st): State<DaemonState>,
    Json(req): Json<EventIdReq>,
) -> std::result::Result<Json<Vec<RouterEvent>>, ApiError> {
    let events = st
        .engine
        .retry_relay_event(&req.event_id)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(events))
}

async fn post_events_clear(State(st): State<DaemonState>) -> Json<Vec<RouterEvent>> {
    Json(st.engine.clear_resolved_events())
}

#[derive(Deserialize)]
struct CustomRulesReq {
    rules: Vec<String>,
}

async fn post_custom_rules(
    State(st): State<DaemonState>,
    Json(req): Json<CustomRulesReq>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .set_custom_rules(req.rules)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

async fn post_builtin_rules(
    State(st): State<DaemonState>,
    Json(req): Json<BuiltinRulesConfig>,
) -> std::result::Result<Json<AppConfig>, ApiError> {
    let cfg = st
        .engine
        .set_builtin_rules(req)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(cfg))
}

async fn post_refresh_builtin_rulesets(
    State(st): State<DaemonState>,
) -> std::result::Result<Json<BuiltinRulesetStatus>, ApiError> {
    let st_info = st
        .engine
        .refresh_builtin_rulesets()
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(st_info))
}

#[derive(Deserialize)]
struct RuleTestReq {
    target: String,
    process_name: Option<String>,
}

async fn post_test_rule(
    State(st): State<DaemonState>,
    Json(req): Json<RuleTestReq>,
) -> Json<core_engine::RouteDecision> {
    Json(st.engine.test_rule(&req.target, req.process_name))
}

fn verify_local_origin(headers: &HeaderMap) -> std::result::Result<(), ApiError> {
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        let allowed = matches!(
            origin,
            "tauri://localhost"
                | "https://tauri.localhost"
                | "http://tauri.localhost"
                | "http://localhost:1420"
                | "http://127.0.0.1:1420"
        );
        if !allowed {
            return Err(ApiError {
                status: StatusCode::FORBIDDEN,
                code: "FORBIDDEN_ORIGIN",
                message: "拒绝非客户端来源的特权控制请求".to_string(),
            });
        }
    }
    Ok(())
}

#[derive(Deserialize, Default)]
struct ServiceActivateReq {
    #[serde(default)]
    preserve_tun: Option<bool>,
}

async fn post_service_activate(
    State(st): State<DaemonState>,
    headers: HeaderMap,
    payload: Option<Json<ServiceActivateReq>>,
) -> std::result::Result<Json<EngineStatus>, ApiError> {
    verify_local_origin(&headers)?;
    let override_tun = payload.and_then(|Json(req)| req.preserve_tun);
    let status = st
        .engine
        .activate_from_standby(override_tun)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(status))
}

async fn post_service_standby(
    State(st): State<DaemonState>,
    headers: HeaderMap,
) -> std::result::Result<Json<EngineStatus>, ApiError> {
    verify_local_origin(&headers)?;
    let status = st
        .engine
        .enter_standby()
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(status))
}

async fn post_shutdown(
    State(st): State<DaemonState>,
    headers: HeaderMap,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    verify_local_origin(&headers)?;
    let notify = st.shutdown_notify.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        notify.notify_waiters();
    });
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct HandoffUpdateReq {
    target_daemon_bin: String,
    #[serde(default)]
    preserve_tun: bool,
}

async fn post_handoff_update(
    State(st): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<HandoffUpdateReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    verify_local_origin(&headers)?;

    let candidate = PathBuf::from(req.target_daemon_bin.trim());
    let canonical_apps_bin =
        PathBuf::from("/Applications/Prometheus.app/Contents/MacOS/prometheus-daemon");
    let suffix_ok = candidate
        .to_string_lossy()
        .ends_with("/Prometheus.app/Contents/MacOS/prometheus-daemon");
    let location_ok = candidate == st.initial_exe_path || candidate == canonical_apps_bin;
    if !suffix_ok || !location_ok || !candidate.is_file() {
        return Err(ApiError::bad_request(format!(
            "非法的守护进程交接目标路径: {}",
            candidate.display()
        )));
    }

    #[cfg(target_os = "macos")]
    {
        let sig_ok = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", &candidate.to_string_lossy()])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !sig_ok {
            return Err(ApiError::bad_request("新版守护进程签名校验未通过，拒绝交接"));
        }
    }

    // When managed by macOS LaunchDaemon (`KeepAlive = true`), exiting cleanly lets `launchd`
    // immediately respawn the newly replaced binary at `initial_exe_path` as `root` with zero
    // double-spawn race!
    let managed_by_launchd = st.service_mode && candidate == st.initial_exe_path;
    if !managed_by_launchd {
        *st.handoff_plan.lock() = Some(HandoffPlan {
            target_daemon_bin: candidate,
            preserve_tun: req.preserve_tun,
        });
    }

    let notify = st.shutdown_notify.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(45)).await;
        notify.notify_waiters();
    });

    Ok(Json(json!({
        "ok": true,
        "old_pid": std::process::id(),
        "is_root": current_euid() == 0,
        "managed_by_launchd": managed_by_launchd,
    })))
}

fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(unix)]
fn set_raw_fd_zero_linger(fd: std::os::unix::io::RawFd) {
    let l = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &l as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// Serves the control-plane HTTP & WebSocket API and applies `SO_LINGER(0)` (`TCP RST`) to any
/// remaining open sockets on shutdown so `:19090` NEVER enters a 30s cross-UID `TIME_WAIT` in macOS XNU!
async fn serve_control_plane(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown_notify: Arc<Notify>,
) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::io::{AsRawFd, RawFd};

    #[cfg(unix)]
    let active_fds: Arc<Mutex<HashSet<RawFd>>> = Arc::new(Mutex::new(HashSet::new()));

    loop {
        tokio::select! {
            _ = shutdown_notify.notified() => {
                break;
            }
            accepted = listener.accept() => {
                let Ok((tcp_stream, _remote_addr)) = accepted else {
                    continue;
                };
                let _ = tcp_stream.set_nodelay(true);
                #[cfg(unix)]
                let raw_fd = tcp_stream.as_raw_fd();
                #[cfg(unix)]
                active_fds.lock().insert(raw_fd);
                #[cfg(unix)]
                let active_fds_task = active_fds.clone();

                let tower_svc = app
                    .clone()
                    .map_request(|req: Request<hyper::body::Incoming>| req.map(Body::new));
                let conn_shutdown = shutdown_notify.clone();

                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(tcp_stream);
                    let hyper_svc = hyper_util::service::TowerToHyperService::new(tower_svc);
                    let builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    let conn = builder.serve_connection_with_upgrades(io, hyper_svc);
                    futures::pin_mut!(conn);

                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_shutdown.notified() => {
                            #[cfg(unix)]
                            set_raw_fd_zero_linger(raw_fd);
                        }
                    }

                    #[cfg(unix)]
                    active_fds_task.lock().remove(&raw_fd);
                });
            }
        }
    }

    drop(listener);
    #[cfg(unix)]
    {
        for &fd in active_fds.lock().iter() {
            set_raw_fd_zero_linger(fd);
        }
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    Ok(())
}

fn spawn_handoff_successor(plan: &HandoffPlan, config_path: &Path) {
    let log_path = config_path
        .parent()
        .map(|p| p.join("daemon.log"))
        .unwrap_or_else(|| std::env::temp_dir().join("prometheus-daemon.log"));
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let (out_io, err_io) = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(f1) => {
            core_config::fix_user_ownership_if_root(&log_path);
            match f1.try_clone() {
                Ok(f2) => (Stdio::from(f1), Stdio::from(f2)),
                Err(_) => (Stdio::from(f1), Stdio::null()),
            }
        }
        Err(_) => (Stdio::null(), Stdio::null()),
    };

    info!(
        "正在以当前权限 (euid={}) 平滑交接启动新版守护进程: {} (保持 TUN={})",
        current_euid(),
        plan.target_daemon_bin.display(),
        plan.preserve_tun
    );

    let mut cmd = Command::new(&plan.target_daemon_bin);
    cmd.arg("--config")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(out_io)
        .stderr(err_io);
    if plan.preserve_tun {
        cmd.arg("--enable-tun");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    match cmd.spawn() {
        Ok(child) => {
            info!("新版守护进程已平滑拉起 (PID={})", child.id());
        }
        Err(e) => {
            error!("平滑拉起新版守护进程失败: {:#}", e);
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct WsEventsQuery {
    #[serde(default)]
    lite: bool,
    #[serde(default)]
    max_connections: Option<usize>,
}

const WS_SEND_TIMEOUT: Duration = Duration::from_secs(3);

fn shape_ws_telemetry(
    mut evt: TelemetryEvent,
    lite: bool,
    max_connections: Option<usize>,
    is_initial: bool,
) -> TelemetryEvent {
    let limit = max_connections.or(if lite { Some(8) } else { None });
    if let Some(n) = limit {
        evt.recent_connections.truncate(n);
    }
    if lite && !is_initial {
        evt.events = None;
    }
    evt
}

async fn send_ws_telemetry(socket: &mut WebSocket, evt: &TelemetryEvent) -> bool {
    let Ok(txt) = serde_json::to_string(evt) else {
        return true;
    };
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(txt))).await,
        Ok(Ok(()))
    )
}

async fn ws_events(
    ws: WebSocketUpgrade,
    Query(query): Query<WsEventsQuery>,
    State(st): State<DaemonState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, st, query))
}

async fn handle_ws(mut socket: WebSocket, st: DaemonState, query: WsEventsQuery) {
    let mut rx = st.engine.subscribe_events();
    let initial = shape_ws_telemetry(
        TelemetryEvent {
            status: st.engine.status().await,
            recent_connections: st.engine.recent_connections(),
            events: if query.lite {
                None
            } else {
                Some(st.engine.list_events())
            },
        },
        query.lite,
        query.max_connections,
        true,
    );
    if !send_ws_telemetry(&mut socket, &initial).await {
        return;
    }

    loop {
        tokio::select! {
            _ = st.shutdown_notify.notified() => {
                let _ = tokio::time::timeout(Duration::from_millis(300), socket.close()).await;
                break;
            }
            maybe_in = socket.recv() => {
                match maybe_in {
                    Some(Ok(Message::Ping(payload))) => {
                        if tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Pong(payload)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                    Some(Ok(_)) => {}
                }
            }
            maybe_evt = rx.recv() => {
                match maybe_evt {
                    Ok(evt) => {
                        let shaped = shape_ws_telemetry(evt, query.lite, query.max_connections, false);
                        if !send_ws_telemetry(&mut socket, &shaped).await {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_config::RoutingMode;
    use core_engine::{BuiltinRulesetStatus, ConnectionRecord, EngineStatus, RouterEvent, TrafficSnapshot};

    fn dummy_telemetry(conn_count: usize, with_events: bool) -> TelemetryEvent {
        let status = EngineStatus {
            running: true,
            pid: 1,
            version: "0.1.0".into(),
            is_root: false,
            service_mode: false,
            standby: false,
            config_path: String::new(),
            mixed_port: 7890,
            bind_address: "127.0.0.1".into(),
            allow_lan: false,
            lan_ip: None,
            system_proxy_enabled: false,
            tun_enabled: false,
            tun_interface: None,
            physical_interface: None,
            mode: RoutingMode::Rule,
            selected_global: None,
            outbound_names: vec![],
            sub_active_defaults: HashMap::new(),
            node_telemetry: HashMap::new(),
            unresolved_events: 0,
            builtin_ruleset: BuiltinRulesetStatus {
                source_label: String::new(),
                updated_at_ms: None,
                geoip_cn_count: 0,
                geosite_cn_count: 0,
                apple_cn_count: 0,
                ads_count: 0,
            },
            traffic: TrafficSnapshot::default(),
        };
        let conns = (0..conn_count)
            .map(|i| ConnectionRecord {
                id: i as u64,
                timestamp_ms: 0,
                closed_at_ms: None,
                inbound: "TUN".into(),
                source: "198.18.0.1:1000".into(),
                process_pid: None,
                process_name: None,
                process_path: None,
                destination: "example.com:443".into(),
                resolved_ip: None,
                matched_rule: "FINAL".into(),
                outbound: "DIRECT".into(),
                status: "active".into(),
                error_message: None,
                upload_bytes: 0,
                download_bytes: 0,
            })
            .collect();
        let events = with_events.then(|| {
            vec![RouterEvent {
                id: "evt-1".into(),
                created_at_ms: 0,
                updated_at_ms: 0,
                kind: core_engine::EventKind::RuleTargetOffline,
                severity: core_engine::EventSeverity::Warning,
                subscription_id: "sub-1".into(),
                subscription_name: "Demo".into(),
                rule_id: "r1".into(),
                rule_expr: "example.com".into(),
                failed_node: "Node-A".into(),
                expected_country: None,
                backup_node: None,
                blocked_hits: 1,
                message: "demo".into(),
                resolved: true,
            }]
        });
        TelemetryEvent {
            status,
            recent_connections: conns,
            events,
        }
    }

    #[test]
    fn test_shape_ws_telemetry_lite_trims_connections_and_omits_unchanged_events() {
        let full = dummy_telemetry(50, true);
        let lite_tick = shape_ws_telemetry(full.clone(), true, None, false);
        assert_eq!(lite_tick.recent_connections.len(), 8);
        assert!(lite_tick.events.is_none());
        let json = serde_json::to_string(&lite_tick).unwrap();
        assert!(!json.contains("\"events\""));

        let custom_cap = shape_ws_telemetry(full, false, Some(3), false);
        assert_eq!(custom_cap.recent_connections.len(), 3);
        assert!(custom_cap.events.is_some());
    }
}
