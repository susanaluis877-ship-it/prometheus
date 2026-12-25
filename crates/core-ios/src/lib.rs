use anyhow::{anyhow, Context, Result};
use core_config::uri::parse_proxy_uri;
use core_config::{
    AppConfig, BuiltinRulesConfig, OutboundConfig, RoutingMode, SubDefaultMode, SubInternalRule,
};
use core_engine::Engine;
use core_inbound::packet_inbound::PacketTunnelHandle;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

pub type PrometheusEgressPacketCallback =
    extern "C" fn(user_ctx: *mut c_void, data: *const u8, len: usize);

#[derive(Copy, Clone)]
struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}
impl SendPtr {
    #[inline]
    fn as_ptr(self) -> *mut c_void {
        self.0
    }
}

pub struct PrometheusIosHandle {
    runtime: Runtime,
    engine: Arc<Engine>,
    tunnel: Mutex<Option<Arc<PacketTunnelHandle>>>,
    egress_task: Mutex<Option<JoinHandle<()>>>,
}

static LOGGING_INIT: OnceLock<()> = OnceLock::new();
static PANIC_LOG_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

#[no_mangle]
pub extern "C" fn prometheus_ios_init_logging() {
    LOGGING_INIT.get_or_init(|| {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .try_init();

        std::panic::set_hook(Box::new(|info| {
            let msg = format!("RUST PANIC: {}\n", info);
            if let Some(dir) = PANIC_LOG_DIR.lock().clone() {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("tunnel-panic.log"))
                {
                    let _ = f.write_all(msg.as_bytes());
                }
            }
        }));
    });
}

fn to_c_string(s: impl AsRef<str>) -> *mut c_char {
    let sanitized = s.as_ref().replace('\0', " ");
    CString::new(sanitized)
        .unwrap_or_else(|_| CString::new("encoding error").unwrap())
        .into_raw()
}

unsafe fn write_err(err_out: *mut *mut c_char, msg: impl AsRef<str>) {
    if !err_out.is_null() {
        *err_out = to_c_string(msg);
    }
}

fn cstr_to_str<'a>(ptr: *const c_char) -> Result<&'a str> {
    if ptr.is_null() {
        return Err(anyhow!("空指针字符串参数"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .context("无效的 UTF-8 字符串")
}

/// Starts a compact multi-thread Tokio runtime (2 worker threads, small thread stack) to keep
/// memory well under iOS `NEPacketTunnelProvider`'s 50 MB Jetsam limit.
fn build_mobile_runtime() -> Result<Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .thread_stack_size(768 * 1024)
        .enable_all()
        .build()
        .context("创建移动端 Tokio 运行时失败")
}

#[no_mangle]
pub extern "C" fn prometheus_ios_engine_create(
    config_path: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut PrometheusIosHandle {
    prometheus_ios_init_logging();

    let path_str = match cstr_to_str(config_path) {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            unsafe { write_err(err_out, format!("{:#}", e)) };
            return std::ptr::null_mut();
        }
    };
    if path_str.is_empty() {
        unsafe { write_err(err_out, "config_path 不能为空") };
        return std::ptr::null_mut();
    }

    let runtime = match build_mobile_runtime() {
        Ok(rt) => rt,
        Err(e) => {
            unsafe { write_err(err_out, format!("{:#}", e)) };
            return std::ptr::null_mut();
        }
    };

    let cfg_path = PathBuf::from(&path_str);
    if let Some(parent) = cfg_path.parent() {
        *PANIC_LOG_DIR.lock() = Some(parent.to_path_buf());
    }
    // Ensure a valid default config exists on first launch inside the App Group container.
    if !cfg_path.exists() {
        let default_cfg = AppConfig::default();
        if let Err(e) = default_cfg.save_to_path(&cfg_path) {
            unsafe { write_err(err_out, format!("初始化默认配置失败: {:#}", e)) };
            return std::ptr::null_mut();
        }
    }

    let engine = match runtime.block_on(Engine::start_for_mobile(cfg_path, false)) {
        Ok(eng) => eng,
        Err(e) => {
            unsafe { write_err(err_out, format!("启动 Prometheus 引擎失败: {:#}", e)) };
            return std::ptr::null_mut();
        }
    };

    Box::into_raw(Box::new(PrometheusIosHandle {
        runtime,
        engine,
        tunnel: Mutex::new(None),
        egress_task: Mutex::new(None),
    }))
}

#[no_mangle]
pub extern "C" fn prometheus_ios_engine_destroy(handle: *mut PrometheusIosHandle) {
    if handle.is_null() {
        return;
    }
    let boxed = unsafe { Box::from_raw(handle) };
    if let Some(task) = boxed.egress_task.lock().take() {
        task.abort();
        let _ = boxed.runtime.block_on(task);
    }
    boxed.tunnel.lock().take();
    boxed.runtime.block_on(boxed.engine.shutdown());
    boxed.runtime.shutdown_timeout(std::time::Duration::from_secs(2));
}

#[no_mangle]
pub extern "C" fn prometheus_ios_tunnel_start(
    handle: *mut PrometheusIosHandle,
    mtu: u16,
    on_egress_packet: PrometheusEgressPacketCallback,
    user_ctx: *mut c_void,
    err_out: *mut *mut c_char,
) -> bool {
    if handle.is_null() {
        unsafe { write_err(err_out, "PrometheusIosHandle 为空") };
        return false;
    }
    let h = unsafe { &*handle };
    let (egress_tx, mut egress_rx) = mpsc::channel::<Vec<u8>>(256);

    match h
        .runtime
        .block_on(h.engine.start_packet_tunnel(mtu, egress_tx))
    {
        Ok(pkt_handle) => {
            let ctx_ptr = SendPtr(user_ctx);
            let task = h.runtime.spawn(async move {
                // Reusable batch frame buffer: consecutive `[u32_le pkt_len][pkt_bytes]` entries.
                // Batching up to 32 packets per FFI crossing slashes ObjC `writePackets` calls
                // and keeps Swift `autoreleasepool` pressure near zero.
                let mut batch_buf: Vec<u8> = Vec::with_capacity(32 * 1024);
                while let Some(first_pkt) = egress_rx.recv().await {
                    batch_buf.clear();
                    if !first_pkt.is_empty() && first_pkt.len() <= u32::MAX as usize {
                        batch_buf.extend_from_slice(&(first_pkt.len() as u32).to_le_bytes());
                        batch_buf.extend_from_slice(&first_pkt);
                    }
                    for _ in 0..31 {
                        match egress_rx.try_recv() {
                            Ok(pkt) => {
                                if !pkt.is_empty() && pkt.len() <= u32::MAX as usize {
                                    batch_buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
                                    batch_buf.extend_from_slice(&pkt);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if !batch_buf.is_empty() {
                        on_egress_packet(ctx_ptr.as_ptr(), batch_buf.as_ptr(), batch_buf.len());
                    }
                    if batch_buf.capacity() > 128 * 1024 {
                        batch_buf.shrink_to(32 * 1024);
                    }
                }
            });
            if let Some(old_task) = h.egress_task.lock().replace(task) {
                old_task.abort();
            }
            *h.tunnel.lock() = Some(pkt_handle);
            true
        }
        Err(e) => {
            unsafe { write_err(err_out, format!("{:#}", e)) };
            false
        }
    }
}

#[no_mangle]
pub extern "C" fn prometheus_ios_tunnel_inject_packet(
    handle: *const PrometheusIosHandle,
    data: *const u8,
    len: usize,
) -> bool {
    if handle.is_null() || data.is_null() || len == 0 {
        return false;
    }
    let h = unsafe { &*handle };
    let Some(tunnel) = h.tunnel.lock().as_ref().cloned() else {
        return false;
    };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    tunnel.try_inject_packet(slice.to_vec())
}

#[no_mangle]
pub extern "C" fn prometheus_ios_tunnel_stop(handle: *mut PrometheusIosHandle) {
    if handle.is_null() {
        return;
    }
    let h = unsafe { &*handle };
    if let Some(task) = h.egress_task.lock().take() {
        task.abort();
        let _ = h.runtime.block_on(task);
    }
    h.tunnel.lock().take();
    h.runtime.block_on(h.engine.stop_packet_tunnel());
}

#[no_mangle]
pub extern "C" fn prometheus_ios_rpc(
    handle: *mut PrometheusIosHandle,
    req_json: *const c_char,
) -> *mut c_char {
    if handle.is_null() {
        return to_c_string(
            json!({ "ok": false, "error": "PrometheusIosHandle 为空" }).to_string(),
        );
    }
    let raw = match cstr_to_str(req_json) {
        Ok(s) => s,
        Err(e) => {
            return to_c_string(json!({ "ok": false, "error": format!("{:#}", e) }).to_string());
        }
    };

    let h = unsafe { &*handle };
    let reply = match h.runtime.block_on(dispatch_rpc(&h.engine, raw)) {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(e) => {
            warn!("iOS RPC 执行失败: {:#}", e);
            json!({ "ok": false, "error": format!("{:#}", e) })
        }
    };
    to_c_string(reply.to_string())
}

#[no_mangle]
pub extern "C" fn prometheus_ios_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RpcRequest {
    Status,
    GetConfig,
    ExportConfigYaml,
    ImportConfigYaml {
        raw_text: String,
    },
    ReloadConfig,
    TunnelParams,
    SetSystemDns {
        servers: Vec<String>,
        #[serde(default)]
        search_domains: Vec<String>,
    },
    SetMode {
        mode: RoutingMode,
        #[serde(default)]
        selected_global: Option<String>,
    },
    SetRules {
        rules: Vec<String>,
    },
    SetBuiltinRules {
        builtin_rules: BuiltinRulesConfig,
    },
    RefreshBuiltinRulesets,
    TestRule {
        target: String,
    },
    Connections,
    CloseConnection {
        id: u64,
    },
    CloseAllConnections,
    UpsertNode {
        #[serde(default)]
        original_name: Option<String>,
        outbound: OutboundConfig,
    },
    ImportUri {
        uri: String,
        #[serde(default)]
        custom_name: Option<String>,
    },
    DeleteNode {
        name: String,
    },
    ImportSubscription {
        url: String,
        #[serde(default)]
        name: Option<String>,
    },
    RefreshSubscription {
        id: String,
    },
    DeleteSubscription {
        id: String,
    },
    SetSubscriptionDefault {
        id: String,
        default_mode: SubDefaultMode,
        #[serde(default)]
        selected_node: Option<String>,
    },
    SetSubscriptionDetour {
        id: String,
        #[serde(default)]
        detour: Option<String>,
    },
    SaveSubscriptionRules {
        id: String,
        rules: Vec<SubInternalRule>,
    },
    PingOutbound {
        name: String,
    },
    PingSubscription {
        id: String,
    },
    PingSubNode {
        id: String,
        node_name: String,
    },
    Events,
    DismissEvent {
        id: String,
    },
    ClearResolvedEvents,
    ResolveEventRebind {
        id: String,
        new_target: String,
    },
    ResolveEventSameRegion {
        id: String,
    },
    RetryRelayEvent {
        id: String,
    },
}

#[derive(Debug, Serialize)]
struct TunnelParamsDto {
    gateway_ip: String,
    dns_server_ip: String,
    prefix_len: u8,
    network_ip: String,
    subnet_mask: String,
    mtu: u16,
}

async fn dispatch_rpc(engine: &Arc<Engine>, raw_json: &str) -> Result<Value> {
    let req: RpcRequest = serde_json::from_str(raw_json).context("解析 RPC JSON 失败")?;
    match req {
        RpcRequest::Status => Ok(serde_json::to_value(engine.status().await)?),
        RpcRequest::GetConfig => Ok(serde_json::to_value(engine.get_config())?),
        RpcRequest::ExportConfigYaml => {
            let text = engine.get_raw_config_text()?;
            Ok(json!({ "yaml": text }))
        }
        RpcRequest::ImportConfigYaml { raw_text } => {
            let cfg = engine.update_raw_config_text(&raw_text).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::ReloadConfig => {
            let cfg = AppConfig::load_from_path(engine.config_path())?;
            engine.apply_config_in_memory(cfg.clone()).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::TunnelParams => {
            let (gw, dns, prefix_len, net, mtu) = engine.packet_tunnel_network_params();
            let mask_u32 = if prefix_len == 0 {
                0
            } else {
                !0u32 << (32 - prefix_len)
            };
            let mask = std::net::Ipv4Addr::from(mask_u32);
            Ok(serde_json::to_value(TunnelParamsDto {
                gateway_ip: gw.to_string(),
                dns_server_ip: dns.to_string(),
                prefix_len,
                network_ip: net.to_string(),
                subnet_mask: mask.to_string(),
                mtu,
            })?)
        }
        RpcRequest::SetSystemDns {
            servers,
            search_domains,
        } => {
            let parsed: Vec<SocketAddr> = servers
                .into_iter()
                .filter_map(|s| {
                    let t = s.trim();
                    t.parse::<SocketAddr>()
                        .ok()
                        .or_else(|| t.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
                })
                .collect();
            engine.set_external_system_dns(parsed, search_domains);
            Ok(json!({ "updated": true }))
        }
        RpcRequest::SetMode {
            mode,
            selected_global,
        } => {
            engine.set_routing_mode(mode, selected_global).await?;
            Ok(serde_json::to_value(engine.status().await)?)
        }
        RpcRequest::SetRules { rules } => {
            let cfg = engine.set_custom_rules(rules).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::SetBuiltinRules { builtin_rules } => {
            let cfg = engine.set_builtin_rules(builtin_rules).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::RefreshBuiltinRulesets => {
            let st = engine.refresh_builtin_rulesets().await?;
            Ok(serde_json::to_value(st)?)
        }
        RpcRequest::TestRule { target } => {
            let dec = engine.test_rule(&target, None);
            Ok(serde_json::to_value(dec)?)
        }
        RpcRequest::Connections => Ok(serde_json::to_value(engine.recent_connections())?),
        RpcRequest::CloseConnection { id } => {
            Ok(json!({ "closed": engine.close_connection(id) }))
        }
        RpcRequest::CloseAllConnections => {
            Ok(json!({ "closed_count": engine.close_all_connections() }))
        }
        RpcRequest::UpsertNode {
            original_name,
            outbound,
        } => {
            let cfg = engine
                .upsert_standalone_outbound(original_name, outbound)
                .await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::ImportUri { uri, custom_name } => {
            let mut ob = parse_proxy_uri(&uri)?;
            if let Some(name) = custom_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                ob.set_name(name.to_string());
            }
            let added_name = ob.name().to_string();
            let cfg = engine.upsert_standalone_outbound(None, ob).await?;
            Ok(json!({ "name": added_name, "config": cfg }))
        }
        RpcRequest::DeleteNode { name } => {
            let cfg = engine.delete_standalone_outbound(&name).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::ImportSubscription { url, name } => {
            let summary = engine.import_subscription(&url, name).await?;
            Ok(serde_json::to_value(summary)?)
        }
        RpcRequest::RefreshSubscription { id } => {
            let summary = engine.refresh_subscription(&id).await?;
            Ok(serde_json::to_value(summary)?)
        }
        RpcRequest::DeleteSubscription { id } => {
            let cfg = engine.delete_subscription(&id).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::SetSubscriptionDefault {
            id,
            default_mode,
            selected_node,
        } => {
            let cfg = engine
                .set_subscription_default_exit(&id, default_mode, selected_node)
                .await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::SetSubscriptionDetour { id, detour } => {
            let cfg = engine.set_subscription_detour(&id, detour).await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::SaveSubscriptionRules { id, rules } => {
            let cfg = engine
                .update_subscription_internal_rules(&id, rules)
                .await?;
            Ok(serde_json::to_value(cfg)?)
        }
        RpcRequest::PingOutbound { name } => {
            let (resolved, probe) = engine.ping_outbound(&name).await?;
            Ok(json!({ "resolved_node": resolved, "probe": probe }))
        }
        RpcRequest::PingSubscription { id } => {
            let (winner, results) = engine.probe_subscription_nodes(&id).await?;
            Ok(json!({ "winner": winner, "results": results }))
        }
        RpcRequest::PingSubNode { id, node_name } => {
            let probe = engine.probe_single_sub_node(&id, &node_name).await?;
            Ok(serde_json::to_value(probe)?)
        }
        RpcRequest::Events => Ok(serde_json::to_value(engine.list_events())?),
        RpcRequest::DismissEvent { id } => Ok(serde_json::to_value(engine.dismiss_event(&id))?),
        RpcRequest::ClearResolvedEvents => {
            Ok(serde_json::to_value(engine.clear_resolved_events())?)
        }
        RpcRequest::ResolveEventRebind { id, new_target } => {
            let (cfg, evts) = engine.resolve_event_rebind_node(&id, &new_target).await?;
            Ok(json!({ "config": cfg, "events": evts }))
        }
        RpcRequest::ResolveEventSameRegion { id } => {
            let (cfg, evts, switched_to) = engine.resolve_event_enable_same_region(&id).await?;
            Ok(json!({ "config": cfg, "events": evts, "switched_to": switched_to }))
        }
        RpcRequest::RetryRelayEvent { id } => {
            let evts = engine.retry_relay_event(&id).await?;
            Ok(serde_json::to_value(evts)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn call_rpc(handle: *mut PrometheusIosHandle, payload: Value) -> Value {
        let req = CString::new(payload.to_string()).unwrap();
        let raw = prometheus_ios_rpc(handle, req.as_ptr());
        assert!(!raw.is_null());
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_string();
        prometheus_ios_string_free(raw);
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn test_ios_ffi_lifecycle_rpc_rules_and_uri_import() {
        let dir = std::env::temp_dir().join(format!(
            "prom-ios-ffi-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.yaml");
        let c_path = CString::new(cfg_path.to_str().unwrap()).unwrap();
        let mut err_ptr: *mut c_char = std::ptr::null_mut();

        let handle = prometheus_ios_engine_create(c_path.as_ptr(), &mut err_ptr);
        assert!(!handle.is_null(), "engine create should succeed");
        assert!(err_ptr.is_null());

        let status = call_rpc(handle, json!({ "op": "status" }));
        assert_eq!(status["ok"], true);
        assert_eq!(status["data"]["running"], true);

        let params = call_rpc(handle, json!({ "op": "tunnel_params" }));
        assert_eq!(params["ok"], true);
        assert_eq!(params["data"]["gateway_ip"], "198.18.0.1");
        assert_eq!(params["data"]["dns_server_ip"], "198.18.0.2");
        assert_eq!(params["data"]["subnet_mask"], "255.254.0.0");

        let imported = call_rpc(
            handle,
            json!({
                "op": "import_uri",
                "uri": "socks5://user:pass@198.51.100.10:1080#Example-Socks"
            }),
        );
        assert_eq!(imported["ok"], true);
        assert_eq!(imported["data"]["name"], "Example-Socks");

        let set_rules = call_rpc(
            handle,
            json!({
                "op": "set_rules",
                "rules": [
                    "DOMAIN-SUFFIX,example.org,Example-Socks",
                    "BUILTIN-GROUP",
                    "FINAL,DIRECT"
                ]
            }),
        );
        assert_eq!(set_rules["ok"], true);

        let tested = call_rpc(
            handle,
            json!({ "op": "test_rule", "target": "https://api.example.org" }),
        );
        assert_eq!(tested["ok"], true);
        assert_eq!(tested["data"]["target"], "Example-Socks");

        let exported = call_rpc(handle, json!({ "op": "export_config_yaml" }));
        assert_eq!(exported["ok"], true);
        assert!(exported["data"]["yaml"]
            .as_str()
            .unwrap()
            .contains("Example-Socks"));

        prometheus_ios_engine_destroy(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
