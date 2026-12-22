mod icons;
mod service;
mod updater;

use core_config::AppConfig;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    Emitter, LogicalPosition, Manager, Rect, RunEvent, WebviewUrl, WebviewWindowBuilder,
    WindowEvent,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const DAEMON_ADDR: &str = "127.0.0.1:19090";
const DAEMON_BIN_NAME: &str = if cfg!(windows) {
    "prometheus-daemon.exe"
} else {
    "prometheus-daemon"
};
const TRAY_WIDTH: f64 = 340.0;
const TRAY_HEIGHT: f64 = 492.0;

pub(crate) static DAEMON_SHUTDOWN_SENT: AtomicBool = AtomicBool::new(false);
pub(crate) static UPDATE_HANDOFF_EXITING: AtomicBool = AtomicBool::new(false);
pub(crate) static DAEMON_TRANSITION_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static DAEMON_SPAWN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) struct DaemonTransitionGuard;
impl DaemonTransitionGuard {
    pub(crate) fn acquire() -> Self {
        DAEMON_TRANSITION_IN_PROGRESS.store(true, Ordering::SeqCst);
        Self
    }
}
impl Drop for DaemonTransitionGuard {
    fn drop(&mut self) {
        DAEMON_TRANSITION_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DaemonHttpResponse {
    pub(crate) status: u16,
    pub(crate) body: String,
}

fn set_std_stream_zero_linger(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

fn set_tokio_stream_zero_linger(stream: &tokio::net::TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

struct TrayPopoverState {
    /// Records the moment the tray popover auto-hid on focus loss so clicking
    /// the tray icon to dismiss it never immediately re-opens it on MouseUp.
    last_blur_hide: Mutex<Option<Instant>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MainNavigatePayload {
    tab: Option<String>,
    open_settings: Option<bool>,
    peer_kind: Option<String>,
    peer_id: Option<String>,
    sub_tab: Option<String>,
}

pub(crate) fn daemon_is_alive() -> bool {
    let Ok(addr) = DAEMON_ADDR.parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.write_all(
        b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:19090\r\nConnection: keep-alive\r\n\r\n",
    );
    let mut buf = [0u8; 160];
    let ok = if let Ok(n) = stream.read(&mut buf) {
        String::from_utf8_lossy(&buf[..n]).contains("200 OK")
    } else {
        false
    };
    set_std_stream_zero_linger(&stream);
    ok
}

/// Reads the initial status flags (`service_mode`, `standby`) synchronously with `SO_LINGER(0)`.
fn daemon_get_status_flags_sync() -> Option<(bool, bool)> {
    let addr = DAEMON_ADDR.parse::<SocketAddr>().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(450)));
    let _ = stream.write_all(
        b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:19090\r\nConnection: keep-alive\r\n\r\n",
    );
    let mut buf = [0u8; 2048];
    let mut filled = 0usize;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                filled += n;
                let partial = String::from_utf8_lossy(&buf[..filled]);
                if let Some(body_idx) = partial.find("\r\n\r\n") {
                    let body_part = &partial[body_idx + 4..];
                    if body_part.contains("\"standby\":true")
                        || body_part.contains("\"standby\":false")
                        || body_part.contains("\"config_path\"")
                    {
                        break;
                    }
                }
            }
        }
    }
    set_std_stream_zero_linger(&stream);
    if filled == 0 {
        return None;
    }
    let head = String::from_utf8_lossy(&buf[..filled]);
    if !head.contains("200 OK") {
        return None;
    }
    let service_mode = head.contains("\"service_mode\":true");
    let standby = head.contains("\"standby\":true");
    Some((service_mode, standby))
}

fn daemon_post_simple(path: &str, json_body: &str, read_timeout_ms: u64) {
    let Ok(addr) = DAEMON_ADDR.parse::<SocketAddr>() else {
        return;
    };
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(read_timeout_ms)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            path,
            DAEMON_ADDR,
            json_body.len(),
            json_body
        );
        let _ = stream.write_all(req.as_bytes());
        let mut discard = [0u8; 256];
        let _ = stream.read(&mut discard);
        set_std_stream_zero_linger(&stream);
    }
}

fn shutdown_daemon_once() {
    if UPDATE_HANDOFF_EXITING.load(Ordering::SeqCst) {
        return;
    }
    if !DAEMON_SHUTDOWN_SENT.swap(true, Ordering::SeqCst) {
        let is_service_mode = daemon_get_status_flags_sync()
            .map(|(svc, _)| svc)
            .unwrap_or(false);
        if is_service_mode {
            // Keep LaunchDaemon alive in lightweight root standby while immediately restoring
            // System Proxy, TUN routes, DNS, and IPv6!
            daemon_post_simple("/api/service/standby", "{}", 2500);
        } else {
            daemon_post_simple("/api/shutdown", "{}", 600);
        }
    }
}

pub(crate) async fn shutdown_daemon_and_wait() {
    DAEMON_SHUTDOWN_SENT.store(true, Ordering::SeqCst);
    let mixed_port = AppConfig::load_from_path(&AppConfig::default_config_path())
        .map(|c| c.inbound.mixed_port)
        .unwrap_or(7890);
    let mixed_addr = SocketAddr::from(([127, 0, 0, 1], mixed_port));

    daemon_post_simple("/api/shutdown", "{}", 600);
    for _ in 0..60 {
        let api_down = !daemon_is_alive();
        let mixed_down =
            TcpStream::connect_timeout(&mixed_addr, Duration::from_millis(80)).is_err();
        if api_down && mixed_down {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tauri::command]
async fn get_system_service_status() -> service::SystemServiceStatus {
    service::get_system_service_status_impl().await
}

#[tauri::command]
async fn set_launch_at_login(enabled: bool) -> Result<service::SystemServiceStatus, String> {
    service::set_launch_at_login_impl(enabled).await
}

#[tauri::command]
async fn install_tun_service() -> Result<service::SystemServiceStatus, String> {
    service::install_tun_service_impl().await
}

#[tauri::command]
async fn uninstall_tun_service() -> Result<service::SystemServiceStatus, String> {
    service::uninstall_tun_service_impl().await
}

#[tauri::command]
async fn check_app_update() -> Result<updater::UpdateCheckInfo, String> {
    updater::check_for_update_impl()
        .await
        .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
async fn download_and_install_update(app: tauri::AppHandle) -> Result<(), String> {
    updater::download_and_install_update_impl(app)
        .await
        .map_err(|e| format!("{:#}", e))
}

fn resolve_daemon_binary() -> Result<PathBuf, String> {
    let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if let Some(dir) = cur_exe.parent() {
        let sibling = dir.join(DAEMON_BIN_NAME);
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    // Check workspace target directories during `tauri dev` only so release binaries
    // never embed the local machine's `CARGO_MANIFEST_DIR` filesystem path.
    #[cfg(debug_assertions)]
    {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(workspace_root) = manifest_dir.parent().and_then(|p| p.parent()) {
            for profile in ["debug", "release"] {
                let candidate = workspace_root
                    .join("target")
                    .join(profile)
                    .join(DAEMON_BIN_NAME);
                if candidate.exists() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(format!(
        "未找到 {} 可执行文件，请先编译工作区",
        DAEMON_BIN_NAME
    ))
}

fn daemon_log_path() -> PathBuf {
    AppConfig::default_config_path()
        .parent()
        .map(|p| p.join("daemon.log"))
        .unwrap_or_else(|| std::env::temp_dir().join("prometheus-daemon.log"))
}

fn open_daemon_log_stdio() -> (Stdio, Stdio) {
    let log_path = daemon_log_path();
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let truncate = fs::metadata(&log_path)
        .map(|m| m.len() > 512 * 1024)
        .unwrap_or(false);
    let mut file_res = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(!truncate)
        .open(&log_path);
    if file_res.is_err() {
        let _ = fs::remove_file(&log_path);
        file_res = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path);
    }
    match file_res {
        Ok(f1) => match f1.try_clone() {
            Ok(f2) => (Stdio::from(f1), Stdio::from(f2)),
            Err(_) => (Stdio::from(f1), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

fn read_last_daemon_error() -> Option<String> {
    let raw = fs::read_to_string(daemon_log_path()).ok()?;
    raw.lines()
        .rev()
        .map(str::trim)
        .find(|l| {
            !l.is_empty()
                && (l.contains("ERROR")
                    || l.contains("Error:")
                    || l.contains("失败")
                    || l.contains("Address already in use")
                    || l.contains("panicked"))
        })
        .map(|l| {
            let chars: Vec<char> = l.chars().collect();
            if chars.len() > 160 {
                format!("{}…", chars[..160].iter().collect::<String>())
            } else {
                l.to_string()
            }
        })
}

async fn activate_if_standby_async() {
    if let Ok(resp) = send_daemon_http_once("GET", "/api/status", None).await {
        if resp.status == 200 && resp.body.contains("\"standby\":true") {
            let _ = send_daemon_http_once("POST", "/api/service/activate", Some("{}")).await;
        }
    }
}

#[tauri::command]
async fn ensure_daemon_running() -> Result<String, String> {
    ensure_daemon_running_impl().await
}

pub(crate) async fn ensure_daemon_running_impl() -> Result<String, String> {
    if UPDATE_HANDOFF_EXITING.load(Ordering::SeqCst) {
        return Ok(format!("http://{}", DAEMON_ADDR));
    }
    if daemon_is_alive() {
        activate_if_standby_async().await;
        DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
        return Ok(format!("http://{}", DAEMON_ADDR));
    }
    if DAEMON_TRANSITION_IN_PROGRESS.load(Ordering::SeqCst) {
        return Err("正在切换守护进程状态，请稍候...".to_string());
    }

    let _guard = DAEMON_SPAWN_LOCK.lock().await;
    if daemon_is_alive() {
        activate_if_standby_async().await;
        DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
        return Ok(format!("http://{}", DAEMON_ADDR));
    }
    if DAEMON_TRANSITION_IN_PROGRESS.load(Ordering::SeqCst) {
        return Err("正在切换守护进程状态，请稍候...".to_string());
    }

    // If macOS LaunchDaemon is installed, give launchd a brief window (e.g. right after login
    // or self-update respawn) to bring the root daemon up before falling back to an unprivileged spawn.
    if service::launch_daemon_plist_exists() {
        for _ in 0..16 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if DAEMON_TRANSITION_IN_PROGRESS.load(Ordering::SeqCst) {
                return Err("正在切换守护进程状态，请稍候...".to_string());
            }
            if daemon_is_alive() {
                activate_if_standby_async().await;
                DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
                return Ok(format!("http://{}", DAEMON_ADDR));
            }
        }
    }

    let bin = resolve_daemon_binary()?;
    let cfg_path = AppConfig::default_config_path();
    let mixed_port = AppConfig::load_from_path(&cfg_path)
        .map(|c| c.inbound.mixed_port)
        .unwrap_or(7890);
    let mixed_addr = SocketAddr::from(([127, 0, 0, 1], mixed_port));

    // If a previous daemon (e.g. root TUN daemon during self-update relaunch) is still finishing
    // releasing `:7890`, wait up to 2.5s before spawning so we don't immediately hit EADDRINUSE.
    for _ in 0..10 {
        if daemon_is_alive() {
            DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
            return Ok(format!("http://{}", DAEMON_ADDR));
        }
        if TcpStream::connect_timeout(&mixed_addr, Duration::from_millis(60)).is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Retry up to 6 attempts (~6s total window) with persistent stderr logging
    for attempt in 0..6 {
        if DAEMON_TRANSITION_IN_PROGRESS.load(Ordering::SeqCst) {
            return Err("正在切换守护进程状态，请稍候...".to_string());
        }
        let (out_io, err_io) = open_daemon_log_stdio();
        let mut child = Command::new(&bin)
            .arg("--config")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(out_io)
            .stderr(err_io)
            .spawn()
            .map_err(|e| format!("启动守护进程失败: {}", e))?;

        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if daemon_is_alive() {
                DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
                return Ok(format!("http://{}", DAEMON_ADDR));
            }
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
        }
        if attempt < 5 {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
    }

    if let Some(detail) = read_last_daemon_error() {
        Err(format!("守护进程启动失败: {}", detail))
    } else {
        Err("守护进程启动超时，请检查端口 19090 / 7890 是否被其他程序占用".to_string())
    }
}

pub(crate) async fn send_daemon_http_once(
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<DaemonHttpResponse, std::io::Error> {
    let addr: SocketAddr = DAEMON_ADDR.parse().unwrap();
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "连接守护进程超时"))??;
    let _ = stream.set_nodelay(true);

    let payload = body.unwrap_or("");
    let norm_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    };
    let req = if payload.is_empty() && matches!(method, "GET" | "HEAD") {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n",
            method, norm_path, DAEMON_ADDR
        )
    } else {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            method,
            norm_path,
            DAEMON_ADDR,
            payload.len(),
            payload
        )
    };

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(
        Duration::from_secs(60),
        reader.read_line(&mut status_line),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "等待守护进程响应超时"))??;
    if n == 0 {
        set_tokio_stream_zero_linger(reader.get_ref());
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "守护进程连接提前关闭",
        ));
    }

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);

    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let hn = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "读取响应头超时"))??;
        if hn == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }

    let mut raw_body = Vec::with_capacity(content_length.unwrap_or(1024));
    if let Some(exact_len) = content_length {
        raw_body.resize(exact_len, 0);
        tokio::time::timeout(Duration::from_secs(60), reader.read_exact(&mut raw_body))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "读取响应体超时"))??;
    } else {
        tokio::time::timeout(Duration::from_secs(60), reader.read_to_end(&mut raw_body))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "读取响应体超时"))??;
    }

    // Apply `SO_LINGER(0)` before dropping client socket so `:19090` never accumulates `TIME_WAIT` PCBs!
    set_tokio_stream_zero_linger(reader.get_ref());

    Ok(DaemonHttpResponse {
        status,
        body: String::from_utf8_lossy(&raw_body).into_owned(),
    })
}

/// Native Rust IPC control-plane bridge (`UI -> Tauri IPC -> 127.0.0.1:19090`).
/// Completely bypasses `WKWebView` `fetch` (`TypeError: Load failed`, System Proxy / TUN transitions),
/// and automatically launches/heals `prometheus-daemon` if it is not yet running!
#[tauri::command]
async fn daemon_request(
    method: String,
    path: String,
    body: Option<String>,
) -> Result<DaemonHttpResponse, String> {
    let upper_method = method.trim().to_ascii_uppercase();
    match send_daemon_http_once(&upper_method, &path, body.as_deref()).await {
        Ok(resp) => Ok(resp),
        Err(first_err) => {
            if path == "/api/shutdown" || DAEMON_TRANSITION_IN_PROGRESS.load(Ordering::SeqCst) {
                return Err(format!("引擎正在重启或切换中: {}", first_err));
            }
            ensure_daemon_running().await?;
            send_daemon_http_once(&upper_method, &path, body.as_deref())
                .await
                .map_err(|e| format!("无法连接本地路由引擎: {}", e))
        }
    }
}

/// Elevates `prometheus-daemon` via native macOS Administrator authorization prompt so `utun` can be created.
#[tauri::command]
async fn elevate_daemon_for_tun() -> Result<(), String> {
    let bin = resolve_daemon_binary()?;
    let cfg_path = AppConfig::default_config_path();
    let log_path = daemon_log_path();

    let transition_guard = DaemonTransitionGuard::acquire();

    // Stop unprivileged daemon cleanly first so BOTH port 19090 & 7890 are completely released
    shutdown_daemon_and_wait().await;

    let shell_cmd = format!(
        "'{}' --config '{}' --enable-tun >>'{}' 2>&1 &",
        bin.display().to_string().replace('\'', "'\\''"),
        cfg_path.display().to_string().replace('\'', "'\\''"),
        log_path.display().to_string().replace('\'', "'\\''")
    );
    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );

    let status = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&apple_script)
        .status();

    let status = match status {
        Ok(s) => s,
        Err(e) => {
            drop(transition_guard);
            let _ = ensure_daemon_running().await;
            return Err(format!("调用 macOS 提权授权框失败: {}", e));
        }
    };

    if !status.success() {
        drop(transition_guard);
        let _ = ensure_daemon_running().await;
        return Err("已取消管理员授权，TUN 模式未开启".to_string());
    }

    for _ in 0..45 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if daemon_is_alive() {
            DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
            return Ok(());
        }
    }

    drop(transition_guard);
    if let Some(detail) = read_last_daemon_error() {
        Err(format!("特权守护进程启动失败: {}", detail))
    } else {
        Err(format!(
            "特权守护进程启动超时，请检查 {}",
            log_path.display()
        ))
    }
}

#[tauri::command]
fn set_window_theme(app: tauri::AppHandle, window: tauri::WebviewWindow, mode: String) -> Result<String, String> {
    let target_theme = match mode.as_str() {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        _ => None,
    };

    let _ = window.set_theme(target_theme);
    if let Some(tray_win) = app.get_webview_window("tray") {
        let _ = tray_win.set_theme(target_theme);
    }

    let resolved = match mode.as_str() {
        "light" => "light",
        "dark" => "dark",
        _ => match window.theme() {
            Ok(tauri::Theme::Light) => "light",
            _ => "dark",
        },
    };

    if window.label() == "main" {
        let bg = if resolved == "light" {
            tauri::window::Color(250, 249, 245, 255) // Claude Warm Ivory #FAF9F5
        } else {
            tauri::window::Color(25, 25, 24, 255) // Claude Warm Charcoal #191918
        };
        let _ = window.set_background_color(Some(bg));
    }

    let _ = app.emit("prometheus-theme-sync", serde_json::json!({
        "mode": mode,
        "resolved": resolved,
    }));

    Ok(resolved.to_string())
}

#[tauri::command]
fn open_main_window(
    app: tauri::AppHandle,
    tab: Option<String>,
    open_settings: Option<bool>,
    peer_kind: Option<String>,
    peer_id: Option<String>,
    sub_tab: Option<String>,
) -> Result<(), String> {
    if let Some(tray_win) = app.get_webview_window("tray") {
        let _ = tray_win.hide();
    }
    if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.unminimize();
        let _ = main_win.show();
        let _ = main_win.set_focus();
        let payload = MainNavigatePayload {
            tab,
            open_settings,
            peer_kind,
            peer_id,
            sub_tab,
        };
        let _ = main_win.emit("prometheus-navigate", payload);
    }
    Ok(())
}

#[tauri::command]
fn hide_tray_window(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(tray_win) = app.get_webview_window("tray") {
        let _ = tray_win.hide();
    }
    Ok(())
}

#[tauri::command]
async fn get_process_icons(
    app: tauri::AppHandle,
    paths: Vec<String>,
) -> std::collections::HashMap<String, Option<String>> {
    icons::resolve_process_icons_batch(&app, paths).await
}

#[tauri::command]
fn quit_app(app: tauri::AppHandle) {
    shutdown_daemon_once();
    app.exit(0);
}

fn position_and_show_tray(app: &tauri::AppHandle, rect: Rect) {
    let Some(tray_win) = app.get_webview_window("tray") else {
        return;
    };

    // Determine monitor scale & work bounds containing the clicked tray icon
    let mut scale = tray_win.scale_factor().unwrap_or(2.0);
    let mut mon_left = 0.0_f64;
    let mut mon_right = 1440.0_f64;

    if let Ok(monitors) = tray_win.available_monitors() {
        for m in &monitors {
            let ms = m.scale_factor();
            let mp = m.position().to_logical::<f64>(ms);
            let msz = m.size().to_logical::<f64>(ms);
            let ip = rect.position.to_logical::<f64>(ms);
            if ip.x >= mp.x - 20.0 && ip.x <= mp.x + msz.width + 20.0 {
                scale = ms;
                mon_left = mp.x;
                mon_right = mp.x + msz.width;
                break;
            }
        }
    } else if let Ok(Some(m)) = tray_win.current_monitor() {
        scale = m.scale_factor();
        let mp = m.position().to_logical::<f64>(scale);
        let msz = m.size().to_logical::<f64>(scale);
        mon_left = mp.x;
        mon_right = mp.x + msz.width;
    }

    let icon_pos = rect.position.to_logical::<f64>(scale);
    let icon_size = rect.size.to_logical::<f64>(scale);

    let ideal_x = icon_pos.x + (icon_size.width / 2.0) - (TRAY_WIDTH / 2.0);
    let clamped_x = ideal_x
        .min(mon_right - TRAY_WIDTH - 10.0)
        .max(mon_left + 10.0);
    let y = icon_pos.y + icon_size.height + 6.0;

    let _ = tray_win.set_position(LogicalPosition::new(clamped_x, y));
    let _ = tray_win.show();
    let _ = tray_win.set_focus();
    let _ = tray_win.emit("prometheus-tray-opened", ());
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(TrayPopoverState {
            last_blur_hide: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            ensure_daemon_running,
            daemon_request,
            elevate_daemon_for_tun,
            get_system_service_status,
            set_launch_at_login,
            install_tun_service,
            uninstall_tun_service,
            check_app_update,
            download_and_install_update,
            set_window_theme,
            open_main_window,
            hide_tray_window,
            get_process_icons,
            quit_app
        ])
        .setup(|app| {
            let is_autostart = std::env::args().any(|a| a == "--autostart");
            if !is_autostart {
                if let Some(main_win) = app.get_webview_window("main") {
                    let _ = main_win.show();
                    let _ = main_win.set_focus();
                }
            }

            // Spawn unprivileged daemon (or activate installed LaunchDaemon) automatically on app launch
            tauri::async_runtime::spawn(async {
                let _ = ensure_daemon_running_impl().await;
            });

            // Pre-warm borderless transparent macOS Menu Bar Popover Window (`/?view=tray`)
            let _tray_win = WebviewWindowBuilder::new(
                app,
                "tray",
                WebviewUrl::App("index.html?view=tray".into()),
            )
            .title("Prometheus")
            .inner_size(TRAY_WIDTH, TRAY_HEIGHT)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .shadow(true)
            .always_on_top(true)
            .visible_on_all_workspaces(true)
            .skip_taskbar(true)
            .visible(false)
            .build()?;

            // Build macOS Menu Bar Tray Icon (click toggles custom Claude/CC-Switch popover)
            let mut tray_builder = TrayIconBuilder::new()
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left | MouseButton::Right,
                        button_state: MouseButtonState::Up,
                        rect,
                        ..
                    } = event
                    {
                        let app_handle = tray.app_handle();
                        let Some(tray_win) = app_handle.get_webview_window("tray") else {
                            return;
                        };
                        if tray_win.is_visible().unwrap_or(false) {
                            let _ = tray_win.hide();
                            return;
                        }
                        // Prevent immediate reopen when the click on the tray icon itself caused Focused(false)
                        if let Some(st) = app_handle.try_state::<TrayPopoverState>() {
                            if let Ok(guard) = st.last_blur_hide.lock() {
                                if let Some(ts) = *guard {
                                    if ts.elapsed() < Duration::from_millis(260) {
                                        return;
                                    }
                                }
                            }
                        }
                        position_and_show_tray(app_handle, rect);
                    }
                });

            #[cfg(target_os = "macos")]
            {
                if let Ok(tray_img) =
                    tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))
                {
                    tray_builder = tray_builder.icon(tray_img).icon_as_template(true);
                } else if let Some(icon) = app.default_window_icon().cloned() {
                    tray_builder = tray_builder.icon(icon);
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                if let Some(icon) = app.default_window_icon().cloned() {
                    tray_builder = tray_builder.icon(icon);
                }
            }
            let _tray = tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                if window.label() == "main" {
                    // Keep running in macOS Menu Bar when closing main window
                    let _ = window.hide();
                    api.prevent_close();
                }
            }
            WindowEvent::Focused(false) => {
                if window.label() == "tray" && window.is_visible().unwrap_or(false) {
                    if let Some(st) = window.app_handle().try_state::<TrayPopoverState>() {
                        if let Ok(mut guard) = st.last_blur_hide.lock() {
                            *guard = Some(Instant::now());
                        }
                    }
                    let _ = window.hide();
                }
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("构建 Prometheus Tauri 应用失败")
        .run(|app_handle, event| match event {
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => {
                // Restore main window when clicking the macOS Dock icon after closing to tray
                if let Some(main_win) = app_handle.get_webview_window("main") {
                    let _ = main_win.unminimize();
                    let _ = main_win.show();
                    let _ = main_win.set_focus();
                }
            }
            RunEvent::Exit => {
                // Ensure Cmd+Q / Dock -> Quit / OS termination cleanly shuts down `prometheus-daemon`
                // and restores system proxy / TUN settings.
                let _ = app_handle;
                shutdown_daemon_once();
            }
            _ => {}
        });
}
