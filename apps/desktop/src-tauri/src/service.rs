//! macOS LaunchAgent (Login Autostart) & LaunchDaemon (Passwordless Root TUN Service) manager.

use core_config::AppConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub const LAUNCH_AGENT_LABEL: &str = "com.prometheus.router";
pub const LAUNCH_DAEMON_LABEL: &str = "com.prometheus.daemon";
pub const LAUNCH_DAEMON_PLIST_PATH: &str = "/Library/LaunchDaemons/com.prometheus.daemon.plist";
pub const SERVICE_LOG_DIR: &str = "/Library/Logs/Prometheus";
pub const SERVICE_LOG_PATH: &str = "/Library/Logs/Prometheus/daemon.log";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemServiceStatus {
    pub supported: bool,
    pub launch_at_login: bool,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_needs_repair: bool,
    pub app_path: String,
    pub can_install: bool,
    pub block_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedAppPaths {
    pub app_bundle: PathBuf,
    pub app_exec: PathBuf,
    pub daemon_bin: PathBuf,
}

#[derive(Debug, Deserialize)]
struct LiveDaemonProbe {
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    is_root: bool,
    #[serde(default)]
    service_mode: bool,
    #[serde(default)]
    tun_enabled: bool,
}

pub(crate) fn launch_agent_plist_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", LAUNCH_AGENT_LABEL)),
    )
}

pub(crate) fn launch_daemon_plist_exists() -> bool {
    cfg!(target_os = "macos") && Path::new(LAUNCH_DAEMON_PLIST_PATH).exists()
}

pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

pub fn render_launch_agent_plist(app_exec: &Path) -> String {
    let exec_xml = xml_escape(&app_exec.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exec}</string>
        <string>--autostart</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>AbandonProcessGroup</key>
    <true/>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#,
        label = LAUNCH_AGENT_LABEL,
        exec = exec_xml
    )
}

pub fn render_launch_daemon_plist(daemon_bin: &Path, config_path: &Path) -> String {
    let bin_xml = xml_escape(&daemon_bin.to_string_lossy());
    let cfg_xml = xml_escape(&config_path.to_string_lossy());
    let log_xml = xml_escape(SERVICE_LOG_PATH);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--config</string>
        <string>{cfg}</string>
        <string>--service-mode</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>2</integer>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>ProcessType</key>
    <string>Background</string>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
</dict>
</plist>
"#,
        label = LAUNCH_DAEMON_LABEL,
        bin = bin_xml,
        cfg = cfg_xml,
        log = log_xml,
    )
}

/// Extracts the first `<string>...</string>` value inside `<key>ProgramArguments</key><array>...</array>`.
pub fn parse_plist_program_first_arg(xml: &str) -> Option<String> {
    let key_idx = xml.find("<key>ProgramArguments</key>")?;
    let after_key = &xml[key_idx..];
    let arr_idx = after_key.find("<array>")?;
    let after_arr = &after_key[arr_idx + "<array>".len()..];
    let str_start = after_arr.find("<string>")?;
    let after_open = &after_arr[str_start + "<string>".len()..];
    let str_end = after_open.find("</string>")?;
    let raw = &after_open[..str_end];
    Some(
        raw.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'"),
    )
}

pub(crate) fn validate_app_bundle_path(exe_path: &Path) -> Result<(PathBuf, PathBuf), String> {
    for anc in exe_path.ancestors() {
        if let Some(ext) = anc.extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case("app") {
                let s = anc.to_string_lossy();
                if s.starts_with("/Volumes/") {
                    return Err(
                        "请先将 Prometheus.app 拖入「应用程序 (/Applications)」目录后再启用开机自启或后台服务"
                            .to_string(),
                    );
                }
                if s.contains("/AppTranslocation/") {
                    return Err(
                        "检测到临时沙盒路径，请先将 Prometheus.app 移至「应用程序 (/Applications)」目录后重新打开"
                            .to_string(),
                    );
                }
                if s.contains("/target/debug/") {
                    return Err(
                        "开发调试版本暂不支持安装系统级自启或后台服务，请使用正式打包的 Prometheus.app"
                            .to_string(),
                    );
                }
                return Ok((anc.to_path_buf(), exe_path.to_path_buf()));
            }
        }
    }
    Err("当前为非 .app 打包运行环境，请使用正式安装的 /Applications/Prometheus.app".to_string())
}

pub(crate) fn resolve_installed_app_paths() -> Result<ResolvedAppPaths, String> {
    if !cfg!(target_os = "macos") {
        return Err("开机自启与免密 TUN 服务目前仅支持 macOS".to_string());
    }
    let cur_exe = std::env::current_exe().map_err(|e| format!("无法获取当前应用路径: {}", e))?;
    let (app_bundle, app_exec) = validate_app_bundle_path(&cur_exe)?;
    let daemon_bin = app_exec
        .parent()
        .map(|d| d.join("prometheus-daemon"))
        .ok_or_else(|| "无法定位内置 prometheus-daemon 路径".to_string())?;
    if !daemon_bin.is_file() {
        return Err(format!(
            "应用包内缺少守护进程二进制: {}",
            daemon_bin.display()
        ));
    }
    Ok(ResolvedAppPaths {
        app_bundle,
        app_exec,
        daemon_bin,
    })
}

async fn probe_live_daemon() -> Option<LiveDaemonProbe> {
    let resp = crate::send_daemon_http_once("GET", "/api/status", None)
        .await
        .ok()?;
    if resp.status != 200 {
        return None;
    }
    serde_json::from_str::<LiveDaemonProbe>(&resp.body).ok()
}

/// Idempotently upgrades an existing `~/Library/LaunchAgents/com.prometheus.router.plist`
/// generated by older releases to include `AbandonProcessGroup = true` so `launchd` never
/// kills detached post-update relaunchers when the desktop app exits.
pub(crate) fn repair_launch_agent_plist_if_needed() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let Some(plist_path) = launch_agent_plist_path() else {
        return;
    };
    let Ok(existing_xml) = fs::read_to_string(&plist_path) else {
        return;
    };
    if existing_xml.contains("<key>AbandonProcessGroup</key>") {
        return;
    }
    let exec_path = parse_plist_program_first_arg(&existing_xml)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("/Applications/Prometheus.app/Contents/MacOS/prometheus-desktop")
        });
    let updated_xml = render_launch_agent_plist(&exec_path);
    let tmp_path = plist_path.with_extension(format!("plist.tmp.{}", std::process::id()));
    if fs::write(&tmp_path, updated_xml.as_bytes()).is_ok() {
        let _ = fs::rename(&tmp_path, &plist_path);
    }
}

pub async fn get_system_service_status_impl() -> SystemServiceStatus {
    repair_launch_agent_plist_if_needed();
    let supported = cfg!(target_os = "macos");
    let resolved = resolve_installed_app_paths();
    let (can_install, app_path, expected_daemon, block_reason) = match resolved {
        Ok(paths) => (
            true,
            paths.app_bundle.display().to_string(),
            Some(paths.daemon_bin),
            None,
        ),
        Err(reason) => (
            false,
            crate::updater::resolve_install_target_app()
                .display()
                .to_string(),
            None,
            Some(reason),
        ),
    };

    let launch_at_login = supported
        && launch_agent_plist_path()
            .map(|p| p.is_file())
            .unwrap_or(false);

    let service_installed = launch_daemon_plist_exists();
    let live = probe_live_daemon().await;
    let service_running = live
        .as_ref()
        .map(|p| p.is_root && p.service_mode)
        .unwrap_or(false);

    let path_mismatch = if service_installed {
        if let (Some(ref exp), Ok(xml)) =
            (&expected_daemon, fs::read_to_string(LAUNCH_DAEMON_PLIST_PATH))
        {
            parse_plist_program_first_arg(&xml)
                .map(|actual| Path::new(&actual) != exp.as_path())
                .unwrap_or(true)
        } else {
            false
        }
    } else {
        false
    };

    let service_needs_repair = service_installed && (!service_running || path_mismatch);

    SystemServiceStatus {
        supported,
        launch_at_login,
        service_installed,
        service_running,
        service_needs_repair,
        app_path,
        can_install,
        block_reason,
    }
}

pub async fn set_launch_at_login_impl(enabled: bool) -> Result<SystemServiceStatus, String> {
    if !cfg!(target_os = "macos") {
        return Err("开机自启功能目前仅支持 macOS".to_string());
    }
    let plist_path =
        launch_agent_plist_path().ok_or_else(|| "无法定位用户主目录 LaunchAgents 路径".to_string())?;

    if enabled {
        let paths = resolve_installed_app_paths()?;
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建 LaunchAgents 目录失败: {}", e))?;
        }
        let xml = render_launch_agent_plist(&paths.app_exec);
        let tmp_path = plist_path.with_extension(format!("plist.tmp.{}", std::process::id()));
        fs::write(&tmp_path, xml.as_bytes())
            .map_err(|e| format!("写入开机自启配置失败: {}", e))?;
        fs::rename(&tmp_path, &plist_path)
            .map_err(|e| format!("保存开机自启配置失败: {}", e))?;

        // Clear any prior launchd disabled override without spawning a duplicate instance now
        #[cfg(unix)]
        {
            let uid = unsafe { libc::getuid() };
            let target = format!("gui/{}/{}", uid, LAUNCH_AGENT_LABEL);
            let _ = Command::new("/bin/launchctl")
                .args(["enable", &target])
                .output();
        }
    } else if plist_path.exists() {
        // Remove the plist without running `launchctl bootout` so we never terminate our own
        // live app if the current session was launched by LaunchAgent!
        fs::remove_file(&plist_path).map_err(|e| format!("移除开机自启配置失败: {}", e))?;
    }

    Ok(get_system_service_status_impl().await)
}

fn run_admin_shell_script(shell_cmd: &str) -> Result<(), String> {
    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&apple_script)
        .output()
        .map_err(|e| format!("调用 macOS 管理员授权窗口失败: {}", e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("User canceled") || stderr.contains("-128") {
            return Err("已取消管理员授权".to_string());
        }
        if stderr.is_empty() {
            return Err("管理员权限操作未完成".to_string());
        }
        return Err(format!("执行系统服务操作失败: {}", stderr));
    }
    Ok(())
}

/// Installs (or repairs) `/Library/LaunchDaemons/com.prometheus.daemon.plist` with a single
/// macOS administrator prompt so TUN mode & app restarts require zero password prompts thereafter.
pub async fn install_tun_service_impl() -> Result<SystemServiceStatus, String> {
    let paths = resolve_installed_app_paths()?;
    let cfg_path = AppConfig::default_config_path();

    let transition_guard = crate::DaemonTransitionGuard::acquire();

    // 1. Snapshot live authoritative config & TUN state before switching to LaunchDaemon
    let live_before = probe_live_daemon().await;
    let was_tun = live_before.as_ref().map(|p| p.tun_enabled).unwrap_or(false);
    let was_service_mode = live_before.as_ref().map(|p| p.service_mode).unwrap_or(false);
    let old_pid = live_before.as_ref().map(|p| p.pid).unwrap_or(0);
    if let Ok(cfg_resp) = crate::send_daemon_http_once("GET", "/api/config", None).await {
        if cfg_resp.status == 200 {
            if let Ok(live_cfg) = serde_json::from_str::<AppConfig>(&cfg_resp.body) {
                let _ = live_cfg.save_to_path(&cfg_path);
            }
        }
    }

    // 2. Gracefully release TUN/proxy/ports before installing LaunchDaemon:
    //    - If already managed by LaunchDaemon (`KeepAlive = true`), put it in standby first so
    //      `launchctl bootout` stops it cleanly without `KeepAlive` fighting `shutdown_daemon_and_wait`.
    //    - Otherwise stop the standalone daemon and wait until `:19090` & `:7890` are free.
    if was_service_mode {
        let _ = crate::send_daemon_http_once("POST", "/api/service/standby", Some("{}")).await;
    } else if live_before.is_some() {
        crate::shutdown_daemon_and_wait().await;
    }

    // 3. Stage plist file in `/tmp` and install atomically as `root:wheel 0644`
    let plist_xml = render_launch_daemon_plist(&paths.daemon_bin, &cfg_path);
    let staged_plist = std::env::temp_dir().join(format!(
        "com.prometheus.daemon.{}.plist",
        std::process::id()
    ));
    fs::write(&staged_plist, plist_xml.as_bytes())
        .map_err(|e| format!("生成 LaunchDaemon 临时配置失败: {}", e))?;

    let install_cmd = format!(
        "mkdir -p {log_dir} && chmod 755 {log_dir} && : > {log_path} && \
         install -o root -g wheel -m 644 {staged} {dest} && \
         /bin/launchctl bootout system/{label} 2>/dev/null || true; \
         sleep 0.4; \
         /bin/launchctl bootstrap system {dest} && \
         /bin/launchctl enable system/{label} && \
         /bin/launchctl kickstart -k system/{label}",
        log_dir = shell_single_quote(SERVICE_LOG_DIR),
        log_path = shell_single_quote(SERVICE_LOG_PATH),
        staged = shell_single_quote(&staged_plist.to_string_lossy()),
        dest = shell_single_quote(LAUNCH_DAEMON_PLIST_PATH),
        label = LAUNCH_DAEMON_LABEL,
    );

    let admin_res = run_admin_shell_script(&install_cmd);
    let _ = fs::remove_file(&staged_plist);

    if let Err(err) = admin_res {
        if was_service_mode {
            let activate_body = serde_json::json!({ "preserve_tun": was_tun }).to_string();
            let _ =
                crate::send_daemon_http_once("POST", "/api/service/activate", Some(&activate_body))
                    .await;
        }
        drop(transition_guard);
        let _ = crate::ensure_daemon_running_impl().await;
        return Err(err);
    }

    // 4. Wait for the newly bootstrapped launchd root daemon to listen on `127.0.0.1:19090`
    let mut ready = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(140)).await;
        if let Some(p) = probe_live_daemon().await {
            let is_new_proc = old_pid == 0 || (p.pid != 0 && p.pid != old_pid);
            if p.is_root && p.service_mode && is_new_proc {
                ready = true;
                break;
            }
        }
    }

    if !ready {
        drop(transition_guard);
        return Err(format!(
            "免密后台服务安装后启动超时，请检查日志 {}",
            SERVICE_LOG_PATH
        ));
    }

    // 5. Activate engine from LaunchDaemon standby (restoring Mixed + System Proxy + prior TUN state)
    let activate_body = serde_json::json!({ "preserve_tun": was_tun }).to_string();
    if let Err(e) =
        crate::send_daemon_http_once("POST", "/api/service/activate", Some(&activate_body)).await
    {
        drop(transition_guard);
        return Err(format!("免密服务已安装，但激活路由引擎失败: {}", e));
    }

    crate::DAEMON_SHUTDOWN_SENT.store(false, Ordering::SeqCst);
    drop(transition_guard);

    Ok(get_system_service_status_impl().await)
}

/// Uninstalls `/Library/LaunchDaemons/com.prometheus.daemon.plist`, cleanly restoring network
/// settings first and falling back to the standard unprivileged sidecar daemon.
pub async fn uninstall_tun_service_impl() -> Result<SystemServiceStatus, String> {
    if !cfg!(target_os = "macos") {
        return Err("免密 TUN 服务目前仅支持 macOS".to_string());
    }

    let cfg_path = AppConfig::default_config_path();
    let transition_guard = crate::DaemonTransitionGuard::acquire();

    let live_before = probe_live_daemon().await;
    let was_tun = live_before.as_ref().map(|p| p.tun_enabled).unwrap_or(false);
    if let Ok(cfg_resp) = crate::send_daemon_http_once("GET", "/api/config", None).await {
        if cfg_resp.status == 200 {
            if let Ok(live_cfg) = serde_json::from_str::<AppConfig>(&cfg_resp.body) {
                let _ = live_cfg.save_to_path(&cfg_path);
            }
        }
    }

    // Roll back TUN routes/DNS/IPv6 & System Proxy cleanly BEFORE launchctl sends SIGTERM
    if live_before
        .as_ref()
        .map(|p| p.service_mode)
        .unwrap_or(false)
    {
        let _ = crate::send_daemon_http_once("POST", "/api/service/standby", Some("{}")).await;
    }

    let uninstall_cmd = format!(
        "/bin/launchctl bootout system/{label} 2>/dev/null || true; \
         rm -f {dest}",
        label = LAUNCH_DAEMON_LABEL,
        dest = shell_single_quote(LAUNCH_DAEMON_PLIST_PATH),
    );

    if let Err(err) = run_admin_shell_script(&uninstall_cmd) {
        // User cancelled: bring the still-installed service daemon right back out of standby
        let activate_body = serde_json::json!({ "preserve_tun": was_tun }).to_string();
        let _ =
            crate::send_daemon_http_once("POST", "/api/service/activate", Some(&activate_body))
                .await;
        drop(transition_guard);
        return Err(err);
    }

    // Wait until launchd has completely terminated the privileged daemon & released ports
    let mixed_port = AppConfig::load_from_path(&cfg_path)
        .map(|c| c.inbound.mixed_port)
        .unwrap_or(7890);
    let mixed_addr = SocketAddr::from(([127, 0, 0, 1], mixed_port));
    for _ in 0..50 {
        let api_down = !crate::daemon_is_alive();
        let mixed_down =
            TcpStream::connect_timeout(&mixed_addr, Duration::from_millis(80)).is_err();
        if api_down && mixed_down {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    drop(transition_guard);
    let _ = crate::ensure_daemon_running_impl().await;

    Ok(get_system_service_status_impl().await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xml_escape_and_plist_roundtrip() {
        let daemon_bin = Path::new("/Applications/Prometheus.app/Contents/MacOS/prometheus-daemon");
        let cfg_path = Path::new("/Users/alice & bob/.config/prometheus/config.yaml");

        let daemon_xml = render_launch_daemon_plist(daemon_bin, cfg_path);
        assert!(daemon_xml.contains("<string>com.prometheus.daemon</string>"));
        assert!(daemon_xml.contains("<string>--service-mode</string>"));
        assert!(daemon_xml.contains("alice &amp; bob"));
        assert!(daemon_xml.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(daemon_xml.contains("<key>ThrottleInterval</key>\n    <integer>2</integer>"));
        assert!(daemon_xml.contains("<key>SoftResourceLimits</key>"));
        assert!(daemon_xml.contains("<key>NumberOfFiles</key>\n        <integer>65536</integer>"));
        assert_eq!(
            parse_plist_program_first_arg(&daemon_xml).as_deref(),
            Some("/Applications/Prometheus.app/Contents/MacOS/prometheus-daemon")
        );

        let app_exec = Path::new("/Applications/Prometheus.app/Contents/MacOS/prometheus-desktop");
        let agent_xml = render_launch_agent_plist(app_exec);
        assert!(agent_xml.contains("<string>com.prometheus.router</string>"));
        assert!(agent_xml.contains("<string>--autostart</string>"));
        assert!(agent_xml.contains("<key>KeepAlive</key>\n    <false/>"));
        assert!(agent_xml.contains("<key>AbandonProcessGroup</key>\n    <true/>"));
        assert_eq!(
            parse_plist_program_first_arg(&agent_xml).as_deref(),
            Some("/Applications/Prometheus.app/Contents/MacOS/prometheus-desktop")
        );
    }

    #[test]
    fn test_validate_app_bundle_path_guards() {
        let ok = validate_app_bundle_path(Path::new(
            "/Applications/Prometheus.app/Contents/MacOS/prometheus-desktop",
        ));
        assert!(ok.is_ok());
        let (bundle, exec) = ok.unwrap();
        assert_eq!(bundle, PathBuf::from("/Applications/Prometheus.app"));
        assert_eq!(
            exec,
            PathBuf::from("/Applications/Prometheus.app/Contents/MacOS/prometheus-desktop")
        );

        // Mounted DMG must be rejected
        assert!(validate_app_bundle_path(Path::new(
            "/Volumes/Prometheus/Prometheus.app/Contents/MacOS/prometheus-desktop"
        ))
        .is_err());

        // App Translocation sandbox must be rejected
        assert!(validate_app_bundle_path(Path::new(
            "/private/var/folders/xx/yy/T/AppTranslocation/1234/d/Prometheus.app/Contents/MacOS/prometheus-desktop"
        ))
        .is_err());

        // Dev debug binary must be rejected
        assert!(validate_app_bundle_path(Path::new(
            "/Users/dev/repo/target/debug/prometheus-desktop"
        ))
        .is_err());
    }

    #[test]
    fn test_shell_single_quote() {
        assert_eq!(shell_single_quote("/Applications/A'B.app"), "'/Applications/A'\\''B.app'");
    }
}
