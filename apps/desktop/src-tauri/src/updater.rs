use anyhow::{anyhow, bail, Context, Result};
use core_config::AppConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/susanaluis877-ship-it/prometheus/releases?per_page=15";
const MAX_REDIRECTS: usize = 6;
pub const UPDATE_PROGRESS_EVENT: &str = "updater://progress";

static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_name: String,
    pub release_notes: String,
    pub published_at: Option<String>,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: u64,
    pub sha256_url: Option<String>,
    pub can_auto_install: bool,
    pub install_target_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgressPayload {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    draft: bool,
    #[allow(dead_code)]
    prerelease: bool,
    published_at: Option<String>,
    html_url: String,
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
}

fn emit_progress(
    app: &AppHandle,
    stage: &str,
    downloaded_bytes: u64,
    total_bytes: u64,
    percent: f64,
    message: impl Into<String>,
) {
    let _ = app.emit(
        UPDATE_PROGRESS_EVENT,
        UpdateProgressPayload {
            stage: stage.to_string(),
            downloaded_bytes,
            total_bytes,
            percent,
            message: message.into(),
        },
    );
}

/// Resolves the target `.app` bundle path to overwrite during self-update.
/// If running inside `/Volumes/...` (read-only mounted DMG) or `cargo tauri dev`, defaults to `/Applications/Prometheus.app`.
pub fn resolve_install_target_app() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if let Some(ext) = ancestor.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("app") {
                    let s = ancestor.to_string_lossy();
                    if !s.starts_with("/Volumes/") && !s.contains("/target/debug/") {
                        return ancestor.to_path_buf();
                    }
                    break;
                }
            }
        }
    }
    PathBuf::from("/Applications/Prometheus.app")
}

fn build_tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow!("初始化 TLS 失败: {}", e))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn detect_local_mixed_proxy() -> Option<SocketAddr> {
    if !crate::daemon_is_alive() {
        return None;
    }
    let cfg_path = AppConfig::default_config_path();
    let cfg = AppConfig::load_from_path(&cfg_path).ok()?;
    if cfg.outbounds.is_empty() && cfg.subscriptions.is_empty() {
        return None;
    }
    let port = cfg.inbound.mixed_port;
    if port == 0 {
        return None;
    }
    Some(SocketAddr::from(([127, 0, 0, 1], port)))
}

async fn connect_via_local_proxy(proxy_addr: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let mut tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(proxy_addr))
        .await
        .context("连接本地代理端口超时")??;
    let _ = tcp.set_nodelay(true);
    let req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        host, port, host, port
    );
    tcp.write_all(req.as_bytes()).await?;
    tcp.flush().await?;

    let mut hdr = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while hdr.len() < 8192 {
        let n = tokio::time::timeout(Duration::from_secs(6), tcp.read(&mut b))
            .await
            .context("等待本地代理握手超时")??;
        if n == 0 {
            bail!("本地代理 CONNECT 提前关闭");
        }
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let first_line = String::from_utf8_lossy(&hdr)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    if !first_line.starts_with("HTTP/1.1 200") && !first_line.starts_with("HTTP/1.0 200") {
        bail!("本地代理 CONNECT 返回错误: {}", first_line);
    }
    Ok(tcp)
}

async fn open_https_or_http_stream(
    url: &Url,
    tls: &TlsConnector,
    proxy: Option<SocketAddr>,
) -> Result<Box<dyn AsyncReadWriteStream>> {
    let scheme = url.scheme().to_ascii_lowercase();
    let is_https = match scheme.as_str() {
        "https" => true,
        "http" => false,
        other => bail!("不支持的下载协议: {}", other),
    };
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL 缺少主机名"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(if is_https { 443 } else { 80 });

    let tcp = if let Some(p_addr) = proxy {
        match connect_via_local_proxy(p_addr, &host, port).await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::timeout(
                    Duration::from_secs(8),
                    TcpStream::connect((host.as_str(), port)),
                )
                .await
                .with_context(|| format!("直连 {}:{} 超时", host, port))??
            }
        }
    } else {
        tokio::time::timeout(
            Duration::from_secs(8),
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .with_context(|| format!("连接 {}:{} 超时", host, port))??
    };
    let _ = tcp.set_nodelay(true);

    if is_https {
        let sni = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("无效的 TLS SNI 主机名: {}", host))?;
        let tls_stream = tokio::time::timeout(Duration::from_secs(10), tls.connect(sni, tcp))
            .await
            .with_context(|| format!("TLS 握手超时: {}", host))??;
        Ok(Box::new(tls_stream))
    } else {
        Ok(Box::new(tcp))
    }
}

trait AsyncReadWriteStream: AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncReadWriteStream for T {}

struct HttpHeaders {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

async fn read_response_headers<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<HttpHeaders> {
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut status_line))
        .await
        .context("读取 HTTP 状态行超时")??;
    if n == 0 {
        bail!("服务器提前关闭了连接");
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("无效的 HTTP 状态行: {}", status_line.trim()))?;

    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;

    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line))
            .await
            .context("读取 HTTP 响应头超时")??;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "location" {
                location = Some(vt.to_string());
            } else if kl == "content-length" {
                content_length = vt.parse::<u64>().ok();
            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    Ok(HttpHeaders {
        status,
        location,
        content_length,
        chunked,
    })
}

async fn http_get_bytes(raw_url: &str, accept: &str) -> Result<Vec<u8>> {
    let proxy = detect_local_mixed_proxy();
    match http_get_bytes_inner(raw_url, accept, proxy).await {
        Ok(bytes) => Ok(bytes),
        Err(e) if proxy.is_some() => {
            // Shared proxy exit IPs sometimes hit GitHub API unauthenticated 403 rate limits;
            // retry once via direct socket before surfacing an error.
            http_get_bytes_inner(raw_url, accept, None)
                .await
                .or(Err(e))
        }
        Err(e) => Err(e),
    }
}

async fn http_get_bytes_inner(
    raw_url: &str,
    accept: &str,
    proxy: Option<SocketAddr>,
) -> Result<Vec<u8>> {
    let tls = build_tls_connector()?;
    let mut current = Url::parse(raw_url).context("无效的请求 URL")?;
    let initial_host = current.host_str().unwrap_or("").to_ascii_lowercase();

    for _ in 0..=MAX_REDIRECTS {
        let mut stream = open_https_or_http_stream(&current, &tls, proxy).await?;
        let host_hdr = match current.port() {
            Some(p) => format!("{}:{}", current.host_str().unwrap_or(""), p),
            None => current.host_str().unwrap_or("").to_string(),
        };
        let mut path_and_q = current.path().to_string();
        if path_and_q.is_empty() {
            path_and_q.push('/');
        }
        if let Some(q) = current.query() {
            path_and_q.push('?');
            path_and_q.push_str(q);
        }
        let cur_host = current.host_str().unwrap_or("").to_ascii_lowercase();
        let eff_accept = if cur_host == initial_host {
            accept
        } else {
            "*/*"
        };

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Prometheus-Desktop/{}\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path_and_q,
            host_hdr,
            env!("CARGO_PKG_VERSION"),
            eff_accept
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::with_capacity(32 * 1024, stream);
        let hdrs = read_response_headers(&mut reader).await?;

        if matches!(hdrs.status, 301 | 302 | 303 | 307 | 308) {
            let loc = hdrs
                .location
                .ok_or_else(|| anyhow!("HTTP {} 重定向缺少 Location 头", hdrs.status))?;
            current = current.join(&loc).context("解析重定向 URL 失败")?;
            continue;
        }

        if !(200..300).contains(&hdrs.status) {
            bail!("请求失败 (HTTP {})", hdrs.status);
        }

        let mut out = Vec::new();
        if hdrs.chunked {
            loop {
                let mut sz_line = String::new();
                reader.read_line(&mut sz_line).await?;
                let hex_part = sz_line
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let chunk_len = usize::from_str_radix(hex_part, 16)
                    .with_context(|| format!("无效的 chunk 长度: '{}'", hex_part))?;
                if chunk_len == 0 {
                    break;
                }
                let start_len = out.len();
                out.resize(start_len + chunk_len, 0);
                reader.read_exact(&mut out[start_len..]).await?;
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf).await;
            }
        } else if let Some(cl) = hdrs.content_length {
            out.resize(cl as usize, 0);
            reader.read_exact(&mut out).await?;
        } else {
            reader.read_to_end(&mut out).await?;
        }
        return Ok(out);
    }

    bail!("HTTP 重定向次数过多")
}

async fn http_download_to_file_with_sha256(
    raw_url: &str,
    dest_path: &Path,
    fallback_total: u64,
    app: &AppHandle,
) -> Result<String> {
    let tls = build_tls_connector()?;
    let proxy = detect_local_mixed_proxy();
    let mut current = Url::parse(raw_url).context("无效的下载 URL")?;

    for _ in 0..=MAX_REDIRECTS {
        let mut stream = open_https_or_http_stream(&current, &tls, proxy).await?;
        let host_hdr = match current.port() {
            Some(p) => format!("{}:{}", current.host_str().unwrap_or(""), p),
            None => current.host_str().unwrap_or("").to_string(),
        };
        let mut path_and_q = current.path().to_string();
        if path_and_q.is_empty() {
            path_and_q.push('/');
        }
        if let Some(q) = current.query() {
            path_and_q.push('?');
            path_and_q.push_str(q);
        }

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Prometheus-Desktop/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path_and_q,
            host_hdr,
            env!("CARGO_PKG_VERSION")
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::with_capacity(64 * 1024, stream);
        let hdrs = read_response_headers(&mut reader).await?;

        if matches!(hdrs.status, 301 | 302 | 303 | 307 | 308) {
            let loc = hdrs
                .location
                .ok_or_else(|| anyhow!("下载重定向缺少 Location 头"))?;
            current = current.join(&loc).context("解析下载重定向地址失败")?;
            continue;
        }

        if !(200..300).contains(&hdrs.status) {
            bail!("下载安装包失败 (HTTP {})", hdrs.status);
        }

        let total = hdrs.content_length.unwrap_or(fallback_total);
        let mut file = tokio::fs::File::create(dest_path)
            .await
            .with_context(|| format!("创建临时安装包文件失败: {}", dest_path.display()))?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_emit = Instant::now();

        emit_progress(app, "downloading", 0, total, 2.0, "已连接更新源，正在下载更新包...");

        if hdrs.chunked {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let mut sz_line = String::new();
                tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut sz_line))
                    .await
                    .context("下载读取分块头超时")??;
                let hex_part = sz_line.trim().split(';').next().unwrap_or("").trim();
                let mut rem = usize::from_str_radix(hex_part, 16)
                    .with_context(|| format!("无效的下载分块长度: '{}'", hex_part))?;
                if rem == 0 {
                    break;
                }
                while rem > 0 {
                    let to_read = buf.len().min(rem);
                    let n = tokio::time::timeout(
                        Duration::from_secs(20),
                        reader.read(&mut buf[..to_read]),
                    )
                    .await
                    .context("下载数据流读取超时")??;
                    if n == 0 {
                        bail!("下载过程中连接意外中断");
                    }
                    rem -= n;
                    hasher.update(&buf[..n]);
                    file.write_all(&buf[..n]).await?;
                    downloaded += n as u64;
                    if last_emit.elapsed() >= Duration::from_millis(80) {
                        let pct = calc_download_percent(downloaded, total);
                        emit_progress(
                            app,
                            "downloading",
                            downloaded,
                            total,
                            pct,
                            format!(
                                "正在下载更新包 {:.1} / {:.1} MiB ({:.0}%)",
                                downloaded as f64 / 1_048_576.0,
                                (total.max(downloaded)) as f64 / 1_048_576.0,
                                pct
                            ),
                        );
                        last_emit = Instant::now();
                    }
                }
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf).await;
            }
        } else {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if let Some(cl) = hdrs.content_length {
                    if downloaded >= cl {
                        break;
                    }
                }
                let n = tokio::time::timeout(Duration::from_secs(25), reader.read(&mut buf))
                    .await
                    .context("下载数据流读取超时")??;
                if n == 0 {
                    if let Some(cl) = hdrs.content_length {
                        if downloaded < cl {
                            bail!(
                                "下载未完成即中断 (已下载 {} / {} 字节)",
                                downloaded,
                                cl
                            );
                        }
                    }
                    break;
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n]).await?;
                downloaded += n as u64;
                if last_emit.elapsed() >= Duration::from_millis(80) {
                    let pct = calc_download_percent(downloaded, total);
                    emit_progress(
                        app,
                        "downloading",
                        downloaded,
                        total,
                        pct,
                        format!(
                            "正在下载更新包 {:.1} / {:.1} MiB ({:.0}%)",
                            downloaded as f64 / 1_048_576.0,
                            (total.max(downloaded)) as f64 / 1_048_576.0,
                            pct
                        ),
                    );
                    last_emit = Instant::now();
                }
            }
        }

        file.flush().await?;
        drop(file);
        let digest = hex::encode(hasher.finalize());
        return Ok(digest);
    }

    bail!("下载重定向次数过多")
}

fn calc_download_percent(downloaded: u64, total: u64) -> f64 {
    if total == 0 {
        50.0
    } else {
        ((downloaded as f64 / total as f64) * 88.0).clamp(2.0, 90.0)
    }
}

// ============================================================================
// SemVer 2.0 Parser & Comparator (`0.1.0-beta.2 < 0.1.0-beta.3 < 0.1.0-beta.10 < 0.1.0`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreToken>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreToken {
    Num(u64),
    Alpha(String),
}

impl Ord for PreToken {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreToken::Num(a), PreToken::Num(b)) => a.cmp(b),
            // Per SemVer 2.0 §11.4.1: numeric identifiers have lower precedence than non-numeric
            (PreToken::Num(_), PreToken::Alpha(_)) => Ordering::Less,
            (PreToken::Alpha(_), PreToken::Num(_)) => Ordering::Greater,
            (PreToken::Alpha(a), PreToken::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreToken {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ParsedSemver {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => {}
            non_eq => return non_eq,
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            // Stable release > pre-release for identical major.minor.patch
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => self.pre.cmp(&other.pre),
        }
    }
}

impl PartialOrd for ParsedSemver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw
        .trim()
        .trim_start_matches(|c| c == 'v' || c == 'V');
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core_part, pre_part) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut nums = core_part.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = nums.next().unwrap_or("0").parse::<u64>().ok()?;

    let mut pre = Vec::new();
    if let Some(p_str) = pre_part {
        for seg in p_str.split('.') {
            if seg.is_empty() {
                continue;
            }
            if let Ok(n) = seg.parse::<u64>() {
                pre.push(PreToken::Num(n));
            } else {
                pre.push(PreToken::Alpha(seg.to_ascii_lowercase()));
            }
        }
    }
    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn normalize_version_str(tag: &str) -> String {
    tag.trim()
        .trim_start_matches(|c| c == 'v' || c == 'V')
        .to_string()
}

fn select_macos_zip_asset(assets: &[GithubAsset]) -> Option<&GithubAsset> {
    let preferred_suffix = if cfg!(target_arch = "aarch64") {
        "-macos-arm64.app.zip"
    } else {
        "-macos-x64.app.zip"
    };
    assets
        .iter()
        .find(|a| a.name.ends_with(preferred_suffix))
        .or_else(|| assets.iter().find(|a| a.name.ends_with("-macos-universal.app.zip")))
        .or_else(|| assets.iter().find(|a| a.name.ends_with(".app.zip")))
}

fn parse_expected_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            let hash = cols[0].trim();
            let fname = cols[1].trim().trim_start_matches('*');
            if fname == asset_name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(hash.to_ascii_lowercase());
            }
        }
    }
    None
}

// ============================================================================
// Tauri Commands: Check & Install Update
// ============================================================================

pub async fn check_for_update_impl() -> Result<UpdateCheckInfo> {
    let cur_ver_str = env!("CARGO_PKG_VERSION").to_string();
    let cur_ver = parse_semver(&cur_ver_str)
        .ok_or_else(|| anyhow!("无法解析当前版本号: {}", cur_ver_str))?;

    let raw_json = http_get_bytes(GITHUB_RELEASES_API, "application/vnd.github+json")
        .await
        .context("查询 GitHub Releases 版本信息失败")?;
    let releases: Vec<GithubRelease> =
        serde_json::from_slice(&raw_json).context("解析 GitHub Releases JSON 失败")?;

    let mut best: Option<(ParsedSemver, GithubRelease)> = None;
    for rel in releases {
        if rel.draft {
            continue;
        }
        let Some(ver) = parse_semver(&rel.tag_name) else {
            continue;
        };
        if select_macos_zip_asset(&rel.assets).is_none() {
            continue;
        }
        if best.as_ref().map(|(b_ver, _)| &ver > b_ver).unwrap_or(true) {
            best = Some((ver, rel));
        }
    }

    let install_target = resolve_install_target_app();
    let install_target_str = install_target.display().to_string();

    let Some((latest_sem, latest_rel)) = best else {
        return Ok(UpdateCheckInfo {
            current_version: cur_ver_str.clone(),
            latest_version: cur_ver_str,
            has_update: false,
            release_name: String::new(),
            release_notes: String::new(),
            published_at: None,
            html_url: "https://github.com/susanaluis877-ship-it/prometheus/releases".to_string(),
            asset_name: None,
            asset_url: None,
            asset_size: 0,
            sha256_url: None,
            can_auto_install: cfg!(target_os = "macos"),
            install_target_path: install_target_str,
        });
    };

    let has_update = latest_sem > cur_ver;
    let latest_ver_str = normalize_version_str(&latest_rel.tag_name);
    let zip_asset = select_macos_zip_asset(&latest_rel.assets);
    let sha_asset = latest_rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"));

    Ok(UpdateCheckInfo {
        current_version: cur_ver_str,
        latest_version: latest_ver_str.clone(),
        has_update,
        release_name: latest_rel
            .name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Prometheus v{}", latest_ver_str)),
        release_notes: latest_rel.body.unwrap_or_default(),
        published_at: latest_rel.published_at,
        html_url: latest_rel.html_url,
        asset_name: zip_asset.map(|a| a.name.clone()),
        asset_url: zip_asset.map(|a| a.browser_download_url.clone()),
        asset_size: zip_asset.map(|a| a.size).unwrap_or(0),
        sha256_url: sha_asset.map(|a| a.browser_download_url.clone()),
        can_auto_install: cfg!(target_os = "macos") && zip_asset.is_some(),
        install_target_path: install_target_str,
    })
}

pub async fn download_and_install_update_impl(app: AppHandle) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("当前平台暂不支持应用内自动替换安装，请前往 GitHub Releases 下载");
    }
    if UPDATE_IN_PROGRESS.swap(true, AtomicOrdering::SeqCst) {
        bail!("已有更新任务正在进行中，请稍候");
    }

    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            UPDATE_IN_PROGRESS.store(false, AtomicOrdering::SeqCst);
        }
    }
    let _guard = ResetGuard;

    emit_progress(&app, "checking", 0, 0, 1.0, "正在核对最新版本信息...");
    let info = check_for_update_impl().await?;
    if !info.has_update {
        bail!("当前已是最新版本 (v{})", info.current_version);
    }
    let asset_url = info
        .asset_url
        .ok_or_else(|| anyhow!("该版本缺少可自动安装的 macOS .app.zip 产物"))?;
    let asset_name = info
        .asset_name
        .unwrap_or_else(|| "Prometheus.app.zip".to_string());

    let expected_sha256 = if let Some(ref sums_url) = info.sha256_url {
        if let Ok(raw_sums) = http_get_bytes(sums_url, "text/plain").await {
            let sums_txt = String::from_utf8_lossy(&raw_sums);
            parse_expected_sha256(&sums_txt, &asset_name)
        } else {
            None
        }
    } else {
        None
    };

    let work_dir = std::env::temp_dir().join(format!(
        "prometheus-self-update-{}-{}",
        std::process::id(),
        info.latest_version
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).context("创建更新临时目录失败")?;

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = TempCleanup(work_dir.clone());

    let zip_path = work_dir.join(&asset_name);
    let actual_sha256 =
        http_download_to_file_with_sha256(&asset_url, &zip_path, info.asset_size, &app).await?;

    emit_progress(
        &app,
        "verifying",
        info.asset_size,
        info.asset_size,
        92.0,
        "下载完成，正在校验 SHA256 完整性与 Bundle 签名...",
    );

    if let Some(ref exp) = expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(exp) {
            bail!(
                "安装包 SHA256 校验不匹配 (期望: {}..., 实际: {}...)，已中止安装",
                &exp[..12],
                &actual_sha256[..12]
            );
        }
    }

    let extract_dir = work_dir.join("extracted");
    fs::create_dir_all(&extract_dir)?;

    let ditto_status = Command::new("/usr/bin/ditto")
        .args([
            "-x",
            "-k",
            &zip_path.to_string_lossy(),
            &extract_dir.to_string_lossy(),
        ])
        .status()
        .context("调用 /usr/bin/ditto 解压更新包失败")?;
    if !ditto_status.success() {
        bail!("解压更新包失败 (ditto 退出码 {:?})", ditto_status.code());
    }

    let extracted_app = extract_dir.join("Prometheus.app");
    if !extracted_app.exists() {
        bail!("更新包结构异常：未找到 Prometheus.app");
    }

    // Strip any quarantine metadata & verify strict macOS Apple Silicon bundle signature
    let _ = Command::new("/usr/bin/xattr")
        .args(["-cr", &extracted_app.to_string_lossy()])
        .output();

    let verify_ok = Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            &extracted_app.to_string_lossy(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !verify_ok {
        let daemon_in_bundle = extracted_app.join("Contents/MacOS/prometheus-daemon");
        if daemon_in_bundle.exists() {
            let _ = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", &daemon_in_bundle.to_string_lossy()])
                .output();
        }
        let _ = Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "--deep",
                "--sign",
                "-",
                &extracted_app.to_string_lossy(),
            ])
            .output();
        let reverify = Command::new("/usr/bin/codesign")
            .args([
                "--verify",
                "--deep",
                "--strict",
                &extracted_app.to_string_lossy(),
            ])
            .output()
            .context("校验新版本代码签名失败")?;
        if !reverify.status.success() {
            bail!(
                "新版本 Bundle 签名校验未通过: {}",
                String::from_utf8_lossy(&reverify.stderr).trim()
            );
        }
    }

    let target_app = resolve_install_target_app();
    emit_progress(
        &app,
        "installing",
        info.asset_size,
        info.asset_size,
        96.0,
        format!("正在平滑切换守护进程并更新 {}...", target_app.display()),
    );

    // Block background auto-spawners while shutting down / handing off daemon & replacing `.app`
    let _transition_guard = crate::DaemonTransitionGuard::acquire();

    #[derive(Deserialize)]
    struct LiveDaemonStatusProbe {
        #[serde(default)]
        pid: u32,
        #[serde(default)]
        is_root: bool,
        #[serde(default)]
        service_mode: bool,
        #[serde(default)]
        standby: bool,
        #[serde(default)]
        tun_enabled: bool,
    }

    let mut live_probe: Option<LiveDaemonStatusProbe> = None;
    if let Ok(st_resp) = crate::send_daemon_http_once("GET", "/api/status", None).await {
        if st_resp.status == 200 {
            live_probe = serde_json::from_str::<LiveDaemonStatusProbe>(&st_resp.body).ok();
        }
    }

    // Snapshot & atomically flush the live daemon's authoritative `AppConfig` to disk (+ `.bak`)
    // BEFORE stopping/handing off the daemon, guaranteeing zero node/subscription loss!
    if let Ok(cfg_resp) = crate::send_daemon_http_once("GET", "/api/config", None).await {
        if cfg_resp.status == 200 {
            if let Ok(live_cfg) = serde_json::from_str::<AppConfig>(&cfg_resp.body) {
                let _ = live_cfg.save_to_path(&AppConfig::default_config_path());
            }
        }
    }

    // Notify WebViews to close `/ws/events` from the client side first
    let _ = app.emit("prometheus-daemon-closing", ());

    let was_root = live_probe.as_ref().map(|p| p.is_root).unwrap_or(false);
    let was_service_mode = live_probe.as_ref().map(|p| p.service_mode).unwrap_or(false);
    let was_tun = live_probe.as_ref().map(|p| p.tun_enabled).unwrap_or(false);
    let old_daemon_pid = live_probe.as_ref().map(|p| p.pid).unwrap_or(0);

    if was_root {
        // Privileged TUN / root seamless handoff:
        // 1. Atomically swap `.app` bundle on disk FIRST (macOS APFS allows replacing running bundle cleanly).
        replace_macos_app_bundle(&extracted_app, &target_app)?;

        // 2. Ask the running `root` daemon to shut down its old `utun`/ports and either:
        //    - let macOS LaunchDaemon (`KeepAlive = true`) respawn the new binary as `root`, or
        //    - directly spawn the new `prometheus-daemon` binary as `root` (with `--enable-tun` if TUN was active).
        //    Result: ZERO password prompt, ZERO cross-UID 30s `TIME_WAIT`, and TUN stays active!
        let new_daemon_bin = target_app.join("Contents/MacOS/prometheus-daemon");
        let handoff_payload = serde_json::json!({
            "target_daemon_bin": new_daemon_bin.to_string_lossy(),
            "preserve_tun": was_tun,
        })
        .to_string();

        let handoff_accepted = crate::send_daemon_http_once(
            "POST",
            "/api/handoff-update",
            Some(&handoff_payload),
        )
        .await
        .map(|r| r.status == 200)
        .unwrap_or(false);

        if handoff_accepted {
            // Wait up to ~8s for the newly handed-off / launchd-respawned `root` daemon (+ TUN) to come ready
            let mut activated_new = false;
            for _ in 0..65 {
                tokio::time::sleep(Duration::from_millis(120)).await;
                if let Ok(r) = crate::send_daemon_http_once("GET", "/api/status", None).await {
                    if r.status == 200 {
                        if let Ok(np) = serde_json::from_str::<LiveDaemonStatusProbe>(&r.body) {
                            let new_proc =
                                old_daemon_pid == 0 || (np.pid != 0 && np.pid != old_daemon_pid);
                            if new_proc {
                                if (np.standby || was_service_mode) && !activated_new {
                                    activated_new = true;
                                    let act_body =
                                        serde_json::json!({ "preserve_tun": was_tun }).to_string();
                                    let _ = crate::send_daemon_http_once(
                                        "POST",
                                        "/api/service/activate",
                                        Some(&act_body),
                                    )
                                    .await;
                                    continue;
                                }
                                if !np.standby && (!was_tun || np.tun_enabled) {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Fallback when upgrading from an older release that did not yet implement `/api/handoff-update`
            crate::shutdown_daemon_and_wait().await;
        }
    } else {
        // Standard unprivileged update path
        crate::shutdown_daemon_and_wait().await;
        replace_macos_app_bundle(&extracted_app, &target_app)?;
    }

    emit_progress(
        &app,
        "relaunching",
        info.asset_size,
        info.asset_size,
        100.0,
        format!("已更新至 v{}，正在自动重启...", info.latest_version),
    );

    // Self-heal older LaunchAgent plists lacking `AbandonProcessGroup = true` on disk
    crate::service::repair_launch_agent_plist_if_needed();

    // Spawn a relauncher OUTSIDE the parent LaunchAgent job so even when upgrading from an
    // older LaunchAgent loaded without `AbandonProcessGroup = true`, `launchd` exiting this
    // process group cannot SIGKILL the relauncher before `open` runs.
    let old_pid = std::process::id();
    spawn_detached_macos_relauncher(&target_app, old_pid);

    // Irreversibly prevent `RunEvent::Exit` (and any in-flight frontend `ensure_daemon_running` poll)
    // from putting the newly handed-off daemon into standby or shutting it down during relaunch!
    crate::UPDATE_HANDOFF_EXITING.store(true, AtomicOrdering::SeqCst);
    crate::DAEMON_SHUTDOWN_SENT.store(true, AtomicOrdering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    app.exit(0);
    Ok(())
}

/// Renders a one-shot transient LaunchAgent plist that runs in its own independent `gui/<uid>`
/// launchd job (`AbandonProcessGroup = true`, `RunAtLoad = true`, `KeepAlive = false`).
fn render_relaunch_job_plist(label: &str, relaunch_script: &str) -> String {
    let label_xml = crate::service::xml_escape(label);
    let script_xml = crate::service::xml_escape(relaunch_script);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>{script}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>AbandonProcessGroup</key>
    <true/>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
</dict>
</plist>
"#,
        label = label_xml,
        script = script_xml,
    )
}

fn spawn_detached_macos_relauncher(target_app: &Path, old_pid: u32) {
    let escaped_target = target_app.to_string_lossy().replace('\'', "'\\''");

    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::getuid() };
        let label = format!("com.prometheus.router.relaunch.{}", old_pid);
        let tmp_plist = PathBuf::from(format!("/tmp/{}.plist", label));
        let escaped_plist = tmp_plist.to_string_lossy().replace('\'', "'\\''");
        let job_script = format!(
            "for i in $(seq 1 60); do kill -0 {pid} 2>/dev/null || break; sleep 0.1; done; \
             sleep 0.3; \
             /usr/bin/open '{target}' || /usr/bin/open -n '{target}'; \
             rm -f '{plist}'; \
             /bin/launchctl bootout gui/{uid}/{label} >/dev/null 2>&1 || true",
            pid = old_pid,
            target = escaped_target,
            plist = escaped_plist,
            uid = uid,
            label = label,
        );
        let plist_xml = render_relaunch_job_plist(&label, &job_script);
        if fs::write(&tmp_plist, plist_xml.as_bytes()).is_ok() {
            let domain = format!("gui/{}", uid);
            let service_target = format!("{}/{}", domain, label);
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", &service_target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let boot_ok = Command::new("/bin/launchctl")
                .args(["bootstrap", &domain, &tmp_plist.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if boot_ok {
                return;
            }
            let _ = fs::remove_file(&tmp_plist);
        }
    }

    // Fallback when `launchctl bootstrap gui/<uid>` is unavailable (e.g. non-Aqua session)
    let fallback_script = format!(
        "for i in $(seq 1 60); do kill -0 {pid} 2>/dev/null || break; sleep 0.1; done; \
         sleep 0.3; \
         /usr/bin/open '{target}' || /usr/bin/open -n '{target}'",
        pid = old_pid,
        target = escaped_target
    );
    let _ = Command::new("/bin/sh")
        .args(["-c", &fallback_script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn replace_macos_app_bundle(staged_app: &Path, target_app: &Path) -> Result<()> {
    let parent = target_app
        .parent()
        .ok_or_else(|| anyhow!("无效的目标安装路径: {}", target_app.display()))?;
    let staging_dest = parent.join(".Prometheus.app.new");
    let backup_dest = parent.join(".Prometheus.app.bak");

    // Attempt direct user-level atomic swap in target directory first
    let direct_res = (|| -> Result<()> {
        let _ = fs::remove_dir_all(&staging_dest);
        let _ = fs::remove_dir_all(&backup_dest);

        let cp = Command::new("/usr/bin/ditto")
            .args([
                &staged_app.to_string_lossy() as &str,
                &staging_dest.to_string_lossy() as &str,
            ])
            .output()?;
        if !cp.status.success() {
            bail!(
                "{}",
                String::from_utf8_lossy(&cp.stderr).trim().to_string()
            );
        }

        if target_app.exists() {
            fs::rename(target_app, &backup_dest)?;
        }
        if let Err(e) = fs::rename(&staging_dest, target_app) {
            if backup_dest.exists() {
                let _ = fs::rename(&backup_dest, target_app);
            }
            return Err(e.into());
        }
        let _ = fs::remove_dir_all(&backup_dest);
        Ok(())
    })();

    if direct_res.is_ok() {
        return Ok(());
    }

    // Fallback: Target directory (e.g. root-owned `/Applications/Prometheus.app`) requires admin privileges
    let esc_staged = staged_app.to_string_lossy().replace('\'', "'\\''");
    let esc_target = target_app.to_string_lossy().replace('\'', "'\\''");
    let esc_new = staging_dest.to_string_lossy().replace('\'', "'\\''");
    let esc_bak = backup_dest.to_string_lossy().replace('\'', "'\\''");

    let shell_cmd = format!(
        "rm -rf '{new}' '{bak}' && /usr/bin/ditto '{src}' '{new}' && /usr/bin/xattr -cr '{new}' && if [ -e '{dst}' ]; then mv '{dst}' '{bak}'; fi && mv '{new}' '{dst}' && rm -rf '{bak}'",
        src = esc_staged,
        dst = esc_target,
        new = esc_new,
        bak = esc_bak
    );
    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );

    let status = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&apple_script)
        .status()
        .context("调用 macOS 管理员授权安装更新失败")?;
    if !status.success() {
        bail!("已取消管理员授权，未能写入应用程序目录");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_ordering_with_prereleases() {
        let b1 = parse_semver("v0.1.0-beta.1").unwrap();
        let b2 = parse_semver("0.1.0-beta.2").unwrap();
        let b3 = parse_semver("v0.1.0-beta.3").unwrap();
        let b10 = parse_semver("v0.1.0-beta.10").unwrap();
        let stable = parse_semver("v0.1.0").unwrap();
        let next_patch = parse_semver("v0.1.1-beta.1").unwrap();

        assert!(b1 < b2);
        assert!(b2 < b3);
        assert!(b3 < b10);
        assert!(b10 < stable);
        assert!(stable < next_patch);
    }

    #[test]
    fn test_parse_expected_sha256() {
        let sums = "\
bfcfb68acf711940f0e767d160756f804106f1851f9ed741a2d348e183348be9  Prometheus-v0.1.0-beta.2-macos-arm64.app.zip
471f673c125281bb1a9f55bdb8fa8d64c59467e185ed7f78ad346f3b8ff553ba  Prometheus-v0.1.0-beta.2-macos-arm64.dmg
";
        assert_eq!(
            parse_expected_sha256(sums, "Prometheus-v0.1.0-beta.2-macos-arm64.app.zip").as_deref(),
            Some("bfcfb68acf711940f0e767d160756f804106f1851f9ed741a2d348e183348be9")
        );
        assert_eq!(parse_expected_sha256(sums, "nonexistent.zip"), None);
    }

    #[test]
    fn test_render_relaunch_job_plist_sets_abandon_process_group_and_escapes_xml() {
        let xml = render_relaunch_job_plist(
            "com.prometheus.router.relaunch.1234",
            "open '/Applications/Prometheus.app' && echo ok > /dev/null",
        );
        assert!(xml.contains("<string>com.prometheus.router.relaunch.1234</string>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(xml.contains("<key>KeepAlive</key>\n    <false/>"));
        assert!(xml.contains("<key>AbandonProcessGroup</key>\n    <true/>"));
        assert!(xml.contains("&amp;&amp;"));
        assert!(xml.contains("&gt;"));
    }
}
