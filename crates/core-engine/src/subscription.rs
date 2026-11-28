//! Pure-Rust HTTP/1.1 + `rustls` subscription downloader routed via `ProtectedDialer`.

use anyhow::{anyhow, bail, Context, Result};
use core_config::clash::{parse_disposition_filename, parse_subscription_userinfo};
use core_config::{SubscriptionUserInfo, TargetAddr};
use core_dns::DnsEngine;
use core_outbound::dialer::ProtectedDialer;
use core_outbound::{BoxedStream, OutboundManager};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use url::Url;

const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub body: String,
    pub suggested_name: Option<String>,
    pub update_interval_hours: Option<u64>,
    pub user_info: Option<SubscriptionUserInfo>,
}

pub async fn fetch_subscription_url(
    raw_url: &str,
    dialer: &ProtectedDialer,
    dns: &DnsEngine,
) -> Result<FetchedSubscription> {
    let mut current_url = Url::parse(raw_url.trim()).context("无效的订阅 URL 格式")?;

    for _ in 0..=MAX_REDIRECTS {
        let scheme = current_url.scheme().to_ascii_lowercase();
        let is_https = match scheme.as_str() {
            "https" => true,
            "http" => false,
            other => bail!("不支持的订阅 URL 协议: {}", other),
        };

        let host = current_url
            .host_str()
            .ok_or_else(|| anyhow!("订阅 URL 缺少主机名"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = current_url.port().unwrap_or(if is_https { 443 } else { 80 });

        let target = match host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip, port),
            Err(_) => TargetAddr::Domain(host.clone(), port),
        };

        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            dialer.dial_tcp_target(&target, dns),
        )
        .await
        .map_err(|_| anyhow!("连接订阅服务器超时: {}", host))??;

        let mut path_and_query = current_url.path().to_string();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = current_url.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let host_header = match (is_https, port) {
            (true, 443) | (false, 80) => host.clone(),
            _ => format!("{}:{}", host, port),
        };

        let raw_resp = if is_https {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("无效的订阅 TLS SNI: {}", host))?;
            let tls_stream = tokio::time::timeout(
                Duration::from_secs(10),
                connector.connect(sni, tcp),
            )
            .await
            .map_err(|_| anyhow!("订阅服务器 TLS 握手超时: {}", host))??;
            send_and_read_http11(tls_stream, &path_and_query, &host_header).await?
        } else {
            send_and_read_http11(tcp, &path_and_query, &host_header).await?
        };

        let parsed = parse_http11_response(&raw_resp)?;
        if matches!(parsed.status, 301 | 302 | 303 | 307 | 308) {
            let loc = parsed
                .headers
                .get("location")
                .ok_or_else(|| anyhow!("订阅重定向缺少 Location 响应头"))?;
            current_url = current_url
                .join(loc.trim())
                .with_context(|| format!("无效的重定向地址: {}", loc))?;
            continue;
        }

        if !(200..300).contains(&parsed.status) {
            bail!("拉取订阅失败，服务器返回 HTTP {}", parsed.status);
        }

        let body_bytes = if parsed
            .headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false)
        {
            decode_chunked_body(&parsed.body)?
        } else {
            parsed.body
        };

        let body = String::from_utf8(body_bytes).context("订阅内容不是有效的 UTF-8 文本")?;
        let user_info = parsed
            .headers
            .get("subscription-userinfo")
            .and_then(|v| parse_subscription_userinfo(v));
        let suggested_name = parsed
            .headers
            .get("content-disposition")
            .and_then(|v| parse_disposition_filename(v));
        let update_interval_hours = parsed
            .headers
            .get("profile-update-interval")
            .and_then(|v| v.trim().parse::<u64>().ok());

        return Ok(FetchedSubscription {
            body,
            suggested_name,
            update_interval_hours,
            user_info,
        });
    }

    bail!("订阅 URL 重定向次数超过上限 ({})", MAX_REDIRECTS)
}

/// Downloads a plain UTF-8 text resource (such as authoritative `Loyalsoldier` GeoIP/GeoSite files),
/// attempting via `preferred_proxy` first (when configured) and seamlessly falling back to
/// `ProtectedDialer` direct connection.
pub async fn fetch_text_url_via_proxy_or_direct(
    raw_url: &str,
    preferred_proxy: Option<&str>,
    outbounds: &OutboundManager,
    dialer: &ProtectedDialer,
    dns: &DnsEngine,
) -> Result<String> {
    let mut current_url = Url::parse(raw_url.trim()).context("无效的规则库 URL 格式")?;

    for _ in 0..=MAX_REDIRECTS {
        let scheme = current_url.scheme().to_ascii_lowercase();
        let is_https = match scheme.as_str() {
            "https" => true,
            "http" => false,
            other => bail!("不支持的 URL 协议: {}", other),
        };

        let host = current_url
            .host_str()
            .ok_or_else(|| anyhow!("URL 缺少主机名"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = current_url.port().unwrap_or(if is_https { 443 } else { 80 });

        let target = match host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip, port),
            Err(_) => TargetAddr::Domain(host.clone(), port),
        };

        let mut transport: Option<BoxedStream> = None;
        if let Some(proxy_name) = preferred_proxy
            .map(str::trim)
            .filter(|p| !p.is_empty() && !matches!(*p, "DIRECT" | "REJECT"))
        {
            if let Some(sub_rt) = outbounds.get_subscription_by_name(proxy_name) {
                if let Ok((h, desc)) = outbounds.pick_sub_default_node(&sub_rt) {
                    if let Ok(Ok((s, _))) = tokio::time::timeout(
                        Duration::from_secs(6),
                        outbounds.connect_handler_with_detour(
                            true,
                            &sub_rt.config.id,
                            &sub_rt.config.name,
                            &desc,
                            &h,
                            sub_rt.config.detour.as_deref(),
                            &target,
                            0,
                        ),
                    )
                    .await
                    {
                        transport = Some(s);
                    }
                }
            } else if let Some(top_h) = outbounds.get_top_node(proxy_name) {
                let top_detour = outbounds.get_top_detour(proxy_name);
                let top_id = OutboundManager::top_node_key(proxy_name);
                if let Ok(Ok((s, _))) = tokio::time::timeout(
                    Duration::from_secs(6),
                    outbounds.connect_handler_with_detour(
                        false,
                        &top_id,
                        proxy_name,
                        proxy_name,
                        &top_h,
                        top_detour.as_deref(),
                        &target,
                        0,
                    ),
                )
                .await
                {
                    transport = Some(s);
                }
            }
        }

        let stream: BoxedStream = match transport {
            Some(s) => s,
            None => {
                let tcp = tokio::time::timeout(
                    Duration::from_secs(10),
                    dialer.dial_tcp_target(&target, dns),
                )
                .await
                .map_err(|_| anyhow!("连接规则库服务器超时: {}", host))??;
                Box::new(tcp)
            }
        };

        let mut path_and_query = current_url.path().to_string();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = current_url.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let host_header = match (is_https, port) {
            (true, 443) | (false, 80) => host.clone(),
            _ => format!("{}:{}", host, port),
        };

        let raw_resp = if is_https {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("无效的 TLS SNI: {}", host))?;
            let tls_stream =
                tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, stream))
                    .await
                    .map_err(|_| anyhow!("规则库服务器 TLS 握手超时: {}", host))??;
            send_and_read_http11(tls_stream, &path_and_query, &host_header).await?
        } else {
            send_and_read_http11(stream, &path_and_query, &host_header).await?
        };

        let parsed = parse_http11_response(&raw_resp)?;
        if matches!(parsed.status, 301 | 302 | 303 | 307 | 308) {
            let loc = parsed
                .headers
                .get("location")
                .ok_or_else(|| anyhow!("规则库重定向缺少 Location 响应头"))?;
            current_url = current_url
                .join(loc.trim())
                .with_context(|| format!("无效的重定向地址: {}", loc))?;
            continue;
        }

        if !(200..300).contains(&parsed.status) {
            bail!("下载规则库失败 ({}): HTTP {}", host, parsed.status);
        }

        let body_bytes = if parsed
            .headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false)
        {
            decode_chunked_body(&parsed.body)?
        } else {
            parsed.body
        };

        return String::from_utf8(body_bytes).context("规则库响应不是有效的 UTF-8 文本");
    }

    bail!("规则库 URL 重定向次数超过上限 ({})", MAX_REDIRECTS)
}

async fn send_and_read_http11<S>(mut stream: S, path_query: &str, host_hdr: &str) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: clash-verge/v1.7.7 clash.meta\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        path_query, host_hdr
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut out = Vec::with_capacity(64 * 1024);
    let mut chunk = [0u8; 16384];
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if out.len() + n > MAX_SUBSCRIPTION_BYTES {
                bail!("订阅响应体积超过 16MB 安全上限");
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow!("读取订阅内容超时"))??;

    if out.is_empty() {
        bail!("订阅服务器未返回任何响应字节");
    }
    Ok(out)
}

struct ParsedHttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_http11_response(raw: &[u8]) -> Result<ParsedHttpResp> {
    let sep_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("无效的 HTTP 响应头格式"))?;
    let hdr_str = std::str::from_utf8(&raw[..sep_pos]).context("HTTP 响应头包含非 ASCII 字符")?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("缺少 HTTP 状态行"))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("无效的 HTTP 状态行: {}", status_line))?
        .parse()
        .context("无效的 HTTP 状态码")?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_slice = &raw[sep_pos + 4..];
    let body = if let Some(cl_str) = headers.get("content-length") {
        if let Ok(cl) = cl_str.parse::<usize>() {
            body_slice[..body_slice.len().min(cl)].to_vec()
        } else {
            body_slice.to_vec()
        }
    } else {
        body_slice.to_vec()
    };

    Ok(ParsedHttpResp {
        status: status_code,
        headers,
        body,
    })
}

pub fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    loop {
        if input.is_empty() {
            break;
        }
        let Some(line_end) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[..line_end]).context("无效的 chunked 长度行")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() {
            input = &input[line_end + 2..];
            continue;
        }
        let chunk_size =
            usize::from_str_radix(hex_part, 16).context("解析 chunked 十六进制长度失败")?;
        input = &input[line_end + 2..];
        if chunk_size == 0 {
            break;
        }
        if input.len() < chunk_size {
            bail!("chunked 数据块提前截断");
        }
        out.extend_from_slice(&input[..chunk_size]);
        input = &input[chunk_size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_chunked_body() {
        let wire = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(wire).unwrap();
        assert_eq!(decoded, b"hello world");
    }
}
