use crate::{OutboundConfig, VlessTransport};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

/// Parses standard proxy share URIs (`vless://`, `trojan://`, `ss://`, `socks5://`, `http://`) into `OutboundConfig`.
pub fn parse_proxy_uri(raw_uri: &str) -> Result<OutboundConfig> {
    let trimmed = raw_uri.trim();
    if trimmed.starts_with("vless://") {
        parse_vless_uri(trimmed)
    } else if trimmed.starts_with("trojan://") {
        parse_trojan_uri(trimmed)
    } else if trimmed.starts_with("ss://") {
        parse_ss_uri(trimmed)
    } else if trimmed.starts_with("socks5://") || trimmed.starts_with("socks://") {
        parse_socks5_uri(trimmed)
    } else if trimmed.starts_with("http://") {
        parse_http_uri(trimmed)
    } else {
        bail!("暂不支持该节点链接协议 (支持 vless://, trojan://, ss://, socks5://, http://)");
    }
}

fn decode_fragment_name(url: &Url, fallback_prefix: &str) -> String {
    url.fragment()
        .and_then(|f| percent_decode_str(f).decode_utf8().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}-{}:{}",
                fallback_prefix,
                url.host_str().unwrap_or("node"),
                url.port().unwrap_or(443)
            )
        })
}

fn parse_vless_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("无效的 vless:// URL 格式")?;
    let uuid_str = percent_decode_str(url.username())
        .decode_utf8()
        .context("UUID 编码无效")?;
    let uuid = Uuid::parse_str(uuid_str.trim()).context("无效的 VLESS UUID")?;

    let server = url
        .host_str()
        .ok_or_else(|| anyhow!("VLESS 链接缺少服务器地址"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let name = decode_fragment_name(&url, "VLESS");

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.into_owned()))
        .collect();

    let net_type = params.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    let security = params.get("security").map(|s| s.as_str()).unwrap_or("none");

    let transport = match (net_type, security) {
        (_, "reality") => VlessTransport::Reality,
        ("ws", "tls") => VlessTransport::WsTls,
        ("ws", _) => VlessTransport::Ws,
        (_, "tls") => VlessTransport::Tls,
        _ => VlessTransport::Tcp,
    };

    let flow = params
        .get("flow")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let sni = params
        .get("sni")
        .or_else(|| params.get("servername"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reality_public_key = params
        .get("pbk")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reality_short_id = params
        .get("sid")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let fingerprint = params
        .get("fp")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if transport == VlessTransport::Reality {
                Some("chrome".to_string())
            } else {
                None
            }
        });
    let ws_path = params
        .get("path")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ws_host = params
        .get("host")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let skip_cert_verify = params
        .get("allowinsecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    Ok(OutboundConfig::Vless {
        name,
        server,
        port,
        uuid,
        transport,
        flow,
        sni,
        reality_public_key,
        reality_short_id,
        fingerprint,
        ws_path,
        ws_host,
        skip_cert_verify,
        exit_ip: None,
        country_code: None,
        subscription_id: None,
        detour: None,
    })
}

fn parse_trojan_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("无效的 trojan:// URL 格式")?;
    let password = percent_decode_str(url.username())
        .decode_utf8()
        .context("Trojan 密码编码无效")?
        .into_owned();
    if password.is_empty() {
        bail!("Trojan 链接缺少密码");
    }

    let server = url
        .host_str()
        .ok_or_else(|| anyhow!("Trojan 链接缺少服务器地址"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let name = decode_fragment_name(&url, "Trojan");

    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.into_owned()))
        .collect();

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let skip_cert_verify = params
        .get("allowinsecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let is_ws = params
        .get("type")
        .map(|t| t.eq_ignore_ascii_case("ws"))
        .unwrap_or(false);
    let ws_path = if is_ws {
        Some(
            params
                .get("path")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string()),
        )
    } else {
        None
    };
    let ws_host = if is_ws {
        params
            .get("host")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    Ok(OutboundConfig::Trojan {
        name,
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        ws_path,
        ws_host,
        exit_ip: None,
        country_code: None,
        subscription_id: None,
        detour: None,
    })
}

fn decode_base64_flexible(input: &str) -> Result<String> {
    let padded = {
        let rem = input.len() % 4;
        if rem == 0 {
            input.to_string()
        } else {
            format!("{}{}", input, "=".repeat(4 - rem))
        }
    };
    let bytes = base64::engine::general_purpose::URL_SAFE
        .decode(&padded)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&padded))
        .context("Base64 解码失败")?;
    String::from_utf8(bytes).context("Base64 内容非 UTF-8 字符串")
}

fn parse_ss_uri(uri: &str) -> Result<OutboundConfig> {
    let without_scheme = uri.strip_prefix("ss://").unwrap_or(uri);
    let (main_part, remark_opt) = match without_scheme.split_once('#') {
        Some((m, r)) => (
            m,
            percent_decode_str(r)
                .decode_utf8()
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        ),
        None => (without_scheme, None),
    };
    let main_no_query = main_part.split('?').next().unwrap_or(main_part);

    let (userinfo, host_port) = if let Some((u, hp)) = main_no_query.rsplit_once('@') {
        let decoded_user = if u.contains(':') {
            percent_decode_str(u).decode_utf8()?.into_owned()
        } else {
            decode_base64_flexible(u)?
        };
        (decoded_user, hp.to_string())
    } else {
        let decoded_all = decode_base64_flexible(main_no_query)?;
        let (u, hp) = decoded_all
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("无效的 Shadowsocks 链接结构"))?;
        (u.to_string(), hp.to_string())
    };

    let (cipher, password) = userinfo
        .split_once(':')
        .ok_or_else(|| anyhow!("Shadowsocks 加密方式或密码缺失"))?;

    let dummy_url = Url::parse(&format!("http://{}", host_port))
        .context("Shadowsocks 服务器地址或端口无效")?;
    let server = dummy_url
        .host_str()
        .ok_or_else(|| anyhow!("缺少服务器地址"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = dummy_url
        .port()
        .ok_or_else(|| anyhow!("缺少 Shadowsocks 端口"))?;
    let name = remark_opt.unwrap_or_else(|| format!("SS-{}:{}", server, port));

    Ok(OutboundConfig::Shadowsocks {
        name,
        server,
        port,
        cipher: cipher.trim().to_string(),
        password: password.to_string(),
        exit_ip: None,
        country_code: None,
        subscription_id: None,
        detour: None,
    })
}

fn parse_socks5_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("无效的 socks5:// URL")?;
    let server = url
        .host_str()
        .ok_or_else(|| anyhow!("缺少服务器地址"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(1080);
    let name = decode_fragment_name(&url, "SOCKS5");
    let username = if url.username().is_empty() {
        None
    } else {
        Some(percent_decode_str(url.username()).decode_utf8()?.into_owned())
    };
    let password = match url.password() {
        Some(p) => Some(percent_decode_str(p).decode_utf8()?.into_owned()),
        None => None,
    };
    Ok(OutboundConfig::Socks5 {
        name,
        server,
        port,
        username,
        password,
        exit_ip: None,
        country_code: None,
        subscription_id: None,
        detour: None,
    })
}

fn parse_http_uri(uri: &str) -> Result<OutboundConfig> {
    let url = Url::parse(uri).context("无效的 http:// URL")?;
    let server = url
        .host_str()
        .ok_or_else(|| anyhow!("缺少服务器地址"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(8080);
    let name = decode_fragment_name(&url, "HTTP");
    let username = if url.username().is_empty() {
        None
    } else {
        Some(percent_decode_str(url.username()).decode_utf8()?.into_owned())
    };
    let password = match url.password() {
        Some(p) => Some(percent_decode_str(p).decode_utf8()?.into_owned()),
        None => None,
    };
    Ok(OutboundConfig::Http {
        name,
        server,
        port,
        username,
        password,
        exit_ip: None,
        country_code: None,
        subscription_id: None,
        detour: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vless_and_trojan_uris() {
        let link = "vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@198.51.100.10:443?flow=xtls-rprx-vision&security=reality&sni=www.apple.com&pbk=m6R2vD9G2sL5xK8pQ1wZ3nB7vC4mN9jH2gF5dS8aP0k&sid=6ba85179e30d4fc2#HK%20Reality";
        let ob = parse_proxy_uri(link).unwrap();
        assert_eq!(ob.name(), "HK Reality");

        let tlink = "trojan://pass123@hk.example.com:443?sni=cdn.example.com#HK%20Trojan";
        let tob = parse_proxy_uri(tlink).unwrap();
        assert_eq!(tob.name(), "HK Trojan");
    }
}
