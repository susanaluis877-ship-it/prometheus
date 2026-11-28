//! Clash / Clash.Meta (Mihomo) subscription parser into encapsulated `SubscriptionConfig` node pools.

use crate::uri::parse_proxy_uri;
use crate::{OutboundConfig, SubscriptionUserInfo, VlessTransport};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use percent_encoding::percent_decode_str;
use serde_yaml::Value;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ParsedClashSubscription {
    pub nodes: Vec<OutboundConfig>,
    pub nameserver_policy: HashMap<String, String>,
    pub skipped_proxies: usize,
}

/// Parses `subscription-userinfo: upload=123; download=456; total=789; expire=1700000000`.
pub fn parse_subscription_userinfo(header_val: &str) -> Option<SubscriptionUserInfo> {
    let mut upload_bytes = None;
    let mut download_bytes = None;
    let mut total_bytes = None;
    let mut expire_unix = None;

    for part in header_val.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if let Ok(num) = val.parse::<u64>() {
            match key.as_str() {
                "upload" => upload_bytes = Some(num),
                "download" => download_bytes = Some(num),
                "total" => total_bytes = Some(num),
                "expire" if num > 0 => expire_unix = Some(num),
                _ => {}
            }
        }
    }

    if upload_bytes.is_none() && download_bytes.is_none() && total_bytes.is_none() {
        return None;
    }

    Some(SubscriptionUserInfo {
        upload_bytes: upload_bytes.unwrap_or(0),
        download_bytes: download_bytes.unwrap_or(0),
        total_bytes: total_bytes.unwrap_or(0),
        expire_unix,
    })
}

/// Extracts subscription profile title from `content-disposition` header if present.
pub fn parse_disposition_filename(header_val: &str) -> Option<String> {
    for part in header_val.split(';') {
        let trimmed = part.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("filename*=") {
            let rhs = trimmed[10..].trim().trim_matches('"');
            let encoded = rhs
                .split_once("''")
                .map(|(_, after)| after)
                .unwrap_or(rhs);
            if let Ok(decoded) = percent_decode_str(encoded).decode_utf8() {
                let cleaned = strip_yaml_ext(decoded.trim());
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        } else if lower.starts_with("filename=") {
            let rhs = trimmed[9..].trim().trim_matches('"').trim_matches('\'');
            let cleaned = strip_yaml_ext(rhs);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn strip_yaml_ext(name: &str) -> String {
    name.strip_suffix(".yaml")
        .or_else(|| name.strip_suffix(".yml"))
        .unwrap_or(name)
        .trim()
        .to_string()
}

/// Parses a Clash YAML document (or Base64 URI bundle) into an encapsulated list of `OutboundConfig` nodes.
/// Because nodes live inside their own `SubscriptionConfig` namespace, they only need uniqueness within this subscription!
pub fn parse_clash_subscription(raw_body: &str) -> Result<ParsedClashSubscription> {
    let trimmed = raw_body.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("订阅响应内容为空");
    }

    if !trimmed.contains("proxies:") {
        if let Ok(uri_list) = try_parse_uri_bundle(trimmed) {
            return Ok(uri_list);
        }
    }

    let doc: Value = serde_yaml::from_str(trimmed).context("解析 Clash YAML 订阅内容失败")?;
    let root = doc
        .as_mapping()
        .ok_or_else(|| anyhow!("Clash 订阅根节点不是 YAML Mapping"))?;

    let proxies_seq = root
        .get(Value::String("proxies".into()))
        .and_then(Value::as_sequence)
        .ok_or_else(|| anyhow!("Clash 订阅缺少 `proxies` 节点列表"))?;

    let mut used_names = HashSet::new();
    used_names.insert("DIRECT".to_string());
    used_names.insert("REJECT".to_string());
    used_names.insert("AUTO".to_string());

    let mut nodes = Vec::new();
    let mut skipped_proxies = 0usize;

    for item in proxies_seq {
        match parse_single_clash_proxy(item) {
            Ok(Some(mut ob)) => {
                let uniq = allocate_local_node_name(ob.name(), &mut used_names);
                if uniq != ob.name() {
                    ob.set_name(uniq);
                }
                nodes.push(ob);
            }
            Ok(None) | Err(_) => {
                skipped_proxies += 1;
            }
        }
    }

    if nodes.is_empty() {
        bail!("订阅中未解析出任何受支持的代理节点 (支持 VLESS / Trojan / SS / SOCKS5 / HTTP)");
    }

    // Extract `dns.nameserver-policy` entries required to resolve this subscription's proxy server domains
    let proxy_hosts: Vec<String> = nodes
        .iter()
        .map(|o| o.server_host().trim().to_ascii_lowercase())
        .collect();
    let mut nameserver_policy = HashMap::new();
    if let Some(policy_map) = root
        .get(Value::String("dns".into()))
        .and_then(Value::as_mapping)
        .and_then(|d| d.get(Value::String("nameserver-policy".into())))
        .and_then(Value::as_mapping)
    {
        for (k_val, v_val) in policy_map {
            let Some(pat) = val_to_string(k_val) else {
                continue;
            };
            let resolver = match v_val {
                Value::Sequence(seq) => seq.iter().find_map(val_to_string),
                other => val_to_string(other),
            };
            let Some(res_str) = resolver else {
                continue;
            };
            if proxy_hosts
                .iter()
                .any(|h| clash_domain_pattern_matches(&pat, h))
            {
                nameserver_policy.insert(pat, res_str);
            }
        }
    }

    Ok(ParsedClashSubscription {
        nodes,
        nameserver_policy,
        skipped_proxies,
    })
}

fn clash_domain_pattern_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    if let Some(rest) = p.strip_prefix("+.") {
        host == rest || host.ends_with(&format!(".{}", rest))
    } else if let Some(rest) = p.strip_prefix("*.") {
        host.ends_with(&format!(".{}", rest))
    } else {
        host == p
    }
}

fn try_parse_uri_bundle(text: &str) -> Result<ParsedClashSubscription> {
    let decoded = if text.contains("://") {
        text.to_string()
    } else {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let padded = {
            let rem = compact.len() % 4;
            if rem == 0 {
                compact
            } else {
                format!("{}{}", compact, "=".repeat(4 - rem))
            }
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&padded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&padded))?;
        String::from_utf8(bytes)?
    };

    let mut used_names = HashSet::new();
    used_names.insert("DIRECT".to_string());
    used_names.insert("REJECT".to_string());
    used_names.insert("AUTO".to_string());

    let mut nodes = Vec::new();
    let mut skipped_proxies = 0usize;
    for line in decoded.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match parse_proxy_uri(l) {
            Ok(mut ob) => {
                let uniq = allocate_local_node_name(ob.name(), &mut used_names);
                ob.set_name(uniq);
                nodes.push(ob);
            }
            Err(_) => skipped_proxies += 1,
        }
    }

    if nodes.is_empty() {
        bail!("未解析到代理 URI 列表");
    }

    Ok(ParsedClashSubscription {
        nodes,
        nameserver_policy: HashMap::new(),
        skipped_proxies,
    })
}

fn parse_single_clash_proxy(val: &Value) -> Result<Option<OutboundConfig>> {
    let map = val
        .as_mapping()
        .ok_or_else(|| anyhow!("proxy 项不是 Mapping"))?;
    let name = map_str(map, "name").ok_or_else(|| anyhow!("缺少 name"))?;
    let server = map_str(map, "server").ok_or_else(|| anyhow!("缺少 server"))?;
    let port_u64 = map_u64(map, "port").ok_or_else(|| anyhow!("缺少 port"))?;
    let port = u16::try_from(port_u64).context("端口越界")?;
    if port == 0 || server.is_empty() {
        bail!("无效的服务器地址或端口");
    }

    let ptype = map_str(map, "type")
        .unwrap_or_default()
        .to_ascii_lowercase();

    match ptype.as_str() {
        "vless" => {
            let uuid_str = map_str(map, "uuid").ok_or_else(|| anyhow!("缺少 uuid"))?;
            let uuid = Uuid::parse_str(uuid_str.trim()).context("无效的 VLESS UUID")?;
            let network = map_str(map, "network")
                .unwrap_or_else(|| "tcp".to_string())
                .to_ascii_lowercase();
            if !matches!(network.as_str(), "tcp" | "ws" | "") {
                return Ok(None);
            }

            let tls = map_bool(map, "tls").unwrap_or(false);
            let skip_cert_verify = map_bool(map, "skip-cert-verify").unwrap_or(false);
            let sni = map_str(map, "servername").or_else(|| map_str(map, "sni"));
            let flow = map_str(map, "flow").filter(|f| !f.is_empty() && f != "null");
            let fingerprint =
                map_str(map, "client-fingerprint").or_else(|| map_str(map, "fingerprint"));

            let (reality_public_key, reality_short_id) = if let Some(ropts) = map
                .get(Value::String("reality-opts".into()))
                .and_then(Value::as_mapping)
            {
                (map_str(ropts, "public-key"), map_str(ropts, "short-id"))
            } else {
                (None, None)
            };

            let (ws_path, ws_host) = extract_ws_opts(map);

            let transport = if reality_public_key
                .as_deref()
                .map(|k| !k.is_empty())
                .unwrap_or(false)
            {
                VlessTransport::Reality
            } else {
                match (network.as_str(), tls) {
                    ("ws", true) => VlessTransport::WsTls,
                    ("ws", false) => VlessTransport::Ws,
                    (_, true) => VlessTransport::Tls,
                    _ => VlessTransport::Tcp,
                }
            };

            Ok(Some(OutboundConfig::Vless {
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
            }))
        }
        "trojan" => {
            let password = map_str(map, "password").ok_or_else(|| anyhow!("缺少 password"))?;
            let network = map_str(map, "network")
                .unwrap_or_else(|| "tcp".to_string())
                .to_ascii_lowercase();
            if !matches!(network.as_str(), "tcp" | "ws" | "") {
                return Ok(None);
            }
            let sni = map_str(map, "sni").or_else(|| map_str(map, "servername"));
            let skip_cert_verify = map_bool(map, "skip-cert-verify").unwrap_or(false);
            let (ws_path, ws_host) = if network == "ws" {
                let (p, h) = extract_ws_opts(map);
                (Some(p.unwrap_or_else(|| "/".to_string())), h)
            } else {
                (None, None)
            };

            Ok(Some(OutboundConfig::Trojan {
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
            }))
        }
        "ss" | "shadowsocks" => {
            let cipher = map_str(map, "cipher").ok_or_else(|| anyhow!("缺少 cipher"))?;
            let password = map_str(map, "password").ok_or_else(|| anyhow!("缺少 password"))?;
            let c_low = cipher.to_ascii_lowercase();
            if !matches!(
                c_low.as_str(),
                "aes-128-gcm"
                    | "aes-256-gcm"
                    | "chacha20-ietf-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
            ) {
                return Ok(None);
            }
            Ok(Some(OutboundConfig::Shadowsocks {
                name,
                server,
                port,
                cipher,
                password,
                exit_ip: None,
                country_code: None,
                subscription_id: None,
                detour: None,
            }))
        }
        "socks5" => Ok(Some(OutboundConfig::Socks5 {
            name,
            server,
            port,
            username: map_str(map, "username"),
            password: map_str(map, "password"),
            exit_ip: None,
            country_code: None,
            subscription_id: None,
            detour: None,
        })),
        "http" => {
            if map_bool(map, "tls").unwrap_or(false) {
                return Ok(None);
            }
            Ok(Some(OutboundConfig::Http {
                name,
                server,
                port,
                username: map_str(map, "username"),
                password: map_str(map, "password"),
                exit_ip: None,
                country_code: None,
                subscription_id: None,
                detour: None,
            }))
        }
        _ => Ok(None),
    }
}

fn extract_ws_opts(map: &serde_yaml::Mapping) -> (Option<String>, Option<String>) {
    let Some(ws_map) = map
        .get(Value::String("ws-opts".into()))
        .and_then(Value::as_mapping)
    else {
        return (None, None);
    };
    let path = map_str(ws_map, "path");
    let host = ws_map
        .get(Value::String("headers".into()))
        .and_then(Value::as_mapping)
        .and_then(|hdrs| map_str(hdrs, "Host").or_else(|| map_str(hdrs, "host")));
    (path, host)
}

fn allocate_local_node_name(base: &str, used: &mut HashSet<String>) -> String {
    let trimmed = base.trim();
    if !used.contains(trimmed) {
        used.insert(trimmed.to_string());
        return trimmed.to_string();
    }
    let mut idx = 2usize;
    loop {
        let cand = format!("{} #{}", trimmed, idx);
        if !used.contains(&cand) {
            used.insert(cand.clone());
            return cand;
        }
        idx += 1;
    }
}

fn val_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn map_str(map: &serde_yaml::Mapping, key: &str) -> Option<String> {
    map.get(Value::String(key.into())).and_then(val_to_string)
}

fn map_u64(map: &serde_yaml::Mapping, key: &str) -> Option<u64> {
    match map.get(Value::String(key.into()))? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn map_bool(map: &serde_yaml::Mapping, key: &str) -> Option<bool> {
    match map.get(Value::String(key.into()))? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_clash_vless_reality_trojan_and_headers() {
        let ui = parse_subscription_userinfo(
            "upload=2181591190; download=34295614538; total=214748364800; expire=",
        )
        .unwrap();
        assert_eq!(ui.upload_bytes, 2181591190);
        assert_eq!(ui.download_bytes, 34295614538);
        assert_eq!(ui.total_bytes, 214748364800);

        let title =
            parse_disposition_filename("attachment;filename*=UTF-8''FlyintPro").unwrap();
        assert_eq!(title, "FlyintPro");

        let sample_yaml = r#"
dns:
  nameserver-policy:
    '*.bestvmr.com': 'https://custom.alidns.com/dns-query'
proxies:
  - { name: 'Hongkong 008', type: vless, server: fly-nncb.bestvmr.com, port: 45936, uuid: 2d4c3abc-a5de-45c4-a474-68f8e6607d0d, flow: xtls-rprx-vision, tls: true, servername: dl.google.com, reality-opts: { public-key: P19XXUlwyKVPMXjSqKLBJmnrPGTQlzOu04QC2w640D4, short-id: 968278 }, client-fingerprint: chrome, network: tcp }
  - { name: 'Hongkong 020', type: trojan, server: fly-nncb.bestvmr.com, port: 45904, password: secret-pass, skip-cert-verify: false, sni: hk020.example.com, network: tcp }
"#;
        let parsed = parse_clash_subscription(sample_yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nameserver_policy.len(), 1);
    }
}
