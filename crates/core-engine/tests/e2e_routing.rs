use base64::Engine as _;
use core_config::{
    AppConfig, BuiltinRulesConfig, InboundConfig, OutboundConfig, RoutingMode, RuleFailoverPolicy,
    SubDefaultMode, SubInternalRule, SubscriptionConfig, TunConfig, VlessTransport,
};
use core_engine::{Engine, EventKind, EventSeverity};
use core_outbound::reality::{accept_reality_for_test, decode_short_id};
use core_outbound::vision::VisionStream;
use core_outbound::vless::VISION_ADDON_BYTES;
use rand::rngs::OsRng;
use shadowsocks::config::{ServerConfig as SsServerConfig, ServerType};
use shadowsocks::context::Context as SsContext;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

async fn spawn_target_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = format!("PONG:{}", path);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn spawn_mock_http_proxy(fixed_backend: SocketAddr, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits_c = hits.clone();
            tokio::spawn(async move {
                let mut hdr = Vec::new();
                let mut b = [0u8; 1];
                while !hdr.ends_with(b"\r\n\r\n") {
                    if client.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    hdr.push(b[0]);
                }
                hits_c.fetch_add(1, Ordering::SeqCst);
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let mut upstream = TcpStream::connect(fixed_backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

async fn spawn_mock_socks5_proxy(fixed_backend: SocketAddr, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits_c = hits.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                client.read_exact(&mut head).await.unwrap();
                let mut methods = vec![0u8; head[1] as usize];
                client.read_exact(&mut methods).await.unwrap();
                client.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req = [0u8; 4];
                client.read_exact(&mut req).await.unwrap();
                match req[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        client.read_exact(&mut skip).await.unwrap();
                    }
                    0x03 => {
                        let mut dlen = [0u8; 1];
                        client.read_exact(&mut dlen).await.unwrap();
                        let mut skip = vec![0u8; dlen[0] as usize + 2];
                        client.read_exact(&mut skip).await.unwrap();
                    }
                    _ => return,
                }
                hits_c.fetch_add(1, Ordering::SeqCst);
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let mut upstream = TcpStream::connect(fixed_backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

async fn spawn_mock_ss_server(
    password: &str,
    fixed_backend: SocketAddr,
    hits: Arc<AtomicUsize>,
) -> SocketAddr {
    let ctx = SsContext::new_shared(ServerType::Server);
    let svr_cfg = SsServerConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        password,
        CipherKind::AES_256_GCM,
    )
    .unwrap();
    let listener = ProxyListener::bind(ctx, &svr_cfg).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut ss_stream, _peer_addr)) = listener.accept().await {
            let hits_c = hits.clone();
            tokio::spawn(async move {
                let _target_addr = ss_stream.handshake().await.unwrap();
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut upstream = TcpStream::connect(fixed_backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut ss_stream, &mut upstream).await;
            });
        }
    });
    addr
}

async fn spawn_mock_vless_reality_vision_server(
    expected_uuid: Uuid,
    reality_sk: X25519StaticSecret,
    short_id_hex: &str,
    fixed_backend: SocketAddr,
    hits: Arc<AtomicUsize>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sid = decode_short_id(Some(short_id_hex)).unwrap();
    let sk = Arc::new(reality_sk);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let sk_c = sk.clone();
            let hits_c = hits.clone();
            tokio::spawn(async move {
                let mut reality_tls = accept_reality_for_test(tcp, &sk_c, sid).await.unwrap();

                let mut ver_uuid_addons = [0u8; 18];
                reality_tls.read_exact(&mut ver_uuid_addons).await.unwrap();
                assert_eq!(ver_uuid_addons[0], 0x00);
                assert_eq!(&ver_uuid_addons[1..17], expected_uuid.as_bytes());
                let addons_len = ver_uuid_addons[17] as usize;
                let mut addons = vec![0u8; addons_len];
                reality_tls.read_exact(&mut addons).await.unwrap();
                assert_eq!(addons.as_slice(), VISION_ADDON_BYTES);

                let mut cmd_port_atyp = [0u8; 4];
                reality_tls.read_exact(&mut cmd_port_atyp).await.unwrap();
                assert_eq!(cmd_port_atyp[0], 0x01);
                match cmd_port_atyp[3] {
                    0x01 => {
                        let mut v4 = [0u8; 4];
                        reality_tls.read_exact(&mut v4).await.unwrap();
                    }
                    0x02 => {
                        let mut dlen = [0u8; 1];
                        reality_tls.read_exact(&mut dlen).await.unwrap();
                        let mut d = vec![0u8; dlen[0] as usize];
                        reality_tls.read_exact(&mut d).await.unwrap();
                    }
                    _ => panic!("unexpected VLESS atyp"),
                }

                reality_tls.write_all(&[0x00, 0x00]).await.unwrap();

                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut vision_server = VisionStream::new(reality_tls, expected_uuid);
                let mut upstream = TcpStream::connect(fixed_backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut vision_server, &mut upstream).await;
            });
        }
    });
    addr
}

async fn request_via_mixed_socks5(
    mixed_addr: SocketAddr,
    domain: &str,
    port: u16,
    path: &str,
) -> anyhow::Result<String> {
    let mut s = TcpStream::connect(mixed_addr).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut r1 = [0u8; 2];
    s.read_exact(&mut r1).await?;

    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;

    let mut r2 = [0u8; 10];
    s.read_exact(&mut r2).await?;

    let http_get = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, domain
    );
    s.write_all(http_get.as_bytes()).await?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await?;
    if out.is_empty() {
        anyhow::bail!("connection closed without response");
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

async fn request_via_mixed_http_proxy(
    mixed_addr: SocketAddr,
    url_host: &str,
    port: u16,
    path: &str,
) -> anyhow::Result<String> {
    let mut s = TcpStream::connect(mixed_addr).await?;
    let req = format!(
        "GET http://{}:{}{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: close\r\n\r\n",
        url_host, port, path, url_host, port
    );
    s.write_all(req.as_bytes()).await?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await?;
    if out.is_empty() {
        anyhow::bail!("empty HTTP proxy response");
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn test_e2e_two_stage_routing_and_failover_events() {
    let target_addr = spawn_target_http_server().await;

    let http_hits = Arc::new(AtomicUsize::new(0));
    let socks_hits = Arc::new(AtomicUsize::new(0));
    let ss_hits = Arc::new(AtomicUsize::new(0));
    let reality_hits = Arc::new(AtomicUsize::new(0));
    let sub_hk_hits = Arc::new(AtomicUsize::new(0));
    let sub_us_backup_hits = Arc::new(AtomicUsize::new(0));

    let http_proxy_addr = spawn_mock_http_proxy(target_addr, http_hits.clone()).await;
    let socks_proxy_addr = spawn_mock_socks5_proxy(target_addr, socks_hits.clone()).await;
    let ss_proxy_addr =
        spawn_mock_ss_server("top-secret-ss-pass", target_addr, ss_hits.clone()).await;

    let sub_hk_addr = spawn_mock_socks5_proxy(target_addr, sub_hk_hits.clone()).await;
    let sub_us_backup_addr = spawn_mock_socks5_proxy(target_addr, sub_us_backup_hits.clone()).await;
    // Closed port simulating dead `US-Primary` node inside subscription
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let vless_uuid = Uuid::new_v4();
    let reality_sk = X25519StaticSecret::random_from_rng(OsRng);
    let reality_pk = X25519PublicKey::from(&reality_sk);
    let pbk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(reality_pk.as_bytes());
    let sid_hex = "a1b2c3d4e5f60718";
    let reality_proxy_addr = spawn_mock_vless_reality_vision_server(
        vless_uuid,
        reality_sk,
        sid_hex,
        target_addr,
        reality_hits.clone(),
    )
    .await;

    let tmp_dir = std::env::temp_dir().join(format!("prom-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let tmp_cfg_path = tmp_dir.join("config.yaml");

    let cfg = AppConfig {
        inbound: InboundConfig {
            mixed_port: {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            },
            bind_address: "127.0.0.1".to_string(),
            allow_lan: false,
            system_proxy: false,
            tun: TunConfig::default(),
        },
        mode: RoutingMode::Rule,
        selected_global: None,
        dns: Default::default(),
        builtin_rules: BuiltinRulesConfig::default(),
        outbounds: vec![
            OutboundConfig::Http {
                name: "Node-HTTP".to_string(),
                server: "127.0.0.1".to_string(),
                port: http_proxy_addr.port(),
                username: None,
                password: None,
                exit_ip: None,
                country_code: None,
                subscription_id: None,
                detour: None,
            },
            OutboundConfig::Socks5 {
                name: "Node-SOCKS5".to_string(),
                server: "127.0.0.1".to_string(),
                port: socks_proxy_addr.port(),
                username: None,
                password: None,
                exit_ip: None,
                country_code: None,
                subscription_id: None,
                detour: None,
            },
            OutboundConfig::Shadowsocks {
                name: "Node-SS".to_string(),
                server: "127.0.0.1".to_string(),
                port: ss_proxy_addr.port(),
                cipher: "aes-256-gcm".to_string(),
                password: "top-secret-ss-pass".to_string(),
                exit_ip: None,
                country_code: None,
                subscription_id: None,
                detour: None,
            },
            OutboundConfig::Vless {
                name: "Node-Reality".to_string(),
                server: "127.0.0.1".to_string(),
                port: reality_proxy_addr.port(),
                uuid: vless_uuid,
                transport: VlessTransport::Reality,
                flow: Some("xtls-rprx-vision".to_string()),
                sni: Some("www.microsoft.com".to_string()),
                reality_public_key: Some(pbk_b64),
                reality_short_id: Some(sid_hex.to_string()),
                fingerprint: Some("chrome".to_string()),
                ws_path: None,
                ws_host: None,
                skip_cert_verify: false,
                exit_ip: None,
                country_code: None,
                subscription_id: None,
                detour: None,
            },
        ],
        subscriptions: vec![SubscriptionConfig {
            id: "sub-test".to_string(),
            name: "Sub-Peer".to_string(),
            url: "https://example.com/sub".to_string(),
            updated_at_ms: 0,
            update_interval_hours: None,
            user_info: None,
            nameserver_policy: HashMap::new(),
            nodes: vec![
                OutboundConfig::Socks5 {
                    name: "HK-Default".to_string(),
                    server: "127.0.0.1".to_string(),
                    port: sub_hk_addr.port(),
                    username: None,
                    password: None,
                    exit_ip: Some("203.0.113.1".to_string()),
                    country_code: Some("HK".to_string()),
                    subscription_id: None,
                    detour: None,
                },
                OutboundConfig::Socks5 {
                    name: "US-Primary".to_string(),
                    server: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    exit_ip: Some("198.51.100.1".to_string()),
                    country_code: Some("US".to_string()),
                    subscription_id: None,
                    detour: None,
                },
                OutboundConfig::Socks5 {
                    name: "US-Backup".to_string(),
                    server: "127.0.0.1".to_string(),
                    port: sub_us_backup_addr.port(),
                    username: None,
                    password: None,
                    exit_ip: Some("198.51.100.2".to_string()),
                    country_code: Some("US".to_string()),
                    subscription_id: None,
                    detour: None,
                },
            ],
            internal_rules: vec![
                SubInternalRule {
                    id: "ir-ai".to_string(),
                    kind: "DOMAIN-SUFFIX".to_string(),
                    pattern: "claude.sub.test".to_string(),
                    target: "US-Primary".to_string(),
                    target_country: Some("US".to_string()),
                    failover: RuleFailoverPolicy::Reject,
                    target_offline: false,
                },
                // Even if an internal rule matches `reality.test`, top-level routes `reality.test` to `Node-Reality` so this must NEVER trigger!
                SubInternalRule {
                    id: "ir-ignored".to_string(),
                    kind: "DOMAIN-SUFFIX".to_string(),
                    pattern: "reality.test".to_string(),
                    target: "HK-Default".to_string(),
                    target_country: Some("HK".to_string()),
                    failover: RuleFailoverPolicy::Reject,
                    target_offline: false,
                },
            ],
            default_mode: SubDefaultMode::Manual,
            selected_node: Some("HK-Default".to_string()),
            tolerance_ms: 50,
            detour: None,
        }],
        rules: vec![
            "DOMAIN-SUFFIX,reality.test,Node-Reality".to_string(),
            "DOMAIN-SUFFIX,ss.test,Node-SS".to_string(),
            "DOMAIN-SUFFIX,socks.test,Node-SOCKS5".to_string(),
            "DOMAIN-SUFFIX,http.test,Node-HTTP".to_string(),
            "DOMAIN-SUFFIX,sub.test,Sub-Peer".to_string(),
            "DOMAIN,ads.reject.test,REJECT".to_string(),
            "FINAL,DIRECT".to_string(),
        ],
    };

    let engine = Engine::start_with_config(tmp_cfg_path.clone(), cfg, false)
        .await
        .unwrap();
    let mixed_addr = engine.mixed_listen_addr().await.unwrap();

    // 1. Top-level `Node-Reality` works & never enters `Sub-Peer` internal rules!
    let r_reality =
        request_via_mixed_socks5(mixed_addr, "api.reality.test", 443, "/vless-reality")
            .await
            .unwrap();
    assert!(r_reality.contains("PONG:/vless-reality"));
    assert_eq!(reality_hits.load(Ordering::SeqCst), 1);
    assert_eq!(sub_hk_hits.load(Ordering::SeqCst), 0);

    // 2. Top-level SS, SOCKS5, HTTP, DIRECT, REJECT
    assert!(request_via_mixed_socks5(mixed_addr, "cdn.ss.test", 443, "/ss")
        .await
        .unwrap()
        .contains("PONG:/ss"));
    assert!(request_via_mixed_socks5(mixed_addr, "app.socks.test", 443, "/s5")
        .await
        .unwrap()
        .contains("PONG:/s5"));
    assert!(
        request_via_mixed_http_proxy(mixed_addr, "web.http.test", 80, "/hp")
            .await
            .unwrap()
            .contains("PONG:/hp")
    );
    assert!(
        request_via_mixed_http_proxy(mixed_addr, "127.0.0.1", target_addr.port(), "/dir")
            .await
            .unwrap()
            .contains("PONG:/dir")
    );
    assert!(request_via_mixed_socks5(mixed_addr, "ads.reject.test", 80, "/ad")
        .await
        .is_err());

    // 3. Subscription Default Exit (`general.sub.test` -> `Sub-Peer` -> `HK-Default`)
    let r_sub_def =
        request_via_mixed_socks5(mixed_addr, "general.sub.test", 443, "/sub-default")
            .await
            .unwrap();
    assert!(r_sub_def.contains("PONG:/sub-default"));
    assert_eq!(sub_hk_hits.load(Ordering::SeqCst), 1);

    // 4. Subscription Internal Rule (`api.claude.sub.test` -> `US-Primary` which is DEAD):
    // Default policy `Reject` MUST block traffic AND create an unresolved event in Event Center!
    let r_blocked =
        request_via_mixed_socks5(mixed_addr, "api.claude.sub.test", 443, "/ai-blocked").await;
    assert!(r_blocked.is_err());
    assert_eq!(sub_hk_hits.load(Ordering::SeqCst), 1); // Did NOT leak to HK-Default!
    assert_eq!(sub_us_backup_hits.load(Ordering::SeqCst), 0);

    let events = engine.list_events();
    assert_eq!(events.len(), 1);
    assert!(!events[0].resolved);
    assert_eq!(events[0].failed_node, "US-Primary");
    assert_eq!(events[0].expected_country.as_deref(), Some("US"));

    // 5. User clicks "Enable Same-Region Failover" in Event Center -> switches to `US-Backup`!
    let (_, _, backup_chosen) = engine
        .resolve_event_enable_same_region(&events[0].id)
        .await
        .unwrap();
    assert_eq!(backup_chosen.as_deref(), Some("US-Backup"));
    assert_eq!(engine.status().await.unresolved_events, 0);

    // Retry `api.claude.sub.test` -> now seamlessly succeeds through `US-Backup` (same country US)!
    let r_failover =
        request_via_mixed_socks5(mixed_addr, "api.claude.sub.test", 443, "/ai-recovered")
            .await
            .unwrap();
    assert!(r_failover.contains("PONG:/ai-recovered"));
    assert_eq!(sub_us_backup_hits.load(Ordering::SeqCst), 1);

    // 6. Change `FINAL` to non-DIRECT (`FINAL,Node-Reality`) & verify anti-loop protections!
    let mut cfg_final_proxy = engine.get_config();
    cfg_final_proxy.rules = vec![
        "DOMAIN,ads.reject.test,REJECT".to_string(),
        "FINAL,Node-Reality".to_string(),
    ];
    engine.update_config(cfg_final_proxy).await.unwrap();

    let prev_reality = reality_hits.load(Ordering::SeqCst);
    // 6a. Unmatched domain now routes through `FINAL,Node-Reality`
    let r_final_reality =
        request_via_mixed_socks5(mixed_addr, "unmatched.world.org", 443, "/via-final-proxy")
            .await
            .unwrap();
    assert!(r_final_reality.contains("PONG:/via-final-proxy"));
    assert_eq!(reality_hits.load(Ordering::SeqCst), prev_reality + 1);

    // 6b. `localhost` and `127.0.0.1` MUST bypass `FINAL,Node-Reality` via `LOOPBACK,DIRECT`!
    let r_localhost =
        request_via_mixed_socks5(mixed_addr, "localhost", target_addr.port(), "/local-safe")
            .await
            .unwrap();
    assert!(r_localhost.contains("PONG:/local-safe"));
    assert_eq!(reality_hits.load(Ordering::SeqCst), prev_reality + 1); // Did NOT hit Node-Reality!

    // 6c. Targeting Prometheus's own `mixed_addr` (`127.0.0.1:<mixed_port>` / `localhost:<mixed_port>`)
    // MUST be immediately rejected by `LOOP-GUARD` without causing a socket loop!
    assert!(
        request_via_mixed_http_proxy(mixed_addr, "127.0.0.1", mixed_addr.port(), "/loop")
            .await
            .is_err()
    );
    assert!(
        request_via_mixed_socks5(mixed_addr, "localhost", mixed_addr.port(), "/loop")
            .await
            .is_err()
    );

    // 7. Change `FINAL` to Subscription (`FINAL,Sub-Peer`) with `AutoFastest` where first node is dead (`dead_port`)
    let mut cfg_final_sub = engine.get_config();
    cfg_final_sub.subscriptions[0].default_mode = SubDefaultMode::AutoFastest;
    cfg_final_sub.subscriptions[0].selected_node = None;
    // Put dead node `US-Primary` first in `nodes` to prove `AutoFastest` multi-candidate retry!
    cfg_final_sub.subscriptions[0].nodes.swap(0, 1);
    cfg_final_sub.rules = vec!["FINAL,Sub-Peer".to_string()];
    engine.update_config(cfg_final_sub).await.unwrap();

    let r_final_sub =
        request_via_mixed_socks5(mixed_addr, "anything.global.org", 443, "/via-final-sub")
            .await
            .unwrap();
    assert!(r_final_sub.contains("PONG:/via-final-sub"));

    // 8. Verify live macOS `process_path` attribution on `ConnectionRecord` & `PROCESS-PATH` routing!
    #[cfg(target_os = "macos")]
    {
        let recent = engine.recent_connections();
        let captured = recent
            .iter()
            .find(|c| c.destination.starts_with("anything.global.org:"))
            .expect("connection recorded");
        let exe_path = captured
            .process_path
            .clone()
            .expect("macOS pcblist_n + proc_pidpath should populate process_path");
        assert!(exe_path.starts_with('/'));
        assert!(captured.process_name.is_some());

        // Add top-priority `PROCESS-PATH` rule matching our own test binary -> route to `Node-HTTP`!
        let prev_http = http_hits.load(Ordering::SeqCst);
        let mut cfg_proc_path = engine.get_config();
        cfg_proc_path.rules = vec![
            format!("PROCESS-PATH,{},Node-HTTP", exe_path),
            "FINAL,Sub-Peer".to_string(),
        ];
        engine.update_config(cfg_proc_path).await.unwrap();

        let r_by_path =
            request_via_mixed_socks5(mixed_addr, "proc-matched.org", 443, "/by-proc-path")
                .await
                .unwrap();
        assert!(r_by_path.contains("PONG:/by-proc-path"));
        assert_eq!(http_hits.load(Ordering::SeqCst), prev_http + 1);
    }

    // 9. Verify dynamic `REGION:US` Stage-2 subscription routing (skips dead `US-Primary` -> hits `US-Backup`!)
    let prev_us_backup = sub_us_backup_hits.load(Ordering::SeqCst);
    let mut cfg_region = engine.get_config();
    cfg_region.rules = vec![
        "DOMAIN-SUFFIX,region-ai.test,Sub-Peer".to_string(),
        "FINAL,DIRECT".to_string(),
    ];
    engine.update_config(cfg_region).await.unwrap();
    engine
        .update_subscription_internal_rules(
            "sub-test",
            vec![SubInternalRule {
                id: String::new(),
                kind: "DOMAIN-SUFFIX".to_string(),
                pattern: "region-ai.test".to_string(),
                target: "REGION:US".to_string(),
                target_country: None,
                failover: RuleFailoverPolicy::SameRegion,
                target_offline: false,
            }],
        )
        .await
        .unwrap();

    let r_region =
        request_via_mixed_socks5(mixed_addr, "chat.region-ai.test", 443, "/region-us-ok")
            .await
            .unwrap();
    assert!(r_region.contains("PONG:/region-us-ok"));
    assert_eq!(sub_us_backup_hits.load(Ordering::SeqCst), prev_us_backup + 1);

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

/// Real SOCKS5 jump relay that dials the actual requested destination `(host, port)` and supports
/// deterministic on-demand shutdown to test chained proxy -> direct fallback & Event Center alerts!
async fn spawn_killable_socks5_relay(
    hits: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => {
                    drop(listener);
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((mut client, _)) = accepted else { break; };
                    let hits_c = hits.clone();
                    tokio::spawn(async move {
                        let mut head = [0u8; 2];
                        if client.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; head[1] as usize];
                        if client.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        let _ = client.write_all(&[0x05, 0x00]).await;

                        let mut req = [0u8; 4];
                        if client.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let next_hop = match req[3] {
                            0x01 => {
                                let mut buf = [0u8; 6];
                                client.read_exact(&mut buf).await.unwrap();
                                let ip = std::net::Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                                let port = u16::from_be_bytes([buf[4], buf[5]]);
                                SocketAddr::from((ip, port))
                            }
                            0x03 => {
                                let mut dlen = [0u8; 1];
                                client.read_exact(&mut dlen).await.unwrap();
                                let mut dom = vec![0u8; dlen[0] as usize];
                                client.read_exact(&mut dom).await.unwrap();
                                let mut pbuf = [0u8; 2];
                                client.read_exact(&mut pbuf).await.unwrap();
                                let port = u16::from_be_bytes(pbuf);
                                let host = String::from_utf8_lossy(&dom).into_owned();
                                format!("{}:{}", host, port).parse().unwrap()
                            }
                            _ => return,
                        };
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await
                            .unwrap();
                        let mut upstream = TcpStream::connect(next_hop).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            }
        }
    });
    (addr, stop_tx)
}

#[tokio::test]
async fn test_e2e_proxy_chaining_direct_fallback_and_builtin_rules() {
    let target_addr = spawn_target_http_server().await;

    let relay_hits = Arc::new(AtomicUsize::new(0));
    let landing_reality_hits = Arc::new(AtomicUsize::new(0));
    let sub_landing_hits = Arc::new(AtomicUsize::new(0));

    let (relay_addr, kill_relay_tx) = spawn_killable_socks5_relay(relay_hits.clone()).await;

    let vless_uuid = Uuid::new_v4();
    let reality_sk = X25519StaticSecret::random_from_rng(OsRng);
    let reality_pk = X25519PublicKey::from(&reality_sk);
    let pbk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(reality_pk.as_bytes());
    let sid_hex = "0123456789abcdef";
    let landing_reality_addr = spawn_mock_vless_reality_vision_server(
        vless_uuid,
        reality_sk,
        sid_hex,
        target_addr,
        landing_reality_hits.clone(),
    )
    .await;

    let sub_landing_addr =
        spawn_mock_ss_server("sub-landing-secret", target_addr, sub_landing_hits.clone()).await;

    let tmp_dir = std::env::temp_dir().join(format!("prom-chain-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let tmp_cfg_path = tmp_dir.join("config.yaml");

    let cfg = AppConfig {
        inbound: InboundConfig {
            mixed_port: {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            },
            bind_address: "127.0.0.1".to_string(),
            allow_lan: false,
            system_proxy: false,
            tun: TunConfig::default(),
        },
        mode: RoutingMode::Rule,
        selected_global: None,
        dns: Default::default(),
        builtin_rules: BuiltinRulesConfig {
            private_direct: true,
            reject_ads: true,
            apple_cn_direct: true,
            geosite_cn_direct: true,
            geoip_cn_direct: true,
            block_quic: true,
        },
        outbounds: vec![
            OutboundConfig::Socks5 {
                name: "Relay-Jump".to_string(),
                server: "127.0.0.1".to_string(),
                port: relay_addr.port(),
                username: None,
                password: None,
                exit_ip: None,
                country_code: Some("HK".to_string()),
                subscription_id: None,
                detour: None,
            },
            OutboundConfig::Vless {
                name: "US-Landing".to_string(),
                server: "127.0.0.1".to_string(),
                port: landing_reality_addr.port(),
                uuid: vless_uuid,
                transport: VlessTransport::Reality,
                flow: Some("xtls-rprx-vision".to_string()),
                sni: Some("www.yahoo.com".to_string()),
                reality_public_key: Some(pbk_b64),
                reality_short_id: Some(sid_hex.to_string()),
                fingerprint: Some("chrome".to_string()),
                ws_path: None,
                ws_host: None,
                skip_cert_verify: false,
                exit_ip: None,
                country_code: Some("US".to_string()),
                subscription_id: None,
                detour: Some("Relay-Jump".to_string()),
            },
        ],
        subscriptions: vec![SubscriptionConfig {
            id: "sub-chained".to_string(),
            name: "Sub-Chained".to_string(),
            url: "https://example.com/sub-chained".to_string(),
            updated_at_ms: 0,
            update_interval_hours: None,
            user_info: None,
            nameserver_policy: HashMap::new(),
            nodes: vec![OutboundConfig::Shadowsocks {
                name: "Sub-SS-Exit".to_string(),
                server: "127.0.0.1".to_string(),
                port: sub_landing_addr.port(),
                cipher: "aes-256-gcm".to_string(),
                password: "sub-landing-secret".to_string(),
                exit_ip: None,
                country_code: Some("JP".to_string()),
                subscription_id: None,
                detour: None,
            }],
            internal_rules: vec![],
            default_mode: SubDefaultMode::Manual,
            selected_node: Some("Sub-SS-Exit".to_string()),
            tolerance_ms: 50,
            detour: Some("Relay-Jump".to_string()),
        }],
        rules: vec![
            // Even though user custom rules try to send qq.com / doubleclick.net to US-Landing,
            // Built-in Rules MUST take strictly higher priority!
            "DOMAIN-SUFFIX,qq.com,US-Landing".to_string(),
            "DOMAIN-SUFFIX,doubleclick.net,US-Landing".to_string(),
            "DOMAIN-SUFFIX,subchain.org,Sub-Chained".to_string(),
            "FINAL,US-Landing".to_string(),
        ],
    };

    let engine = Engine::start_with_config(tmp_cfg_path, cfg, false)
        .await
        .unwrap();
    let mixed_addr = engine.mixed_listen_addr().await.unwrap();

    // 1. Verify Built-in Rules strictly override Custom Rules + strict `no-resolve` behavior:
    let dec_cn = engine.test_rule("https://www.qq.com", None);
    assert_eq!(dec_cn.target, "DIRECT");
    assert_eq!(dec_cn.matched_rule, "[内置] GEOSITE,CN,DIRECT");

    let dec_ads = engine.test_rule("https://stats.g.doubleclick.net", None);
    assert_eq!(dec_ads.target, "REJECT");
    assert_eq!(dec_ads.matched_rule, "[内置] GEOSITE,CATEGORY-ADS,REJECT");

    let dec_apple_cn = engine.test_rule("https://swcdn.apple.com", None);
    assert_eq!(dec_apple_cn.target, "DIRECT");
    assert_eq!(dec_apple_cn.matched_rule, "[内置] GEOSITE,APPLE-CN,DIRECT");

    let dec_geoip_cn = engine.test_rule("223.5.5.5", None);
    assert_eq!(dec_geoip_cn.target, "DIRECT");
    assert_eq!(dec_geoip_cn.matched_rule, "[内置] GEOIP,CN,DIRECT");

    // Foreign / uncertain domain MUST fall through to custom rules (`FINAL,US-Landing`) with chain preview!
    let dec_claude = engine.test_rule("https://claude.ai", None);
    assert_eq!(dec_claude.target, "Relay-Jump (前置跳板) → US-Landing");
    assert_eq!(dec_claude.matched_rule, "FINAL,US-Landing");

    // Ad domain via SOCKS5 is rejected at Stage-1 built-in rules without touching Relay-Jump or US-Landing!
    assert!(
        request_via_mixed_socks5(mixed_addr, "stats.g.doubleclick.net", 443, "/ad")
            .await
            .is_err()
    );
    assert_eq!(relay_hits.load(Ordering::SeqCst), 0);
    assert_eq!(landing_reality_hits.load(Ordering::SeqCst), 0);

    // 2. Chained Standalone VLESS-REALITY-Vision over `Relay-Jump` SOCKS5 succeeds end-to-end!
    let r1 = request_via_mixed_socks5(mixed_addr, "claude.ai", 443, "/chained-vless")
        .await
        .unwrap();
    assert!(r1.contains("PONG:/chained-vless"));
    assert_eq!(relay_hits.load(Ordering::SeqCst), 1);
    assert_eq!(landing_reality_hits.load(Ordering::SeqCst), 1);
    assert_eq!(engine.list_events().len(), 0);
    {
        let conns = engine.recent_connections();
        let c = conns
            .iter()
            .find(|c| c.destination == "claude.ai:443")
            .unwrap();
        assert_eq!(c.outbound, "Relay-Jump → US-Landing");
    }

    // 3. Chained Subscription (`Sub-Chained` -> `Sub-SS-Exit` via `Relay-Jump`) ALSO succeeds end-to-end!
    let r2 = request_via_mixed_socks5(mixed_addr, "api.subchain.org", 443, "/chained-sub")
        .await
        .unwrap();
    assert!(r2.contains("PONG:/chained-sub"));
    assert_eq!(relay_hits.load(Ordering::SeqCst), 2);
    assert_eq!(sub_landing_hits.load(Ordering::SeqCst), 1);
    {
        let conns = engine.recent_connections();
        let c = conns
            .iter()
            .find(|c| c.destination == "api.subchain.org:443")
            .unwrap();
        assert_eq!(c.outbound, "Relay-Jump → Sub-Chained → Sub-SS-Exit");
    }

    // 4. Kill `Relay-Jump` -> verify `US-Landing` automatically falls back to Direct AND emits Warning in Event Center!
    let _ = kill_relay_tx.send(());
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    let r3 = request_via_mixed_socks5(mixed_addr, "api.anthropic.com", 443, "/fallback-direct-1")
        .await
        .unwrap();
    assert!(r3.contains("PONG:/fallback-direct-1"));
    assert_eq!(landing_reality_hits.load(Ordering::SeqCst), 2);

    let evts = engine.list_events();
    assert_eq!(evts.len(), 1);
    assert_eq!(evts[0].kind, EventKind::RelayFallbackDirect);
    assert_eq!(evts[0].severity, EventSeverity::Warning);
    assert_eq!(evts[0].failed_node, "Relay-Jump");
    assert_eq!(evts[0].subscription_name, "US-Landing");
    assert_eq!(evts[0].blocked_hits, 1);
    assert!(!evts[0].resolved);
    {
        let conns = engine.recent_connections();
        let c = conns
            .iter()
            .find(|c| c.destination == "api.anthropic.com:443")
            .unwrap();
        assert_eq!(c.outbound, "DIRECT (跳板降级) → US-Landing");
    }

    // 5. Second request during 30s circuit-breaker cooldown immediately uses direct fallback & deduplicates event!
    let r4 = request_via_mixed_socks5(mixed_addr, "platform.openai.com", 443, "/fallback-direct-2")
        .await
        .unwrap();
    assert!(r4.contains("PONG:/fallback-direct-2"));
    assert_eq!(landing_reality_hits.load(Ordering::SeqCst), 3);
    let evts2 = engine.list_events();
    assert_eq!(evts2.len(), 1);
    assert_eq!(evts2[0].blocked_hits, 2);

    // 6. Unmapped stale Fake-IP (`198.18.9.33:443`) MUST fast-fail immediately (`STALE-FAKEIP`)
    //    without leaking into `FINAL,US-Landing`!
    assert!(
        request_via_mixed_http_proxy(mixed_addr, "198.18.9.33", 443, "/stale-fakeip")
            .await
            .is_err()
    );
    assert_eq!(landing_reality_hits.load(Ordering::SeqCst), 3); // Did NOT hit US-Landing!
    {
        let conns = engine.recent_connections();
        let stale_rec = conns
            .iter()
            .find(|c| c.destination == "198.18.9.33:443")
            .expect("stale fakeip connection recorded");
        assert!(stale_rec.matched_rule.starts_with("STALE-FAKEIP"));
        assert_eq!(stale_rec.outbound, "REJECT");
    }

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test]
async fn test_service_mode_standby_activate_cycle() {
    let target_addr = spawn_target_http_server().await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "prometheus-e2e-service-standby-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("config.yaml");

    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut cfg = AppConfig::default();
    cfg.inbound.mixed_port = free_port;
    cfg.inbound.system_proxy = false;
    cfg.inbound.tun.enabled = true; // Verify standby never wipes persisted TUN preference
    cfg.mode = RoutingMode::Direct;
    cfg.rules = vec!["FINAL,DIRECT".to_string()];

    // 1. Start in LaunchDaemon service standby mode -> MUST NOT bind Mixed inbound yet!
    let engine = Engine::start_with_config_options(cfg_path, cfg, false, true, true)
        .await
        .expect("start engine in service standby mode");

    let st_boot = engine.status().await;
    assert!(st_boot.service_mode);
    assert!(st_boot.standby);
    assert!(engine.mixed_listen_addr().await.is_none());

    // 2. Activate from standby -> binds Mixed inbound and forwards traffic cleanly!
    let st_active = engine.activate_from_standby(None).await.unwrap();
    assert!(st_active.service_mode);
    assert!(!st_active.standby);
    let mixed_addr = engine
        .mixed_listen_addr()
        .await
        .expect("mixed inbound bound after activate");

    let r1 = request_via_mixed_http_proxy(
        mixed_addr,
        &target_addr.ip().to_string(),
        target_addr.port(),
        "/service-active-1",
    )
    .await
    .unwrap();
    assert!(r1.contains("PONG:/service-active-1"));

    // 3. Re-calling activate while already active is idempotent and keeps the same listener!
    let st_idem = engine.activate_from_standby(None).await.unwrap();
    assert!(!st_idem.standby);
    assert_eq!(engine.mixed_listen_addr().await, Some(mixed_addr));

    // 4. Enter standby (simulating desktop app Cmd+Q) -> closes Mixed inbound & preserves config!
    let st_standby = engine.enter_standby().await.unwrap();
    assert!(st_standby.service_mode);
    assert!(st_standby.standby);
    assert!(engine.mixed_listen_addr().await.is_none());
    assert!(
        engine.get_config().inbound.tun.enabled,
        "entering standby must preserve persisted tun.enabled preference for next launch"
    );

    // 5. Re-activate (simulating reopening desktop app) -> seamlessly rebinds & serves traffic!
    let st_reactivated = engine.activate_from_standby(None).await.unwrap();
    assert!(!st_reactivated.standby);
    let mixed_addr_2 = engine
        .mixed_listen_addr()
        .await
        .expect("mixed inbound rebound after second activate");
    let r2 = request_via_mixed_http_proxy(
        mixed_addr_2,
        &target_addr.ip().to_string(),
        target_addr.port(),
        "/service-active-2",
    )
    .await
    .unwrap();
    assert!(r2.contains("PONG:/service-active-2"));

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}


#[tokio::test]
async fn test_active_connection_live_bytes_no_eviction_and_manual_close() {
    // Echo server that stays open until client/proxy closes it
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "prometheus-e2e-active-conn-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("config.yaml");

    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut cfg = AppConfig::default();
    cfg.inbound.mixed_port = free_port;
    cfg.inbound.system_proxy = false;
    cfg.inbound.tun.enabled = false;
    cfg.mode = RoutingMode::Rule;
    cfg.rules = vec![
        "DOMAIN,blocked.test,REJECT".to_string(),
        "FINAL,DIRECT".to_string(),
    ];

    let engine = Engine::start_with_config(cfg_path, cfg, false)
        .await
        .expect("start engine");
    let mixed_addr = engine.mixed_listen_addr().await.unwrap();

    // Open two persistent HTTP CONNECT tunnels to echo_addr
    let open_tunnel = |mixed: SocketAddr, dest: SocketAddr| async move {
        let mut s = TcpStream::connect(mixed).await.unwrap();
        let req = format!(
            "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
            dest.ip(),
            dest.port(),
            dest.ip(),
            dest.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 128];
        let n = s.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200"));
        s
    };

    let mut tunnel1 = open_tunnel(mixed_addr, echo_addr).await;
    let mut tunnel2 = open_tunnel(mixed_addr, echo_addr).await;

    // Send live payload on tunnel1 and read echo while tunnel1 remains OPEN
    let payload = b"hello-live-prometheus-stream-bytes";
    tunnel1.write_all(payload).await.unwrap();
    let mut echo_buf = vec![0u8; payload.len()];
    tunnel1.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, payload);

    // Flood 210 fast REJECT requests to overflow the 200-entry completed history queue
    for _ in 0..210 {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        let _ = s
            .write_all(b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
            .await;
        let mut r = [0u8; 128];
        let _ = s.read(&mut r).await;
    }

    // Both active tunnels MUST still be visible (never evicted by 210 history entries!)
    // AND tunnel1 MUST already report live non-zero upload & download bytes while still active!
    let conns = engine.recent_connections();
    let active_conns: Vec<_> = conns.iter().filter(|c| c.status == "active").collect();
    assert_eq!(active_conns.len(), 2);
    assert_eq!(engine.status().await.traffic.active_connections, 2);

    let live_with_bytes = active_conns
        .iter()
        .find(|c| c.upload_bytes >= payload.len() as u64 && c.download_bytes >= payload.len() as u64)
        .expect("active tunnel1 must report live ticking upload/download bytes before close");
    let t1_id = live_with_bytes.id;
    assert!(live_with_bytes.closed_at_ms.is_none());

    // Manually disconnect tunnel1 via Engine::close_connection(id)
    assert!(engine.close_connection(t1_id));

    // tunnel1 client socket should observe immediate EOF/closure
    let mut eof_buf = [0u8; 16];
    let closed_read = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tunnel1.read(&mut eof_buf),
    )
    .await
    .expect("tunnel1 must close promptly after close_connection");
    assert!(matches!(closed_read, Ok(0) | Err(_)));

    // Wait briefly for cleanup guard to move tunnel1 into history
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    let conns_after_one = engine.recent_connections();
    assert_eq!(
        conns_after_one.iter().filter(|c| c.status == "active").count(),
        1
    );
    let closed_t1 = conns_after_one
        .iter()
        .find(|c| c.id == t1_id)
        .expect("closed tunnel1 moved into history");
    assert_eq!(closed_t1.status, "closed");
    assert!(closed_t1.closed_at_ms.is_some());
    assert_eq!(closed_t1.error_message.as_deref(), Some("已手动断开"));
    assert!(closed_t1.upload_bytes >= payload.len() as u64);
    assert!(closed_t1.download_bytes >= payload.len() as u64);

    // Manually disconnect all remaining active connections (tunnel2)
    assert_eq!(engine.close_all_connections(), 1);
    let closed_read_2 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tunnel2.read(&mut eof_buf),
    )
    .await
    .expect("tunnel2 must close promptly after close_all_connections");
    assert!(matches!(closed_read_2, Ok(0) | Err(_)));

    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(engine.status().await.traffic.active_connections, 0);

    engine.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}
