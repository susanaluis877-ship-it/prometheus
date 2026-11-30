use crate::macos_net::MacosNetManager;
use crate::InboundDispatcher;
use anyhow::{anyhow, bail, Context, Result};
use core_config::{TargetAddr, TunConfig};
use core_dns::DnsEngine;
use core_outbound::dialer::ProtectedDialer;
use futures::{SinkExt, StreamExt};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use tun_rs::{DeviceBuilder, Layer};

pub struct TunHandle {
    if_name: String,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    net_mgr: Arc<MacosNetManager>,
    dialer: Arc<ProtectedDialer>,
}

impl TunHandle {
    pub fn interface_name(&self) -> &str {
        &self.if_name
    }

    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        self.dialer.set_own_tun_interface(None);
        self.net_mgr.teardown_tun_routes_and_dns();
        for task in self.tasks.drain(..) {
            task.abort();
        }
        info!("TUN 接口 {} 已停止并清理路由/DNS", self.if_name);
    }
}

/// Starts the userspace TUN stack (`tun-rs` + `netstack-smoltcp`) with Fake-IP DNS hijacking.
pub async fn start_tun_inbound(
    cfg: &TunConfig,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
    net_mgr: Arc<MacosNetManager>,
    bypass_ips: &[std::net::Ipv4Addr],
    dispatcher: Arc<dyn InboundDispatcher>,
) -> Result<TunHandle> {
    if !MacosNetManager::is_root() {
        bail!("REQUIRES_ROOT: 启动 macOS TUN 虚拟网卡需要管理员 (root) 权限");
    }

    // Crucial: Snapshot the physical egress interface (`en0`) BEFORE adding TUN split routes!
    let phys = dialer.refresh_physical_interface();
    if let Some(ref phys) = phys {
        info!(
            "TUN 防环路保护已锁定物理出口网卡: {} (index={}, gateway={:?})",
            phys.name, phys.index, phys.gateway
        );
    } else {
        warn!("未能探测到物理默认路由网卡，请确认当前网络已连接");
    }

    let fake_pool = dns.fake_pool();
    let gw_ip = fake_pool.gateway_ip();
    let dns_ip = fake_pool.dns_server_ip();
    let prefix_len = fake_pool.network().prefix_len();
    let mtu = cfg.mtu.max(1280);

    let dev = Arc::new(
        DeviceBuilder::new()
            .layer(Layer::L3)
            .mtu(mtu)
            .ipv4(gw_ip, prefix_len, None)
            .build_async()
            .context("创建 macOS utun 虚拟网卡失败")?,
    );

    let if_name = dev
        .name()
        .unwrap_or_else(|_| "utun-prometheus".to_string());
    dialer.set_own_tun_interface(Some(&if_name));

    // Configure macOS `-ifscope` physical routes, upstream server `/32` bypasses, TUN split routes & Fake-IP DNS
    if let Err(e) = net_mgr.setup_tun_routes_and_dns(
        &if_name,
        &fake_pool.network().to_string(),
        &dns_ip.to_string(),
        phys.as_ref(),
        bypass_ips,
    ) {
        dialer.set_own_tun_interface(None);
        net_mgr.teardown_tun_routes_and_dns();
        return Err(e);
    }

    let (stack, runner, udp_socket, mut tcp_listener) = netstack_smoltcp::StackBuilder::default()
        .stack_buffer_size(1024)
        .tcp_buffer_size(65535)
        .udp_buffer_size(65535)
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(mtu as usize)
        .build()
        .map_err(|e| anyhow!("构建 netstack-smoltcp 协议栈失败: {}", e))?;

    let (stop_tx, mut stop_rx1) = watch::channel(false);
    let mut stop_rx2 = stop_tx.subscribe();
    let mut stop_rx3 = stop_tx.subscribe();
    let mut stop_rx4 = stop_tx.subscribe();

    let mut tasks = Vec::new();

    if let Some(runner_fut) = runner {
        tasks.push(tokio::spawn(async move {
            if let Err(e) = runner_fut.await {
                debug!("netstack-smoltcp runner 退出: {}", e);
            }
        }));
    }

    let (mut stack_sink, mut stack_stream) = stack.split();

    // Task 1: Read IP packets from `utun` -> feed into `netstack-smoltcp`
    let dev_rx = dev.clone();
    tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; (mtu as usize) + 64];
        loop {
            tokio::select! {
                _ = stop_rx1.changed() => break,
                res = dev_rx.recv(&mut buf) => {
                    match res {
                        Ok(n) if n > 0 => {
                            if stack_sink.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => continue,
                        Err(e) => {
                            debug!("utun 读取结束: {}", e);
                            break;
                        }
                    }
                }
            }
        }
    }));

    // Task 2: Read egress IP packets from `netstack-smoltcp` -> write back to `utun`
    let dev_tx = dev.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx2.changed() => break,
                pkt_opt = stack_stream.next() => {
                    match pkt_opt {
                        Some(Ok(pkt)) => {
                            if let Err(e) = dev_tx.send(&pkt).await {
                                debug!("utun 写入失败: {}", e);
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            debug!("netstack 输出流错误: {}", e);
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
    }));

    // Task 3: Accept reassembled TCP connections from `netstack-smoltcp`
    if let Some(mut tcp_lis) = tcp_listener.take() {
        let dns_tcp = dns.clone();
        let disp = dispatcher.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx3.changed() => break,
                    item = tcp_lis.next() => {
                        let Some((stream, src_addr, dst_addr)) = item else {
                            break;
                        };
                        // Reverse-lookup Fake-IP -> original Domain!
                        let target = match dst_addr.ip() {
                            IpAddr::V4(v4) => {
                                if let Some(domain) = dns_tcp.fake_pool().lookup_domain(v4) {
                                    TargetAddr::Domain(domain, dst_addr.port())
                                } else {
                                    TargetAddr::Ip(IpAddr::V4(v4), dst_addr.port())
                                }
                            }
                            IpAddr::V6(v6) => TargetAddr::Ip(IpAddr::V6(v6), dst_addr.port()),
                        };
                        let d = disp.clone();
                        tokio::spawn(async move {
                            if let Err(e) = d.dispatch_tcp("TUN", Box::new(stream), src_addr, target).await {
                                debug!("TUN TCP 连接处理结束 ({} -> {}): {:#}", src_addr, dst_addr, e);
                            }
                        });
                    }
                }
            }
        }));
    }

    // Task 4: Hijack UDP `:53` DNS packets for Fake-IP & forward direct UDP datagrams
    if let Some(udp_sock) = udp_socket {
        let (mut udp_rx, udp_tx) = udp_sock.split();
        let udp_tx = Arc::new(tokio::sync::Mutex::new(udp_tx));
        let dns_udp = dns.clone();
        let dialer_udp = dialer.clone();
        let disp_udp = dispatcher.clone();

        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx4.changed() => break,
                    pkt = udp_rx.next() => {
                        let Some((payload, src_addr, dst_addr)) = pkt else {
                            break;
                        };
                        let tx_handle = udp_tx.clone();
                        if dst_addr.port() == 53 {
                            let dns_ref = dns_udp.clone();
                            tokio::spawn(async move {
                                if let Ok(reply) = dns_ref.handle_tun_dns_packet(&payload).await {
                                    let _ = tx_handle.lock().await.send((reply, dst_addr, src_addr)).await;
                                }
                            });
                        } else if !dns_udp.fake_pool().is_fake_ip(dst_addr.ip())
                            && disp_udp.allow_udp_datagram(src_addr, dst_addr)
                        {
                            let d_ref = dialer_udp.clone();
                            tokio::spawn(async move {
                                if let Ok(out_sock) = d_ref.bind_udp_socket_for_target(dst_addr) {
                                    if out_sock.send_to(&payload, dst_addr).await.is_ok() {
                                        let mut rbuf = vec![0u8; 4096];
                                        if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(4), out_sock.recv_from(&mut rbuf)).await {
                                            rbuf.truncate(n);
                                            let _ = tx_handle.lock().await.send((rbuf, dst_addr, src_addr)).await;
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }));
    }

    info!("TUN 全局增强模式已启动: 接口 {}", if_name);
    Ok(TunHandle {
        if_name,
        stop_tx,
        tasks,
        net_mgr,
        dialer,
    })
}
