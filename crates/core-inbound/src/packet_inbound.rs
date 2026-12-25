use crate::InboundDispatcher;
use anyhow::{anyhow, Result};
use core_config::TargetAddr;
use core_dns::DnsEngine;
use core_outbound::dialer::ProtectedDialer;
use futures::{SinkExt, StreamExt};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info};

/// Handle for a userspace L3 packet tunnel backed by `netstack-smoltcp`, designed for
/// iOS `NEPacketTunnelProvider` (where `NEPacketTunnelFlow` owns packet I/O in Swift/ObjC).
pub struct PacketTunnelHandle {
    ingress_tx: mpsc::Sender<Vec<u8>>,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl PacketTunnelHandle {
    /// Non-blocking injection of a single raw L3 IPv4/IPv6 packet from `NEPacketTunnelFlow.readPackets`.
    /// Drops gracefully under extreme burst backpressure so Swift packet pumping never stalls.
    pub fn try_inject_packet(&self, packet: Vec<u8>) -> bool {
        self.ingress_tx.try_send(packet).is_ok()
    }

    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        info!("PacketTunnel userspace 协议栈已停止");
    }
}

/// Starts the pure-Rust `netstack-smoltcp` TCP/UDP/Fake-IP-DNS packet stack fed via bounded channels.
/// Tuned for low memory footprint so iOS `NEPacketTunnelProvider` stays comfortably inside the 50 MB Jetsam ceiling.
pub fn start_packet_tunnel_stack(
    mtu: u16,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
    dispatcher: Arc<dyn InboundDispatcher>,
    egress_tx: mpsc::Sender<Vec<u8>>,
) -> Result<PacketTunnelHandle> {
    let safe_mtu = mtu.max(1280);
    #[cfg(target_os = "ios")]
    let (stack_buf, tcp_buf, udp_buf, ingress_cap) = (128usize, 16384usize, 8192usize, 256usize);
    #[cfg(not(target_os = "ios"))]
    let (stack_buf, tcp_buf, udp_buf, ingress_cap) = (512usize, 65535usize, 65535usize, 1024usize);

    let (stack, runner, udp_socket, mut tcp_listener) = netstack_smoltcp::StackBuilder::default()
        .stack_buffer_size(stack_buf)
        .tcp_buffer_size(tcp_buf)
        .udp_buffer_size(udp_buf)
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(safe_mtu as usize)
        .build()
        .map_err(|e| anyhow!("构建 netstack-smoltcp PacketTunnel 协议栈失败: {}", e))?;

    let (ingress_tx, mut ingress_rx) = mpsc::channel::<Vec<u8>>(ingress_cap);
    let (stop_tx, mut stop_rx1) = watch::channel(false);
    let mut stop_rx2 = stop_tx.subscribe();
    let mut stop_rx3 = stop_tx.subscribe();
    let mut stop_rx4 = stop_tx.subscribe();

    let mut tasks = Vec::new();

    if let Some(runner_fut) = runner {
        tasks.push(tokio::spawn(async move {
            if let Err(e) = runner_fut.await {
                debug!("PacketTunnel netstack runner 退出: {}", e);
            }
        }));
    }

    let (mut stack_sink, mut stack_stream) = stack.split();

    // Task 1: Read raw IP packets injected from `NEPacketTunnelFlow` -> feed `netstack-smoltcp`
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx1.changed() => break,
                pkt = ingress_rx.recv() => {
                    let Some(bytes) = pkt else { break };
                    if !bytes.is_empty() && stack_sink.send(bytes).await.is_err() {
                        break;
                    }
                }
            }
        }
    }));

    // Task 2: Read egress IP packets from `netstack-smoltcp` -> send to Swift `NEPacketTunnelFlow.writePackets`
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx2.changed() => break,
                pkt_opt = stack_stream.next() => {
                    match pkt_opt {
                        Some(Ok(pkt)) => {
                            if egress_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            debug!("PacketTunnel netstack 输出流错误: {}", e);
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
                                debug!("PacketTunnel TCP 连接结束 ({} -> {}): {:#}", src_addr, dst_addr, e);
                            }
                        });
                    }
                }
            }
        }));
    }

    // Task 4: Hijack UDP `:53` DNS queries for Fake-IP & forward non-blocked direct UDP datagrams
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
                                        if let Ok(Ok((n, _))) = tokio::time::timeout(
                                            Duration::from_secs(4),
                                            out_sock.recv_from(&mut rbuf),
                                        )
                                        .await
                                        {
                                            rbuf.truncate(n);
                                            let _ = tx_handle
                                                .lock()
                                                .await
                                                .send((rbuf, dst_addr, src_addr))
                                                .await;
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

    info!("PacketTunnel userspace 协议栈已就绪 (MTU={})", safe_mtu);
    Ok(PacketTunnelHandle {
        ingress_tx,
        stop_tx,
        tasks,
    })
}
