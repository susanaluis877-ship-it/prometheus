pub mod macos_net;
pub mod mixed;
pub mod tun_inbound;

use anyhow::Result;
use async_trait::async_trait;
use core_config::TargetAddr;
use core_outbound::BoxedStream;
use std::net::SocketAddr;

/// Implemented by `core-engine::Engine` to receive accepted TCP streams from
/// both `MixedInbound` (HTTP/SOCKS5) and `TunInbound` (`utun` + `netstack-smoltcp`).
#[async_trait]
pub trait InboundDispatcher: Send + Sync + 'static {
    async fn dispatch_tcp(
        &self,
        inbound_tag: &'static str,
        client_stream: BoxedStream,
        src_addr: SocketAddr,
        target: TargetAddr,
    ) -> Result<()>;
}
