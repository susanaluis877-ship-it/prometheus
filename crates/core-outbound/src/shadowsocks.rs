use crate::{dialer::ProtectedDialer, BoxedStream, OutboundHandler};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use core_config::TargetAddr;
use core_dns::DnsEngine;
use shadowsocks::config::{ServerAddr, ServerConfig, ServerType};
use shadowsocks::context::{Context as SsContext, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::ProxyClientStream;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

pub struct ShadowsocksOutbound {
    name: String,
    server: TargetAddr,
    cipher: CipherKind,
    password: String,
    ss_ctx: SharedContext,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
}

impl ShadowsocksOutbound {
    pub fn new(
        name: String,
        server_host: String,
        server_port: u16,
        cipher_str: &str,
        password: String,
        dialer: Arc<ProtectedDialer>,
        dns: Arc<DnsEngine>,
    ) -> Result<Self> {
        let cipher = CipherKind::from_str(cipher_str.trim())
            .map_err(|_| anyhow!("不支持的 Shadowsocks 加密套件: {}", cipher_str))?;
        let server = match server_host.parse() {
            Ok(ip) => TargetAddr::Ip(ip, server_port),
            Err(_) => TargetAddr::Domain(server_host, server_port),
        };
        let ss_ctx = SsContext::new_shared(ServerType::Local);
        Ok(Self {
            name,
            server,
            cipher,
            password,
            ss_ctx,
            dialer,
            dns,
        })
    }
}

#[async_trait]
impl OutboundHandler for ShadowsocksOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }

    fn server_addr(&self) -> Option<&TargetAddr> {
        Some(&self.server)
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let tcp_stream = self
            .dialer
            .dial_tcp_target(&self.server, &self.dns)
            .await
            .with_context(|| format!("连接 Shadowsocks 节点 '{}' 失败", self.name))?;
        self.connect_tcp_over_stream(Box::new(tcp_stream), target)
            .await
    }

    async fn connect_tcp_over_stream(
        &self,
        stream: BoxedStream,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let svr_addr = match &self.server {
            TargetAddr::Ip(ip, p) => ServerAddr::SocketAddr(SocketAddr::new(*ip, *p)),
            TargetAddr::Domain(d, p) => ServerAddr::DomainName(d.clone(), *p),
        };
        let svr_cfg = ServerConfig::new(svr_addr, self.password.clone(), self.cipher)
            .map_err(|e| anyhow!("Shadowsocks ServerConfig 构建失败: {}", e))?;

        let ss_target = match target {
            TargetAddr::Ip(ip, port) => SsAddress::SocketAddress(SocketAddr::new(*ip, *port)),
            TargetAddr::Domain(domain, port) => SsAddress::DomainNameAddress(domain.clone(), *port),
        };

        let proxy_stream =
            ProxyClientStream::from_stream(self.ss_ctx.clone(), stream, &svr_cfg, ss_target);

        Ok(Box::new(proxy_stream))
    }
}
