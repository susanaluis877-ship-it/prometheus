use crate::{dialer::ProtectedDialer, BoxedStream, OutboundHandler};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use core_config::TargetAddr;
use core_dns::DnsEngine;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct Socks5Outbound {
    name: String,
    server: TargetAddr,
    credentials: Option<(String, String)>,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
}

impl Socks5Outbound {
    pub fn new(
        name: String,
        server_host: String,
        server_port: u16,
        username: Option<String>,
        password: Option<String>,
        dialer: Arc<ProtectedDialer>,
        dns: Arc<DnsEngine>,
    ) -> Self {
        let server = match server_host.parse() {
            Ok(ip) => TargetAddr::Ip(ip, server_port),
            Err(_) => TargetAddr::Domain(server_host, server_port),
        };
        let credentials = username.map(|u| (u, password.unwrap_or_default()));
        Self {
            name,
            server,
            credentials,
            dialer,
            dns,
        }
    }
}

#[async_trait]
impl OutboundHandler for Socks5Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> &'static str {
        "socks5"
    }

    fn server_addr(&self) -> Option<&TargetAddr> {
        Some(&self.server)
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let tcp = self
            .dialer
            .dial_tcp_target(&self.server, &self.dns)
            .await
            .with_context(|| format!("连接 SOCKS5 节点 '{}' 失败", self.name))?;
        self.connect_tcp_over_stream(Box::new(tcp), target).await
    }

    async fn connect_tcp_over_stream(
        &self,
        mut stream: BoxedStream,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        // 1. Method negotiation
        if self.credentials.is_some() {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }

        let mut method_reply = [0u8; 2];
        stream.read_exact(&mut method_reply).await?;
        if method_reply[0] != 0x05 {
            bail!("无效的 SOCKS5 服务端版本: {}", method_reply[0]);
        }

        match method_reply[1] {
            0x00 => {}
            0x02 => {
                let Some((ref user, ref pass)) = self.credentials else {
                    bail!("SOCKS5 服务端要求账密认证，但当前节点未配置认证信息");
                };
                if user.len() > 255 || pass.len() > 255 {
                    bail!("SOCKS5 用户名或密码超过 255 字节");
                }
                let mut auth_pkt = Vec::with_capacity(3 + user.len() + pass.len());
                auth_pkt.push(0x01);
                auth_pkt.push(user.len() as u8);
                auth_pkt.extend_from_slice(user.as_bytes());
                auth_pkt.push(pass.len() as u8);
                auth_pkt.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth_pkt).await?;

                let mut auth_reply = [0u8; 2];
                stream.read_exact(&mut auth_reply).await?;
                if auth_reply[1] != 0x00 {
                    bail!("SOCKS5 账密认证失败 (status={})", auth_reply[1]);
                }
            }
            code => bail!("SOCKS5 不支持的认证方式: 0x{:02x}", code),
        }

        // 2. CONNECT command
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match target {
            TargetAddr::Ip(IpAddr::V4(v4), port) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
                req.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Ip(IpAddr::V6(v6), port) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
                req.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    bail!("目标域名过长: {}", domain);
                }
                req.push(0x03);
                req.push(bytes.len() as u8);
                req.extend_from_slice(bytes);
                req.extend_from_slice(&port.to_be_bytes());
            }
        }
        stream.write_all(&req).await?;

        // 3. Parse reply
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[1] != 0x00 {
            bail!("SOCKS5 CONNECT 失败 (rep=0x{:02x})", head[1]);
        }
        let skip_len = match head[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut dlen = [0u8; 1];
                stream.read_exact(&mut dlen).await?;
                dlen[0] as usize + 2
            }
            atyp => bail!("未知的 SOCKS5 地址类型: 0x{:02x}", atyp),
        };
        let mut discard = vec![0u8; skip_len];
        stream.read_exact(&mut discard).await?;

        Ok(Box::new(stream))
    }
}
