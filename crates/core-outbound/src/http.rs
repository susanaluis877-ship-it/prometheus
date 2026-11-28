use crate::{dialer::ProtectedDialer, BoxedStream, OutboundHandler};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use base64::Engine;
use core_config::TargetAddr;
use core_dns::DnsEngine;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct HttpOutbound {
    name: String,
    server: TargetAddr,
    auth_header: Option<String>,
    dialer: Arc<ProtectedDialer>,
    dns: Arc<DnsEngine>,
}

impl HttpOutbound {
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
        let auth_header = username.map(|u| {
            let p = password.unwrap_or_default();
            let b64 =
                base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", u, p));
            format!("Proxy-Authorization: Basic {}\r\n", b64)
        });
        Self {
            name,
            server,
            auth_header,
            dialer,
            dns,
        }
    }
}

#[async_trait]
impl OutboundHandler for HttpOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> &'static str {
        "http"
    }

    fn server_addr(&self) -> Option<&TargetAddr> {
        Some(&self.server)
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let tcp = self
            .dialer
            .dial_tcp_target(&self.server, &self.dns)
            .await
            .with_context(|| format!("连接 HTTP 代理节点 '{}' 失败", self.name))?;
        self.connect_tcp_over_stream(Box::new(tcp), target).await
    }

    async fn connect_tcp_over_stream(
        &self,
        mut stream: BoxedStream,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let authority = target.to_string();
        let auth = self.auth_header.as_deref().unwrap_or("");
        let req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n{auth}\r\n"
        );
        stream.write_all(req.as_bytes()).await?;

        let mut resp_buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while !resp_buf.ends_with(b"\r\n\r\n") {
            if resp_buf.len() >= 8192 {
                bail!("HTTP CONNECT 响应头过长");
            }
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                bail!("HTTP 代理在完成 CONNECT 握手前关闭连接");
            }
            resp_buf.push(byte[0]);
        }

        let header_str = String::from_utf8_lossy(&resp_buf);
        let status_line = header_str.lines().next().unwrap_or("");
        if !status_line.contains(" 200") {
            bail!("HTTP CONNECT 被上游代理拒绝: {}", status_line);
        }

        Ok(Box::new(stream))
    }
}
