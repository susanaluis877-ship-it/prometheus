# Prometheus — Network Routing Client

基于 **Rust + Tauri v2 (React 18 + TypeScript + Tailwind CSS)** 构建的桌面网络路由分流客户端。

## 核心特性

- **双模式流量接管与局域网共享**：
  - **Mixed Inbound (`127.0.0.1:7890` / `0.0.0.0:7890`)**：单端口首字节自动识别 HTTP、HTTPS `CONNECT` 与 SOCKS5，支持一键切换系统代理与局域网共享（`allow_lan` 自动探测局域网 IPv4 并提供防回环保护）。
  - **TUN 全局透明接管 (`utun` + `netstack-smoltcp`)**：用户态 TCP/IP 协议栈接管命令行与全部原生应用流量，内置 `198.18.0.0/15` Fake-IP DNS 劫持与 `AAAA`/`HTTPS` 记录抑制，锁定物理出站网卡防止路由回环。
- **多协议出站（纯 Rust 原生栈）**：
  - `VLESS`（纯 Rust 原生 TLS 1.3 `REALITY` + `xtls-rprx-vision` 流控、标准 `TLS`、`WebSocket` / `WS+TLS`、`Plain TCP`）
  - `Trojan`（TLS / WebSocket）
  - `Shadowsocks`（AEAD: `aes-256-gcm`、`aes-128-gcm`、`chacha20-ietf-poly1305`）
  - `SOCKS5` / `HTTP` / `DIRECT` / `REJECT`
- **两级订阅项目与分流引擎**：
  - 一级分流支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`PROCESS-NAME`、`PROCESS-PATH`、`FINAL`。
  - 订阅作为独立顶层项目封装，内部支持按国家/地区自动优选（`REGION:<CC>`）、全订阅自动最快（`AUTO`）及节点离线阻断/同国家自动容灾。
- **单连接双口径测速**：
  - 单次连接同时采集 **平衡延迟**（复用 Keep-Alive 暖隧道单次往返耗时，剔除首次握手开销）与 **真实延迟**（完整冷启动建连首包耗时），并自动识别节点真实落地 IP 与国家/地区。
- **原生菜单栏托盘与桌面体验**：
  - 内置无边框透明菜单栏托盘弹窗（支持一键切模式、订阅/节点二级下钻、实时速率与最近连接速览、快捷开关）。
  - 支持关闭主窗口退驻托盘、点击 Dock 图标唤醒主窗口、退出时自动回收守护进程并还原系统网络配置。

## 开发与打包

```bash
# 1. 运行全量单元测试
cargo test --workspace --lib

# 2. 启动桌面端开发模式（首次运行前可先执行 npm --prefix apps/desktop run build:daemon）
cd apps/desktop
npm run tauri dev

# 3. 构建独立可分发安装包（自动编译内置 prometheus-daemon sidecar 并生成 .app / .dmg）
cd apps/desktop
npm run tauri build
```
