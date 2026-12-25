import Foundation
import NetworkExtension
import os.log

/// Native iOS `NEPacketTunnelProvider` powered by Prometheus's Rust core (`PrometheusCore.xcframework`).
///
/// Architecture:
/// - Shares `config.yaml`, `fakeip-cache.json`, `tunnel.log`, and `rulesets/` via the App Group container.
/// - Applies `NEPacketTunnelNetworkSettings` directly from Rust's Fake-IP pool (`198.18.0.1/15`,
///   DNS `198.18.0.2`, default IPv4 route, RFC1918 LAN excludedRoutes).
/// - Pumps L3 packets bidirectionally in autoreleasepool-guarded batches between `packetFlow` and Rust's
///   `netstack-smoltcp` stack to stay comfortably within iOS's 50 MB extension Jetsam budget.
/// - Handles live JSON RPCs + `tunnel_diagnostics` from the foreground SwiftUI app over `handleAppMessage`.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "com.prometheus.router.tunnel", category: "PacketTunnel")
    private let rpcQueue = DispatchQueue(label: "com.prometheus.tunnel.rpc", qos: .userInitiated)
    private var bridge: PrometheusBridge?
    private var isReadingPackets = false
    private var startedAt = Date()
    private var heartbeatTimer: DispatchSourceTimer?
    private var lastLoggedMemMB: Double = 0
    private var heartbeatTicks = 0

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let configPath = PrometheusConstants.sharedConfigFileURL().path
        startedAt = Date()
        PrometheusDiagnostics.appendLog(file: "tunnel.log", message: "startTunnel begin (config=\(configPath))")
        logger.info("Starting Prometheus PacketTunnel with config: \(configPath, privacy: .public)")

        do {
            let newBridge = try PrometheusBridge(configPath: configPath)
            PrometheusDiagnostics.appendLog(file: "tunnel.log", message: "Rust engine initialized")
            let params: TunnelParams = try newBridge.callRPC(["op": "tunnel_params"])

            let settings = buildNetworkSettings(params: params)
            setTunnelNetworkSettings(settings) { [weak self] error in
                guard let self else {
                    newBridge.close()
                    completionHandler(error)
                    return
                }
                if let error {
                    PrometheusDiagnostics.appendLog(
                        file: "tunnel.log",
                        message: "setTunnelNetworkSettings FAILED: \(error.localizedDescription)"
                    )
                    self.logger.error("Failed to apply tunnel network settings: \(error.localizedDescription, privacy: .public)")
                    newBridge.close()
                    completionHandler(error)
                    return
                }

                do {
                    try newBridge.startTunnel(mtu: params.mtu) { [weak self] packets, protos in
                        self?.packetFlow.writePackets(packets, withProtocols: protos)
                    }
                    self.bridge = newBridge
                    self.isReadingPackets = true
                    self.readPacketsLoop()
                    self.startHeartbeatTimer()
                    PrometheusDiagnostics.appendLog(
                        file: "tunnel.log",
                        message: "PacketTunnel RUNNING (GW=\(params.gateway_ip), DNS=\(params.dns_server_ip), MTU=\(params.mtu))"
                    )
                    self.logger.info("Prometheus PacketTunnel running (GW=\(params.gateway_ip, privacy: .public), DNS=\(params.dns_server_ip, privacy: .public), MTU=\(params.mtu))")
                    completionHandler(nil)
                } catch {
                    PrometheusDiagnostics.appendLog(
                        file: "tunnel.log",
                        message: "startTunnel netstack FAILED: \(error.localizedDescription)"
                    )
                    self.logger.error("Failed to start Rust netstack tunnel: \(error.localizedDescription, privacy: .public)")
                    newBridge.close()
                    completionHandler(error)
                }
            }
        } catch {
            PrometheusDiagnostics.appendLog(
                file: "tunnel.log",
                message: "Rust engine init FAILED: \(error.localizedDescription)"
            )
            logger.error("Failed to initialize Prometheus Rust engine: \(error.localizedDescription, privacy: .public)")
            completionHandler(error)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        let reasonStr = PrometheusDiagnostics.describeStopReason(reason)
        PrometheusDiagnostics.appendLog(file: "tunnel.log", message: "stopTunnel reason=\(reasonStr)")
        logger.info("Stopping Prometheus PacketTunnel (reason=\(reasonStr, privacy: .public))")
        stopHeartbeatTimer()
        isReadingPackets = false
        let current = bridge
        bridge = nil
        rpcQueue.async {
            current?.stopTunnel()
            current?.close()
            PrometheusDiagnostics.appendLog(file: "tunnel.log", message: "stopTunnel completed")
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }

        // Fast-path lightweight Swift diagnostics RPC without blocking on Rust
        if let obj = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
           let op = obj["op"] as? String,
           op == "tunnel_diagnostics" {
            let mem = PrometheusDiagnostics.currentFootprintMB()
            let uptime = max(0, Int(Date().timeIntervalSince(startedAt)))
            let payload: [String: Any] = [
                "ok": true,
                "data": [
                    "memory_mb": (mem * 10.0).rounded() / 10.0,
                    "pid": Int(getpid()),
                    "uptime_sec": uptime,
                ],
            ]
            let reply = (try? JSONSerialization.data(withJSONObject: payload))
                ?? Data(#"{"ok":false,"error":"diagnostics encode failed"}"#.utf8)
            completionHandler(reply)
            return
        }

        rpcQueue.async { [weak self] in
            guard let self, let activeBridge = self.bridge else {
                completionHandler(Data(#"{"ok":false,"error":"VPN 隧道尚未就绪"}"#.utf8))
                return
            }
            let reply = activeBridge.callRawRPC(messageData)
            completionHandler(reply)
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        PrometheusDiagnostics.appendLog(file: "tunnel.log", message: "system sleep")
        completionHandler()
    }

    override func wake() {
        PrometheusDiagnostics.appendLog(file: "tunnel.log", message: "system wake")
    }

    private func startHeartbeatTimer() {
        stopHeartbeatTimer()
        lastLoggedMemMB = PrometheusDiagnostics.currentFootprintMB()
        heartbeatTicks = 0
        let timer = DispatchSource.makeTimerSource(queue: rpcQueue)
        timer.schedule(deadline: .now() + 15, repeating: 15, leeway: .seconds(2))
        timer.setEventHandler { [weak self] in
            guard let self, self.bridge != nil else { return }
            self.heartbeatTicks += 1
            let mem = PrometheusDiagnostics.currentFootprintMB()
            // Log every 60s or whenever memory jumps by >= 2 MB so we catch any pressure curve early.
            if abs(mem - self.lastLoggedMemMB) >= 2.0 || self.heartbeatTicks % 4 == 0 {
                self.lastLoggedMemMB = mem
                let uptime = max(0, Int(Date().timeIntervalSince(self.startedAt)))
                PrometheusDiagnostics.appendLog(
                    file: "tunnel.log",
                    message: "heartbeat uptime=\(uptime)s"
                )
            }
        }
        heartbeatTimer = timer
        timer.resume()
    }

    private func stopHeartbeatTimer() {
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
    }

    private func readPacketsLoop() {
        guard isReadingPackets else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isReadingPackets, let activeBridge = self.bridge else { return }
            autoreleasepool {
                for pkt in packets where !pkt.isEmpty {
                    activeBridge.injectPacket(pkt)
                }
            }
            self.readPacketsLoop()
        }
    }

    private func buildNetworkSettings(params: TunnelParams) -> NEPacketTunnelNetworkSettings {
        // Use loopback `127.0.0.1` as dummy remote tunnel endpoint so it never collides with
        // our local TUN IP (`198.18.0.1`) or Fake-IP DNS server (`198.18.0.2`).
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: min(max(Int(params.mtu), 1280), 1500))

        let ipv4 = NEIPv4Settings(
            addresses: [params.gateway_ip],
            subnetMasks: [params.subnet_mask]
        )
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // Bypass standard LAN & link-local subnets so AirPlay/Bonjour/home NAS bypass the tunnel cleanly.
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
        ]
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: [params.dns_server_ip])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        return settings
    }
}
