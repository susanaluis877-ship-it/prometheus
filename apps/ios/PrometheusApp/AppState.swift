import Foundation
import NetworkExtension
import SwiftUI

/// Central iOS coordinator bridging `NETunnelProviderManager` (system VPN lifecycle) with
/// Prometheus's unified Rust JSON RPC:
/// - When VPN is connected: routes all RPCs to the live `PacketTunnelProvider` via `sendProviderMessage`
///   (zero duplicate Rust engines in memory, real-time traffic & connection streaming).
/// - When VPN is disconnected: uses a lightweight local `PrometheusBridge` on the exact same
///   App Group `config.yaml` so users can configure nodes, subscriptions, rules, and import YAML offline.
@MainActor
final class AppState: ObservableObject {
    @Published var selectedTab: Int = 0
    @Published var vpnStatus: NEVPNStatus = .disconnected
    @Published var engineStatus: EngineStatus?
    @Published var config: AppConfigDTO?
    @Published var connections: [ConnectionRecord] = []
    @Published var events: [RouterEvent] = []
    @Published var latencyMode: LatencyDisplayMode = .balanced
    @Published var isTogglingVPN = false
    @Published var busyAction: String?
    @Published var bannerMessage: (isError: Bool, text: String)?
    @Published var lastDisconnectError: String?
    @Published var tunnelDiagnostics: TunnelDiagnosticsDTO?

    private var tunnelManager: NETunnelProviderManager?
    private var localBridge: PrometheusBridge?
    private let localQueue = DispatchQueue(label: "com.prometheus.app.localrpc", qos: .userInitiated)
    private var statusObserver: NSObjectProtocol?
    private var pollTask: Task<Void, Never>?
    private var isAppActive = true
    private var didUserRequestDisconnect = false

    var isVPNConnected: Bool {
        vpnStatus == .connected
    }

    var isVPNTransitioning: Bool {
        vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting
    }

    var unresolvedEvents: [RouterEvent] {
        events.filter { !$0.resolved }
    }

    var topLevelTargets: [String] {
        config?.allTopLevelTargets ?? ["DIRECT", "REJECT"]
    }

    deinit {
        pollTask?.cancel()
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        localBridge?.close()
    }

    func bootstrap() async {
        if let saved = UserDefaults.standard.string(forKey: "prometheus_latency_mode"),
           let mode = LatencyDisplayMode(rawValue: saved) {
            latencyMode = mode
        }

        await loadOrPrepareTunnelManager()
        observeVPNStatus()
        if let conn = tunnelManager?.connection, conn.status == .disconnected {
            await fetchAndRecordLastDisconnectError(for: conn)
        }
        await refreshAll()
        startPollingLoop()
    }

    func handleScenePhaseChange(_ phase: ScenePhase) {
        switch phase {
        case .active:
            isAppActive = true
            PrometheusDiagnostics.appendLog(file: "app.log", message: "scenePhase -> active (vpn=\(PrometheusDiagnostics.describeVPNStatus(vpnStatus)))")
            Task { @MainActor in
                await loadOrPrepareTunnelManager()
                if let conn = tunnelManager?.connection, conn.status == .disconnected {
                    await fetchAndRecordLastDisconnectError(for: conn)
                }
                startPollingLoop()
                await refreshAll()
            }
        case .inactive:
            isAppActive = false
            pollTask?.cancel()
            pollTask = nil
        case .background:
            isAppActive = false
            pollTask?.cancel()
            pollTask = nil
            PrometheusDiagnostics.appendLog(file: "app.log", message: "scenePhase -> background (vpn=\(PrometheusDiagnostics.describeVPNStatus(vpnStatus)))")
        @unknown default:
            break
        }
    }

    func setLatencyMode(_ mode: LatencyDisplayMode) {
        latencyMode = mode
        UserDefaults.standard.set(mode.rawValue, forKey: "prometheus_latency_mode")
    }

    func showToast(_ text: String, isError: Bool = false) {
        bannerMessage = (isError, text)
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_600_000_000)
            if self?.bannerMessage?.text == text {
                self?.bannerMessage = nil
            }
        }
    }

    // MARK: - VPN Lifecycle

    private func loadOrPrepareTunnelManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == PrometheusConstants.tunnelBundleID
            }) ?? managers.first {
                tunnelManager = existing
                vpnStatus = existing.connection.status
            } else {
                vpnStatus = .disconnected
            }
        } catch {
            // Expected in iOS Simulator where NetworkExtension preferences aren't active.
            vpnStatus = .disconnected
        }
    }

    private func ensureConfiguredTunnelManager() async throws -> NETunnelProviderManager {
        let manager: NETunnelProviderManager
        if let existing = tunnelManager {
            manager = existing
        } else {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first ?? NETunnelProviderManager()
        }

        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = PrometheusConstants.tunnelBundleID
        proto.serverAddress = "Prometheus"
        proto.disconnectOnSleep = false
        proto.includeAllNetworks = false
        proto.excludeLocalNetworks = true
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Prometheus"
        manager.isEnabled = true

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        tunnelManager = manager
        return manager
    }

    private func observeVPNStatus() {
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let self,
                  let conn = notification.object as? NEVPNConnection else { return }
            let newStatus = conn.status
            Task { @MainActor in
                let prevStatus = self.vpnStatus
                self.vpnStatus = newStatus
                PrometheusDiagnostics.appendLog(
                    file: "app.log",
                    message: "VPN status \(PrometheusDiagnostics.describeVPNStatus(prevStatus)) -> \(PrometheusDiagnostics.describeVPNStatus(newStatus)) (active=\(self.isAppActive))"
                )
                if newStatus == .connected {
                    self.lastDisconnectError = nil
                    self.didUserRequestDisconnect = false
                    self.releaseLocalBridge()
                    if self.isAppActive {
                        await self.refreshAll()
                    }
                } else if newStatus == .disconnected {
                    self.connections = []
                    self.tunnelDiagnostics = nil
                    if !self.didUserRequestDisconnect {
                        await self.fetchAndRecordLastDisconnectError(for: conn)
                    }
                    self.didUserRequestDisconnect = false
                    if self.isAppActive {
                        await self.refreshAll()
                    }
                }
            }
        }
    }

    private func fetchAndRecordLastDisconnectError(for connection: NEVPNConnection) async {
        let err: Error? = await withCheckedContinuation { cont in
            connection.fetchLastDisconnectError { error in
                cont.resume(returning: error)
            }
        }
        if let nsErr = err as NSError? {
            let summary = "\(nsErr.domain) (\(nsErr.code)): \(nsErr.localizedDescription)"
            lastDisconnectError = summary
            PrometheusDiagnostics.appendLog(file: "app.log", message: "lastDisconnectError = \(summary)")
        }
    }

    func toggleVPN() async {
        guard !isTogglingVPN else { return }
        isTogglingVPN = true
        defer { isTogglingVPN = false }

        if isVPNConnected || vpnStatus == .connecting {
            didUserRequestDisconnect = true
            tunnelManager?.connection.stopVPNTunnel()
            return
        }

        do {
            lastDisconnectError = nil
            didUserRequestDisconnect = false
            // Release local offline engine so PacketTunnel owns config.yaml & fakeip-cache exclusively.
            releaseLocalBridge()
            let manager = try await ensureConfiguredTunnelManager()
            try manager.connection.startVPNTunnel()
        } catch {
            PrometheusDiagnostics.appendLog(file: "app.log", message: "startVPNTunnel threw: \(error.localizedDescription)")
            showToast("启动 VPN 失败: \(error.localizedDescription)", isError: true)
        }
    }

    // MARK: - Unified RPC Transport (Live Tunnel IPC vs Local Offline Bridge)

    private func releaseLocalBridge() {
        let b = localBridge
        localBridge = nil
        if let b {
            localQueue.async {
                b.close()
            }
        }
    }

    private func getOrCreateLocalBridge() throws -> PrometheusBridge {
        if let b = localBridge {
            return b
        }
        let path = PrometheusConstants.sharedConfigFileURL().path
        let created = try PrometheusBridge(configPath: path)
        localBridge = created
        return created
    }

    func callRPC<T: Decodable>(_ payload: [String: Any], as type: T.Type = T.self) async throws -> T {
        let reqData = try JSONSerialization.data(withJSONObject: payload, options: [])

        if isVPNConnected, let session = tunnelManager?.connection as? NETunnelProviderSession {
            let replyData: Data = try await withCheckedThrowingContinuation { cont in
                do {
                    try session.sendProviderMessage(reqData) { response in
                        if let response {
                            cont.resume(returning: response)
                        } else {
                            cont.resume(throwing: PrometheusBridgeError.rpcFailed("隧道未返回响应"))
                        }
                    }
                } catch {
                    cont.resume(throwing: error)
                }
            }
            return try PrometheusBridge.decodeEnvelope(replyData, as: type)
        }

        // Never spin up a duplicate local Rust engine while the system VPN is actively connecting/reasserting.
        if isVPNTransitioning {
            throw PrometheusBridgeError.rpcFailed("VPN 隧道状态切换中，请稍候")
        }

        let bridge = try getOrCreateLocalBridge()
        let replyData: Data = await withCheckedContinuation { cont in
            localQueue.async {
                cont.resume(returning: bridge.callRawRPC(reqData))
            }
        }
        return try PrometheusBridge.decodeEnvelope(replyData, as: type)
    }

    // MARK: - Polling & Data Sync

    private func startPollingLoop() {
        pollTask?.cancel()
        guard isAppActive else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, self.isAppActive else { break }
                if self.isVPNConnected {
                    await self.refreshLiveTelemetry()
                }
            }
        }
    }

    func refreshAll() async {
        guard !isVPNTransitioning else { return }
        do {
            let st: EngineStatus = try await callRPC(["op": "status"])
            let cfg: AppConfigDTO = try await callRPC(["op": "get_config"])
            let evts: [RouterEvent] = try await callRPC(["op": "events"])
            engineStatus = st
            config = cfg
            events = evts
            if isVPNConnected {
                let conns: [ConnectionRecord] = try await callRPC(["op": "connections"])
                connections = conns
                if let diag: TunnelDiagnosticsDTO = try? await callRPC(["op": "tunnel_diagnostics"]) {
                    tunnelDiagnostics = diag
                }
            }
        } catch {
            // Keep prior state on transient polling errors
        }
    }

    func refreshLiveTelemetry() async {
        guard isAppActive, isVPNConnected else { return }
        do {
            let st: EngineStatus = try await callRPC(["op": "status"])
            let conns: [ConnectionRecord] = try await callRPC(["op": "connections"])
            engineStatus = st
            connections = conns
            if let diag: TunnelDiagnosticsDTO = try? await callRPC(["op": "tunnel_diagnostics"]) {
                tunnelDiagnostics = diag
            }
            if st.unresolved_events != unresolvedEvents.count {
                events = (try? await callRPC(["op": "events"])) ?? events
            }
        } catch {
            // Ignore transient IPC miss during tunnel transitions
        }
    }

    // MARK: - High-Level Actions

    func setRoutingMode(_ mode: RoutingMode, selectedGlobal: String? = nil) async {
        var payload: [String: Any] = ["op": "set_mode", "mode": mode.rawValue]
        if let g = selectedGlobal {
            payload["selected_global"] = g
        }
        do {
            engineStatus = try await callRPC(payload)
            config = try await callRPC(["op": "get_config"])
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func saveRules(_ rules: [String]) async {
        do {
            config = try await callRPC(["op": "set_rules", "rules": rules])
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func saveBuiltinRules(_ builtin: BuiltinRulesConfig) async {
        do {
            let raw = try JSONSerialization.jsonObject(with: JSONEncoder().encode(builtin))
            config = try await callRPC(["op": "set_builtin_rules", "builtin_rules": raw])
            engineStatus = try await callRPC(["op": "status"])
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func refreshBuiltinRulesets() async {
        busyAction = "refresh-rulesets"
        defer { busyAction = nil }
        do {
            let _: BuiltinRulesetStatus = try await callRPC(["op": "refresh_builtin_rulesets"])
            engineStatus = try await callRPC(["op": "status"])
            showToast("内置规则库已更新")
        } catch {
            showToast("更新规则库失败: \(error.localizedDescription)", isError: true)
        }
    }

    func testRule(target: String) async -> RouteDecisionDTO? {
        do {
            return try await callRPC(["op": "test_rule", "target": target])
        } catch {
            showToast(error.localizedDescription, isError: true)
            return nil
        }
    }

    func importShareURI(_ uri: String, customName: String? = nil) async -> Bool {
        busyAction = "import-uri"
        defer { busyAction = nil }
        var payload: [String: Any] = ["op": "import_uri", "uri": uri]
        if let customName, !customName.trimmingCharacters(in: .whitespaces).isEmpty {
            payload["custom_name"] = customName
        }
        do {
            let res: ImportUriResponseDTO = try await callRPC(payload)
            config = res.config
            engineStatus = try await callRPC(["op": "status"])
            showToast("已导入节点「\(res.name)」")
            return true
        } catch {
            showToast(error.localizedDescription, isError: true)
            return false
        }
    }

    func upsertStandaloneNode(_ node: OutboundNode, originalName: String? = nil) async -> Bool {
        busyAction = "save-node"
        defer { busyAction = nil }
        do {
            let encoded = try JSONEncoder().encode(node)
            let obj = try JSONSerialization.jsonObject(with: encoded)
            var payload: [String: Any] = ["op": "upsert_node", "outbound": obj]
            if let originalName { payload["original_name"] = originalName }
            config = try await callRPC(payload)
            engineStatus = try await callRPC(["op": "status"])
            showToast("已保存节点「\(node.name)」")
            return true
        } catch {
            showToast(error.localizedDescription, isError: true)
            return false
        }
    }

    func deleteStandaloneNode(name: String) async {
        do {
            config = try await callRPC(["op": "delete_node", "name": name])
            engineStatus = try await callRPC(["op": "status"])
            showToast("已删除节点「\(name)」")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func importSubscription(url: String, name: String?) async -> Bool {
        busyAction = "import-sub"
        defer { busyAction = nil }
        var payload: [String: Any] = ["op": "import_subscription", "url": url]
        if let name, !name.trimmingCharacters(in: .whitespaces).isEmpty {
            payload["name"] = name
        }
        do {
            let summary: SubscriptionSyncSummaryDTO = try await callRPC(payload)
            config = summary.config
            engineStatus = try await callRPC(["op": "status"])
            showToast("已导入订阅「\(summary.subscription.name)」(\(summary.imported_nodes) 节点)")
            return true
        } catch {
            showToast(error.localizedDescription, isError: true)
            return false
        }
    }

    func refreshSubscription(id: String) async {
        busyAction = "sub-\(id)"
        defer { busyAction = nil }
        do {
            let summary: SubscriptionSyncSummaryDTO = try await callRPC(["op": "refresh_subscription", "id": id])
            config = summary.config
            engineStatus = try await callRPC(["op": "status"])
            showToast("已刷新「\(summary.subscription.name)」(\(summary.imported_nodes) 节点)")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func deleteSubscription(id: String) async {
        do {
            config = try await callRPC(["op": "delete_subscription", "id": id])
            engineStatus = try await callRPC(["op": "status"])
            showToast("已删除订阅")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func setSubscriptionDefault(id: String, mode: SubDefaultMode, selectedNode: String?) async {
        var payload: [String: Any] = ["op": "set_subscription_default", "id": id, "default_mode": mode.rawValue]
        if let selectedNode { payload["selected_node"] = selectedNode }
        do {
            config = try await callRPC(payload)
            engineStatus = try await callRPC(["op": "status"])
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func setSubscriptionDetour(id: String, detour: String?) async {
        var payload: [String: Any] = ["op": "set_subscription_detour", "id": id]
        if let detour, !detour.isEmpty { payload["detour"] = detour }
        do {
            config = try await callRPC(payload)
            engineStatus = try await callRPC(["op": "status"])
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func saveSubscriptionRules(id: String, rules: [SubInternalRule]) async {
        do {
            let encoded = try JSONEncoder().encode(rules)
            let obj = try JSONSerialization.jsonObject(with: encoded)
            config = try await callRPC(["op": "save_subscription_rules", "id": id, "rules": obj])
            engineStatus = try await callRPC(["op": "status"])
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func pingOutbound(name: String) async {
        busyAction = "ping-\(name)"
        defer { busyAction = nil }
        do {
            let res: PingOutboundResponseDTO = try await callRPC(["op": "ping_outbound", "name": name])
            engineStatus = try await callRPC(["op": "status"])
            let ms = latencyMode == .real ? (res.probe.real_latency_ms ?? res.probe.latency_ms) : res.probe.latency_ms
            showToast("\(name): \(ms) ms")
        } catch {
            showToast("\(name) 测速失败: \(error.localizedDescription)", isError: true)
        }
    }

    func pingSubscription(id: String) async {
        busyAction = "ping-sub-\(id)"
        defer { busyAction = nil }
        do {
            let res: PingSubscriptionResponseDTO = try await callRPC(["op": "ping_subscription", "id": id])
            engineStatus = try await callRPC(["op": "status"])
            config = try await callRPC(["op": "get_config"])
            if let winner = res.winner {
                showToast("测速完成，最快节点: \(winner)")
            } else {
                showToast("测速完成")
            }
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func pingSubNode(subId: String, nodeName: String) async {
        busyAction = "ping-subnode-\(nodeName)"
        defer { busyAction = nil }
        do {
            let probe: NodeProbeResult = try await callRPC(["op": "ping_sub_node", "id": subId, "node_name": nodeName])
            engineStatus = try await callRPC(["op": "status"])
            let ms = latencyMode == .real ? (probe.real_latency_ms ?? probe.latency_ms) : probe.latency_ms
            showToast("\(nodeName): \(ms) ms")
        } catch {
            showToast("\(nodeName) 测速失败", isError: true)
        }
    }

    func closeConnection(id: UInt64) async {
        do {
            let _: CloseConnResponseDTO = try await callRPC(["op": "close_connection", "id": id])
            await refreshLiveTelemetry()
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func closeAllConnections() async {
        do {
            let _: CloseConnResponseDTO = try await callRPC(["op": "close_all_connections"])
            await refreshLiveTelemetry()
            showToast("已断开全部活跃连接")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func exportConfigYAML() async -> String? {
        do {
            let res: ExportYamlDTO = try await callRPC(["op": "export_config_yaml"])
            return res.yaml
        } catch {
            showToast(error.localizedDescription, isError: true)
            return nil
        }
    }

    func importConfigYAML(_ rawText: String) async -> Bool {
        busyAction = "import-yaml"
        defer { busyAction = nil }
        do {
            config = try await callRPC(["op": "import_config_yaml", "raw_text": rawText])
            engineStatus = try await callRPC(["op": "status"])
            showToast("已导入并热加载 config.yaml")
            return true
        } catch {
            showToast("导入配置失败: \(error.localizedDescription)", isError: true)
            return false
        }
    }

    func pinRuleFromConnection(kind: String, pattern: String, target: String) async {
        guard let cfg = config else { return }
        let cleanKind = kind.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPattern = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanPattern.isEmpty else { return }
        let formatted = "\(cleanKind),\(cleanPattern),\(cleanTarget)"
        let remaining = cfg.rules.filter { raw in
            let p = ParsedTopRule.parse(raw)
            if p.isFinal || p.isBuiltinGroup { return true }
            return !(p.kind == cleanKind && p.pattern.lowercased() == cleanPattern.lowercased())
        }
        await saveRules([formatted] + remaining)
        showToast("已置顶规则: \(formatted)")
    }

    func dismissEvent(id: String) async {
        if let updated: [RouterEvent] = try? await callRPC(["op": "dismiss_event", "id": id]) {
            events = updated
        }
    }

    func retryRelayEvent(id: String) async {
        busyAction = "evt-\(id)"
        defer { busyAction = nil }
        do {
            events = try await callRPC(["op": "retry_relay_event", "id": id])
            showToast("已重试跳板探测")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func enableSameRegionForEvent(id: String) async {
        busyAction = "evt-\(id)"
        defer { busyAction = nil }
        do {
            let res: EventResolveResponseDTO = try await callRPC(["op": "resolve_event_same_region", "id": id])
            config = res.config
            events = res.events
            showToast("已切换为同国家自动容灾")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }
}
