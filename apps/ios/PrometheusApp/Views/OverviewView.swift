import NetworkExtension
import SwiftUI

struct OverviewView: View {
    @EnvironmentObject private var appState: AppState
    @State private var showSettings = false

    private var statusLabel: String {
        switch appState.vpnStatus {
        case .connected: return "已连接 · TUN 接管中"
        case .connecting: return "正在建立隧道..."
        case .reasserting: return "正在重连..."
        case .disconnecting: return "正在断开..."
        case .disconnected, .invalid: return "未连接"
        @unknown default: return "未连接"
        }
    }

    private var statusColor: Color {
        switch appState.vpnStatus {
        case .connected: return PrometheusTheme.ok
        case .connecting, .reasserting, .disconnecting: return PrometheusTheme.warning
        default: return .secondary
        }
    }

    var body: some View {
        NavigationStack {
            List {
                // Hero VPN Power Control
                Section {
                    VStack(spacing: 16) {
                        HStack(alignment: .center, spacing: 14) {
                            ZStack {
                                Circle()
                                    .fill(statusColor.opacity(0.14))
                                    .frame(width: 52, height: 52)
                                Image(systemName: appState.isVPNConnected ? "shield.lefthalf.filled.badge.checkmark" : "power")
                                    .font(.title2.weight(.semibold))
                                    .foregroundStyle(appState.isVPNConnected ? PrometheusTheme.ok : PrometheusTheme.accent)
                            }

                            VStack(alignment: .leading, spacing: 4) {
                                Text(statusLabel)
                                    .font(.headline)
                                if let cfg = appState.config {
                                    let subCount = cfg.subscriptions?.count ?? 0
                                    let nodeCount = cfg.outbounds.count
                                    Text("\(subCount) 个订阅 · \(nodeCount) 个自建节点 · \(cfg.rules.count) 条规则")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Spacer()

                            Button {
                                PrometheusHaptics.impact(.medium)
                                Task { await appState.toggleVPN() }
                            } label: {
                                if appState.isTogglingVPN || appState.isVPNTransitioning {
                                    ProgressView()
                                        .frame(width: 54, height: 32)
                                } else {
                                    Text(appState.isVPNConnected ? "断开" : "连接")
                                        .font(.subheadline.weight(.semibold))
                                        .frame(minWidth: 58)
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(appState.isVPNConnected ? PrometheusTheme.danger : PrometheusTheme.accent)
                            .disabled(appState.isTogglingVPN)
                        }

                        // Real-time Traffic Telemetry Strip
                        let traffic = appState.engineStatus?.traffic
                        HStack(spacing: 0) {
                            telemetryCell(
                                title: "上传速率",
                                value: PrometheusFormat.speed(traffic?.upload_speed ?? 0),
                                sub: "总计 \(PrometheusFormat.bytes(traffic?.upload_total ?? 0))"
                            )
                            Divider().frame(height: 30)
                            telemetryCell(
                                title: "下载速率",
                                value: PrometheusFormat.speed(traffic?.download_speed ?? 0),
                                sub: "总计 \(PrometheusFormat.bytes(traffic?.download_total ?? 0))"
                            )
                            Divider().frame(height: 30)
                            telemetryCell(
                                title: "活跃连接",
                                value: "\(traffic?.active_connections ?? 0)",
                                sub: appState.tunnelDiagnostics.map { String(format: "内存 %.1f MB", $0.memory_mb) }
                                    ?? appState.engineStatus?.tun_interface
                                    ?? "待机"
                            )
                        }
                        .padding(.top, 4)

                        if !appState.isVPNConnected, let errMsg = appState.lastDisconnectError {
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(PrometheusTheme.warning)
                                    .font(.caption)
                                Text("上次断连原因: \(errMsg)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .padding(8)
                            .background(PrometheusTheme.warning.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                    .padding(.vertical, 6)
                }

                // Routing Mode Section
                Section("路由模式") {
                    Picker(
                        "路由模式",
                        selection: Binding(
                            get: { appState.engineStatus?.mode ?? appState.config?.mode ?? .rule },
                            set: { newMode in
                                PrometheusHaptics.selection()
                                Task { await appState.setRoutingMode(newMode) }
                            }
                        )
                    ) {
                        ForEach(RoutingMode.allCases) { mode in
                            Text(mode.label).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .padding(.vertical, 4)

                    if (appState.engineStatus?.mode ?? appState.config?.mode) == .global {
                        Picker(
                            "全局出站",
                            selection: Binding(
                                get: { appState.engineStatus?.selected_global ?? appState.config?.selected_global ?? "DIRECT" },
                                set: { target in
                                    Task { await appState.setRoutingMode(.global, selectedGlobal: target) }
                                }
                            )
                        ) {
                            ForEach(appState.topLevelTargets, id: \.self) { target in
                                Text(target).tag(target)
                            }
                        }
                    }
                }

                // Actionable Failover Events (only visible when unresolved alerts exist)
                if !appState.unresolvedEvents.isEmpty {
                    Section("容灾告警 (\(appState.unresolvedEvents.count))") {
                        ForEach(appState.unresolvedEvents) { evt in
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .foregroundStyle(evt.kind == "relay-fallback-direct" ? PrometheusTheme.warning : PrometheusTheme.danger)
                                    Text(evt.rule_expr)
                                        .font(.subheadline.monospaced().weight(.medium))
                                    Spacer()
                                    if evt.blocked_hits > 0 {
                                        Text("\(evt.blocked_hits) 次")
                                            .font(.caption2.monospaced())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(PrometheusTheme.warning.opacity(0.15), in: Capsule())
                                    }
                                }
                                Text(evt.message)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)

                                HStack(spacing: 10) {
                                    if evt.kind == "relay-fallback-direct" {
                                        Button("重试跳板") {
                                            Task { await appState.retryRelayEvent(id: evt.id) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                    } else {
                                        Button("开启同国自动容灾") {
                                            Task { await appState.enableSameRegionForEvent(id: evt.id) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                    }
                                    Button("已知晓") {
                                        Task { await appState.dismissEvent(id: evt.id) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                // Quick Config Summary (tappable shortcuts to corresponding tabs)
                if let cfg = appState.config {
                    Section("配置摘要") {
                        Button {
                            PrometheusHaptics.selection()
                            appState.selectedTab = 2
                        } label: {
                            HStack(spacing: 8) {
                                Text("兜底路由")
                                    .foregroundStyle(.primary)
                                Spacer(minLength: 8)
                                let finalTarget = cfg.rules.map(ParsedTopRule.parse).first(where: \.isFinal)?.target ?? "DIRECT"
                                Text(finalTarget)
                                    .font(.footnote.monospaced())
                                    .foregroundStyle(finalTarget == "DIRECT" ? PrometheusTheme.ok : PrometheusTheme.accent)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        Button {
                            PrometheusHaptics.selection()
                            appState.selectedTab = 2
                        } label: {
                            HStack(spacing: 8) {
                                Text("内置规则组")
                                    .foregroundStyle(.primary)
                                Spacer(minLength: 8)
                                Text("已启用 \(cfg.effectiveBuiltinRules.enabledCount) / 6 项")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        if let firstSub = cfg.subscriptions?.first {
                            Button {
                                PrometheusHaptics.selection()
                                appState.selectedTab = 1
                            } label: {
                                HStack(spacing: 8) {
                                    Text(firstSub.name)
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    Spacer(minLength: 8)
                                    let activeExit = appState.engineStatus?.sub_active_defaults[firstSub.id]
                                        ?? firstSub.selected_node
                                        ?? "自动优选"
                                    Text(activeExit)
                                        .font(.footnote.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                    Image(systemName: "chevron.right")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }

                        LabeledContent("Fake-IP 网段") {
                            Text(cfg.inbound.tun.fake_ip_range)
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Prometheus")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showSettings = true
                    } label: {
                        Image(systemName: "gearshape")
                    }
                }
            }
            .refreshable {
                await appState.refreshAll()
            }
            .sheet(isPresented: $showSettings) {
                SettingsView()
            }
        }
    }

    private func telemetryCell(title: String, value: String, sub: String) -> some View {
        VStack(spacing: 3) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.monospacedDigit().weight(.semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(sub)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
    }
}
