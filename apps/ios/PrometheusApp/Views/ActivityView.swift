import SwiftUI

private enum ActivityFilter: String, CaseIterable, Identifiable {
    case all = "全部"
    case active = "活跃"
    case closed = "已关闭"
    case rejected = "已拦截"
    case failed = "异常"

    var id: String { rawValue }
}

struct ActivityView: View {
    @EnvironmentObject private var appState: AppState
    @State private var filter: ActivityFilter = .all
    @State private var searchText = ""
    @State private var selectedConn: ConnectionRecord?
    @State private var isPaused = false
    @State private var frozenConnections: [ConnectionRecord] = []

    private var sourceConnections: [ConnectionRecord] {
        isPaused ? frozenConnections : appState.connections
    }

    private var filteredConnections: [ConnectionRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return sourceConnections.filter { c in
            switch filter {
            case .all: break
            case .active: if !c.isLive { return false }
            case .closed: if c.status != "closed" { return false }
            case .rejected: if c.status != "rejected" { return false }
            case .failed: if c.status != "error" { return false }
            }
            if !q.isEmpty {
                return c.destination.lowercased().contains(q)
                    || (c.resolved_ip ?? "").lowercased().contains(q)
                    || c.outbound.lowercased().contains(q)
                    || c.matched_rule.lowercased().contains(q)
                    || (c.error_message ?? "").lowercased().contains(q)
            }
            return true
        }
    }

    private var activeCount: Int {
        sourceConnections.filter(\.isLive).count
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                // Horizontal capsule filter bar (matches OutboundsView region chips, never truncates counts)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(ActivityFilter.allCases) { f in
                            filterChip(f)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                }

                if isPaused {
                    HStack(spacing: 6) {
                        Image(systemName: "pause.circle.fill")
                            .foregroundStyle(PrometheusTheme.warning)
                        Text("已暂停实时刷新，方便点击查看与创建规则")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("恢复") {
                            togglePause()
                        }
                        .font(.caption.weight(.semibold))
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 6)
                    .background(PrometheusTheme.warning.opacity(0.08))
                }

                if !appState.isVPNConnected && sourceConnections.isEmpty {
                    ContentUnavailableView(
                        "VPN 未连接",
                        systemImage: "waveform.path.ecg",
                        description: Text("在「概览」页开启 VPN 后，这里将实时显示所有通过 TUN 隧道的网络连接与路由命中详情。")
                    )
                } else if filteredConnections.isEmpty {
                    ContentUnavailableView(
                        "暂无匹配记录",
                        systemImage: "tray",
                        description: Text("当前筛选条件下没有连接记录")
                    )
                } else {
                    List(filteredConnections) { conn in
                        connectionRow(conn)
                            .contentShape(Rectangle())
                            .onTapGesture {
                                selectedConn = conn
                            }
                            .swipeActions(edge: .trailing) {
                                if conn.isLive {
                                    Button(role: .destructive) {
                                        Task { await appState.closeConnection(id: conn.id) }
                                    } label: {
                                        Label("断开", systemImage: "xmark.circle")
                                    }
                                }
                            }
                    }
                    .listStyle(.plain)
                    .refreshable {
                        await appState.refreshAll()
                        if isPaused {
                            frozenConnections = appState.connections
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "过滤域名 / IP / 节点 / 规则 / 报错...")
            .navigationTitle("连接动态")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if appState.isVPNConnected || !sourceConnections.isEmpty {
                        Button {
                            togglePause()
                        } label: {
                            Image(systemName: isPaused ? "play.circle.fill" : "pause.circle")
                        }
                        .accessibilityLabel(isPaused ? "恢复实时刷新" : "暂停实时刷新")
                    }
                    if activeCount > 0 {
                        Button("断开全部") {
                            PrometheusHaptics.impact(.medium)
                            Task { await appState.closeAllConnections() }
                        }
                        .foregroundStyle(PrometheusTheme.danger)
                    }
                }
            }
            .sheet(item: $selectedConn) { conn in
                ConnectionInspectorSheet(conn: conn, topTargets: appState.topLevelTargets)
            }
        }
    }

    private func togglePause() {
        PrometheusHaptics.selection()
        withAnimation(.easeInOut(duration: 0.18)) {
            if isPaused {
                isPaused = false
                frozenConnections = []
            } else {
                frozenConnections = appState.connections
                isPaused = true
            }
        }
    }

    private func filterCount(_ f: ActivityFilter) -> Int {
        switch f {
        case .all: return sourceConnections.count
        case .active: return activeCount
        case .closed: return sourceConnections.filter { $0.status == "closed" }.count
        case .rejected: return sourceConnections.filter { $0.status == "rejected" }.count
        case .failed: return sourceConnections.filter { $0.status == "error" }.count
        }
    }

    private func filterChipTint(_ f: ActivityFilter) -> Color {
        switch f {
        case .all, .closed: return PrometheusTheme.accent
        case .active: return PrometheusTheme.ok
        case .rejected: return PrometheusTheme.warning
        case .failed: return PrometheusTheme.danger
        }
    }

    private func filterChip(_ f: ActivityFilter) -> some View {
        let active = filter == f
        let count = filterCount(f)
        let tint = filterChipTint(f)
        return Button {
            PrometheusHaptics.selection()
            filter = f
        } label: {
            HStack(spacing: 4) {
                Text(f.rawValue)
                if count > 0 {
                    Text("\(count)")
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(
                            active ? Color.white.opacity(0.24) : tint.opacity(0.14),
                            in: Capsule()
                        )
                        .foregroundStyle(active ? .white : tint)
                }
            }
            .font(.caption.weight(active ? .semibold : .regular))
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(active ? tint : Color.secondary.opacity(0.11), in: Capsule())
            .foregroundStyle(active ? .white : .primary)
        }
        .buttonStyle(.plain)
    }

    private func connectionRow(_ c: ConnectionRecord) -> some View {
        let chain = PrometheusFormat.parseOutboundChain(c.outbound)
        let dotColor: Color = {
            switch c.status {
            case "active": return PrometheusTheme.ok
            case "connecting": return PrometheusTheme.accent
            case "rejected": return PrometheusTheme.warning
            case "error": return PrometheusTheme.danger
            default: return .secondary.opacity(0.45)
            }
        }()

        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 7, height: 7)
                Text(c.destination)
                    .font(.subheadline.monospaced().weight(.medium))
                    .lineLimit(1)
                Spacer()
                Text(PrometheusFormat.time24h(c.timestamp_ms))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 6) {
                Text(chain.exit)
                    .font(.caption2.monospaced().weight(.medium))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(outboundColor(c).opacity(0.14), in: Capsule())
                    .foregroundStyle(outboundColor(c))
                    .lineLimit(1)

                if let via = chain.via {
                    Text("经 \(via)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(chain.isRelayFallback ? PrometheusTheme.warning : .secondary)
                        .lineLimit(1)
                }

                Spacer()

                Text("↑\(PrometheusFormat.bytes(c.upload_bytes)) ↓\(PrometheusFormat.bytes(c.download_bytes))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 6) {
                Text(c.matched_rule)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                if let ip = c.resolved_ip {
                    Text("· \(ip)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }
            }

            if c.status == "error", let err = c.error_message, !err.isEmpty {
                Text(err)
                    .font(.caption2)
                    .foregroundStyle(PrometheusTheme.danger)
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 3)
    }

    private func outboundColor(_ c: ConnectionRecord) -> Color {
        if c.status == "rejected" || c.outbound.contains("REJECT") { return PrometheusTheme.warning }
        if c.outbound == "DIRECT" { return PrometheusTheme.ok }
        return PrometheusTheme.accent
    }
}

private struct ConnectionInspectorSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    let conn: ConnectionRecord

    @State private var ruleKind: String
    @State private var rulePattern: String
    @State private var ruleTarget: String

    init(conn: ConnectionRecord, topTargets: [String]) {
        self.conn = conn
        let dest = PrometheusFormat.splitHostPort(conn.destination)
        if dest.isIP {
            _ruleKind = State(initialValue: "IP-CIDR")
            _rulePattern = State(initialValue: "\(dest.host)/32")
        } else {
            _ruleKind = State(initialValue: "DOMAIN-SUFFIX")
            _rulePattern = State(initialValue: PrometheusFormat.extractRootDomain(dest.host))
        }
        // Smart default: if currently DIRECT/REJECT, suggest flipping to primary proxy; otherwise DIRECT
        if conn.outbound == "DIRECT" || conn.outbound.contains("REJECT") {
            let preferredProxy = topTargets.first(where: { $0 != "DIRECT" && $0 != "REJECT" }) ?? "DIRECT"
            _ruleTarget = State(initialValue: preferredProxy)
        } else {
            _ruleTarget = State(initialValue: "DIRECT")
        }
    }

    private func copyText(_ label: String, _ value: String) {
        UIPasteboard.general.string = value
        PrometheusHaptics.impact(.light)
        appState.showToast("已复制\(label)")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("连接详情") {
                    copyableRow(title: "目标地址", value: conn.destination)
                    if let ip = conn.resolved_ip {
                        copyableRow(title: "解析 IP", value: ip)
                    }
                    LabeledContent("状态", value: conn.status)
                    LabeledContent("命中规则") {
                        Text(conn.matched_rule)
                            .font(.caption.monospaced())
                            .multilineTextAlignment(.trailing)
                            .textSelection(.enabled)
                    }
                    LabeledContent("出站链路") {
                        Text(conn.outbound)
                            .font(.caption.monospaced())
                            .multilineTextAlignment(.trailing)
                            .textSelection(.enabled)
                    }
                    LabeledContent("流量", value: "↑ \(PrometheusFormat.bytes(conn.upload_bytes)) · ↓ \(PrometheusFormat.bytes(conn.download_bytes))")
                    if let err = conn.error_message, !err.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("错误详情")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button {
                                    copyText("错误信息", err)
                                } label: {
                                    HStack(spacing: 3) {
                                        Image(systemName: "doc.on.doc")
                                        Text("复制")
                                    }
                                    .font(.caption2)
                                }
                                .buttonStyle(.borderless)
                            }
                            Text(err)
                                .font(.caption.monospaced())
                                .foregroundStyle(conn.status == "error" ? PrometheusTheme.danger : PrometheusTheme.warning)
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }
                    if conn.isLive {
                        Button("断开此连接", role: .destructive) {
                            PrometheusHaptics.impact(.medium)
                            Task {
                                await appState.closeConnection(id: conn.id)
                                dismiss()
                            }
                        }
                    }
                }

                Section("快速创建置顶规则") {
                    Picker("规则类型", selection: $ruleKind) {
                        Text("DOMAIN-SUFFIX").tag("DOMAIN-SUFFIX")
                        Text("DOMAIN").tag("DOMAIN")
                        Text("IP-CIDR").tag("IP-CIDR")
                    }
                    TextField("匹配内容", text: $rulePattern)
                        .font(.footnote.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("出站目标", selection: $ruleTarget) {
                        ForEach(appState.topLevelTargets, id: \.self) { t in
                            Text(t).tag(t)
                        }
                    }
                    Button("置顶保存并立即生效") {
                        PrometheusHaptics.notify(.success)
                        Task {
                            await appState.pinRuleFromConnection(
                                kind: ruleKind,
                                pattern: rulePattern,
                                target: ruleTarget
                            )
                            dismiss()
                        }
                    }
                    .disabled(rulePattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .navigationTitle("连接详情")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func copyableRow(title: String, value: String) -> some View {
        HStack(spacing: 8) {
            Text(title)
            Spacer()
            Text(value)
                .font(.footnote.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .lineLimit(1)
                .truncationMode(.middle)
            Button {
                copyText(title, value)
            } label: {
                Image(systemName: "doc.on.doc")
                    .font(.caption)
                    .foregroundStyle(PrometheusTheme.accent)
            }
            .buttonStyle(.borderless)
        }
    }
}
