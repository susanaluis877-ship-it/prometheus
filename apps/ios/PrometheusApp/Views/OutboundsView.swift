import SwiftUI

struct OutboundsView: View {
    @EnvironmentObject private var appState: AppState
    @State private var showAddSubscription = false
    @State private var showImportURI = false
    @State private var showQRScanner = false
    @State private var editingNode: OutboundNode?

    private var subscriptions: [SubscriptionConfig] {
        appState.config?.subscriptions ?? []
    }

    private var standaloneNodes: [OutboundNode] {
        appState.config?.outbounds ?? []
    }

    var body: some View {
        NavigationStack {
            List {
                // Subscriptions
                Section {
                    if subscriptions.isEmpty {
                        Text("暂无订阅，点击右上角「+」导入 Clash / Base64 订阅链接")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(subscriptions) { sub in
                            NavigationLink {
                                SubscriptionDetailView(subscriptionID: sub.id)
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "square.stack.3d.up.fill")
                                        .font(.title3)
                                        .foregroundStyle(PrometheusTheme.accent)
                                        .frame(width: 28)

                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 6) {
                                            Text(sub.name)
                                                .font(.body.weight(.medium))
                                            if let detour = sub.detour, !detour.isEmpty {
                                                Text("经 \(detour)")
                                                    .font(.caption2)
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(PrometheusTheme.accent.opacity(0.12), in: Capsule())
                                                    .foregroundStyle(PrometheusTheme.accent)
                                            }
                                        }
                                        let activeDefault = appState.engineStatus?.sub_active_defaults[sub.id]
                                            ?? sub.selected_node
                                            ?? "自动优选"
                                        Text("\(sub.nodes.count) 节点 · 当前出口: \(activeDefault)")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                }
                                .padding(.vertical, 2)
                            }
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    Task { await appState.deleteSubscription(id: sub.id) }
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                                Button {
                                    Task { await appState.refreshSubscription(id: sub.id) }
                                } label: {
                                    Label("刷新", systemImage: "arrow.clockwise")
                                }
                                .tint(PrometheusTheme.accent)
                            }
                        }
                    }
                } header: {
                    Text("订阅项目 (\(subscriptions.count))")
                }

                // Standalone Nodes
                Section {
                    if standaloneNodes.isEmpty {
                        Text("暂无自建节点，支持粘贴 vless:// / trojan:// / ss:// / socks5:// 链接导入")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(standaloneNodes) { node in
                            let telKey = "top::\(node.name)"
                            let tel = appState.engineStatus?.node_telemetry[telKey]
                            let ms = tel?.displayLatency(mode: appState.latencyMode)

                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        Text(node.name)
                                            .font(.body.weight(.medium))
                                            .lineLimit(1)
                                        Text(node.protocolBadge)
                                            .font(.caption2.monospaced())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(.secondary.opacity(0.14), in: Capsule())
                                            .fixedSize()
                                    }
                                    HStack(spacing: 6) {
                                        Text("\(node.server):\(node.port)")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                        if let detour = node.detour, !detour.isEmpty {
                                            Text("· 跳板 \(detour)")
                                                .font(.caption)
                                                .foregroundStyle(PrometheusTheme.accent)
                                                .lineLimit(1)
                                        } else {
                                            Text("· 点击配置跳板")
                                                .font(.caption2)
                                                .foregroundStyle(.tertiary)
                                                .lineLimit(1)
                                        }
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    PrometheusHaptics.selection()
                                    editingNode = node
                                }

                                Button {
                                    PrometheusHaptics.impact(.light)
                                    Task { await appState.pingOutbound(name: node.name) }
                                } label: {
                                    if appState.busyAction == "ping-\(node.name)" {
                                        ProgressView().controlSize(.small)
                                    } else if let ms {
                                        Text("\(ms) ms")
                                            .font(.caption.monospacedDigit().weight(.medium))
                                            .foregroundStyle(latencyColor(ms))
                                    } else {
                                        Text("测速")
                                            .font(.caption)
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    Task { await appState.deleteStandaloneNode(name: node.name) }
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                    }
                } header: {
                    Text("自建节点 (\(standaloneNodes.count))")
                }
            }
            .navigationTitle("节点与订阅")
            .refreshable {
                await appState.refreshAll()
            }
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        PrometheusHaptics.selection()
                        showQRScanner = true
                    } label: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                    .accessibilityLabel("扫码导入")

                    Menu {
                        Button {
                            showQRScanner = true
                        } label: {
                            Label("扫描二维码导入", systemImage: "qrcode.viewfinder")
                        }
                        Divider()
                        Button {
                            showAddSubscription = true
                        } label: {
                            Label("导入订阅链接", systemImage: "link.badge.plus")
                        }
                        Button {
                            showImportURI = true
                        } label: {
                            Label("粘贴节点链接 (URI)", systemImage: "doc.on.clipboard")
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .fullScreenCover(isPresented: $showQRScanner) {
                QRScannerImportSheet()
            }
            .sheet(isPresented: $showAddSubscription) {
                AddSubscriptionSheet()
            }
            .sheet(isPresented: $showImportURI) {
                ImportNodeURISheet()
            }
            .sheet(item: $editingNode) { node in
                StandaloneNodeDetourSheet(node: node)
            }
        }
    }

    private func latencyColor(_ ms: UInt64) -> Color {
        if ms < 180 { return PrometheusTheme.ok }
        if ms < 450 { return PrometheusTheme.warning }
        return PrometheusTheme.danger
    }
}

// MARK: - Subscription Detail (Nodes by Region, Default Exit, Detour, Stage-2 Rules)

struct SubscriptionDetailView: View {
    @EnvironmentObject private var appState: AppState
    let subscriptionID: String

    @State private var selectedRegion = "ALL"
    @State private var searchText = ""
    @State private var showAddInternalRule = false
    @State private var sortByLatency = false

    private var sub: SubscriptionConfig? {
        appState.config?.subscriptions?.first(where: { $0.id == subscriptionID })
    }

    private var detourCandidates: [String] {
        guard let cfg = appState.config, let sub else { return [] }
        var list = cfg.outbounds.map(\.name)
        list.append(contentsOf: (cfg.subscriptions ?? []).filter { $0.id != sub.id }.map(\.name))
        return list
    }

    var body: some View {
        Group {
            if let sub {
                let regions = groupedRegions(for: sub)
                List {
                    // Subscription Strategy & Actions
                    Section("订阅策略") {
                        Picker(
                            "默认出口",
                            selection: Binding(
                                get: { sub.default_mode },
                                set: { mode in
                                    Task {
                                        await appState.setSubscriptionDefault(
                                            id: sub.id,
                                            mode: mode,
                                            selectedNode: mode == .manual ? (sub.selected_node ?? sub.nodes.first?.name) : nil
                                        )
                                    }
                                }
                            )
                        ) {
                            ForEach(SubDefaultMode.allCases) { m in
                                Text(m.label).tag(m)
                            }
                        }
                        .pickerStyle(.segmented)

                        Picker(
                            "前置跳板 (链式代理)",
                            selection: Binding(
                                get: { sub.detour ?? "" },
                                set: { val in
                                    Task {
                                        await appState.setSubscriptionDetour(
                                            id: sub.id,
                                            detour: val.isEmpty ? nil : val
                                        )
                                    }
                                }
                            )
                        ) {
                            Text("无 (直连订阅服务器)").tag("")
                            ForEach(detourCandidates, id: \.self) { name in
                                Text(name).tag(name)
                            }
                        }

                        HStack(spacing: 10) {
                            Button {
                                PrometheusHaptics.impact(.light)
                                Task { await appState.pingSubscription(id: sub.id) }
                            } label: {
                                HStack(spacing: 5) {
                                    if appState.busyAction == "ping-sub-\(sub.id)" {
                                        ProgressView()
                                            .controlSize(.small)
                                            .tint(.white)
                                    } else {
                                        Image(systemName: "bolt.fill")
                                    }
                                    Text("全部测速")
                                }
                                .font(.subheadline.weight(.medium))
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)

                            Button {
                                PrometheusHaptics.impact(.light)
                                Task { await appState.refreshSubscription(id: sub.id) }
                            } label: {
                                HStack(spacing: 5) {
                                    if appState.busyAction == "sub-\(sub.id)" {
                                        ProgressView()
                                            .controlSize(.small)
                                    } else {
                                        Image(systemName: "arrow.clockwise")
                                    }
                                    Text("更新订阅")
                                }
                                .font(.subheadline.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }

                    // Stage-2 Internal Rules
                    Section {
                        let internalRules = sub.internal_rules ?? []
                        if internalRules.isEmpty {
                            Text("暂无二次分流规则（如指定域名走 REGION:US 或特定节点）")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(internalRules) { ir in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("\(ir.kind), \(ir.pattern)")
                                            .font(.footnote.monospaced())
                                        Text("→ \(ir.target) · 容灾: \(ir.failover == "same-region" ? "同国自动" : "阻断保护")")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                }
                                .swipeActions {
                                    Button(role: .destructive) {
                                        let next = internalRules.filter { $0.id != ir.id }
                                        Task { await appState.saveSubscriptionRules(id: sub.id, rules: next) }
                                    } label: {
                                        Label("删除", systemImage: "trash")
                                    }
                                }
                            }
                        }
                        Button {
                            showAddInternalRule = true
                        } label: {
                            Label("新增订阅内部规则", systemImage: "plus.circle")
                        }
                    } header: {
                        Text("二级分流规则 (\((sub.internal_rules ?? []).count))")
                    }

                    // Region Filter Bar & Nodes
                    Section {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                regionChip(code: "ALL", title: "全部 (\(sub.nodes.count))")
                                ForEach(regions, id: \.code) { rg in
                                    regionChip(code: rg.code, title: "\(PrometheusFormat.countryLabel(rg.code)) (\(rg.nodes.count))")
                                }
                            }
                            .padding(.vertical, 2)
                        }

                        let filteredNodes = visibleNodes(in: sub)
                        ForEach(filteredNodes) { node in
                            let key = "sub::\(sub.id)::\(node.name)"
                            let tel = appState.engineStatus?.node_telemetry[key]
                            let ms = tel?.displayLatency(mode: appState.latencyMode)
                            let isSelected = sub.default_mode == .manual && sub.selected_node == node.name
                            let isAutoWinner = sub.default_mode == .autoFastest && appState.engineStatus?.sub_active_defaults[sub.id] == node.name

                            HStack(spacing: 10) {
                                Image(systemName: isSelected ? "checkmark.circle.fill" : (isAutoWinner ? "bolt.circle.fill" : "circle"))
                                    .foregroundStyle(isSelected ? PrometheusTheme.accent : (isAutoWinner ? PrometheusTheme.ok : .secondary.opacity(0.35)))

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(node.name)
                                        .font(.subheadline)
                                        .lineLimit(1)
                                    HStack(spacing: 6) {
                                        Text(node.protocolBadge)
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                        if let ip = tel?.exit_ip ?? node.exit_ip {
                                            Text("· \(ip)")
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.tertiary)
                                        }
                                    }
                                }
                                Spacer()

                                Button {
                                    PrometheusHaptics.impact(.light)
                                    Task { await appState.pingSubNode(subId: sub.id, nodeName: node.name) }
                                } label: {
                                    if appState.busyAction == "ping-subnode-\(node.name)" {
                                        ProgressView().controlSize(.small)
                                    } else if let ms {
                                        Text("\(ms) ms")
                                            .font(.caption.monospacedDigit().weight(.medium))
                                            .foregroundStyle(ms < 180 ? PrometheusTheme.ok : (ms < 450 ? PrometheusTheme.warning : PrometheusTheme.danger))
                                    } else {
                                        Text("测速")
                                            .font(.caption2)
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                            .contentShape(Rectangle())
                            .onTapGesture {
                                PrometheusHaptics.selection()
                                Task {
                                    await appState.setSubscriptionDefault(
                                        id: sub.id,
                                        mode: .manual,
                                        selectedNode: node.name
                                    )
                                }
                            }
                        }
                    } header: {
                        HStack {
                            Text("节点列表 (\(sub.nodes.count))")
                            Spacer()
                            Button {
                                PrometheusHaptics.selection()
                                withAnimation(.easeInOut(duration: 0.18)) {
                                    sortByLatency.toggle()
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: sortByLatency ? "bolt.fill" : "arrow.up.arrow.down")
                                    Text(sortByLatency ? "按延迟排序" : "默认顺序")
                                }
                                .font(.caption.weight(.medium))
                                .foregroundStyle(sortByLatency ? PrometheusTheme.accent : .secondary)
                                .textCase(nil)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .searchable(text: $searchText, prompt: "搜索节点名或服务器...")
                .refreshable {
                    await appState.refreshAll()
                }
                .navigationTitle(sub.name)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar(.hidden, for: .tabBar)
                .sheet(isPresented: $showAddInternalRule) {
                    AddSubInternalRuleSheet(sub: sub, regions: regions.map(\.code))
                }
            } else {
                ContentUnavailableView("订阅不存在", systemImage: "exclamationmark.triangle")
            }
        }
    }

    private func regionChip(code: String, title: String) -> some View {
        let active = selectedRegion == code
        return Button(title) {
            selectedRegion = code
        }
        .font(.caption.weight(active ? .semibold : .regular))
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(active ? PrometheusTheme.accent : Color.secondary.opacity(0.12), in: Capsule())
        .foregroundStyle(active ? .white : .primary)
        .buttonStyle(.plain)
    }

    private func groupedRegions(for sub: SubscriptionConfig) -> [(code: String, nodes: [OutboundNode])] {
        var buckets: [String: [OutboundNode]] = [:]
        for n in sub.nodes {
            let tel = appState.engineStatus?.node_telemetry["sub::\(sub.id)::\(n.name)"]
            let cc = PrometheusFormat.inferCountryCode(node: n, telemetry: tel)
            buckets[cc, default: []].append(n)
        }
        let priority = ["HK", "TW", "JP", "SG", "US", "KR", "GB", "DE", "FR", "NL", "CA", "AU"]
        return buckets.map { ($0.key, $0.value) }.sorted { a, b in
            if a.0 == "OTHER" { return false }
            if b.0 == "OTHER" { return true }
            let ia = priority.firstIndex(of: a.0) ?? Int.max
            let ib = priority.firstIndex(of: b.0) ?? Int.max
            if ia != ib { return ia < ib }
            return a.1.count > b.1.count
        }
    }

    private func visibleNodes(in sub: SubscriptionConfig) -> [OutboundNode] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = sub.nodes.filter { node in
            if selectedRegion != "ALL" {
                let tel = appState.engineStatus?.node_telemetry["sub::\(sub.id)::\(node.name)"]
                let cc = PrometheusFormat.inferCountryCode(node: node, telemetry: tel)
                if cc != selectedRegion { return false }
            }
            if !q.isEmpty {
                return node.name.lowercased().contains(q) || node.server.lowercased().contains(q)
            }
            return true
        }
        guard sortByLatency else { return filtered }
        return filtered.sorted { a, b in
            let ma = appState.engineStatus?.node_telemetry["sub::\(sub.id)::\(a.name)"]?.displayLatency(mode: appState.latencyMode) ?? UInt64.max
            let mb = appState.engineStatus?.node_telemetry["sub::\(sub.id)::\(b.name)"]?.displayLatency(mode: appState.latencyMode) ?? UInt64.max
            if ma != mb { return ma < mb }
            return a.name < b.name
        }
    }
}

// MARK: - Sheets for Adding / Editing

private struct AddSubscriptionSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var url = ""
    @State private var name = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("订阅信息") {
                    TextField("订阅 URL (Clash YAML / Base64)", text: $url)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("名称 (可选，留空自动识别)", text: $name)
                }
            }
            .navigationTitle("导入订阅")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        Task {
                            if await appState.importSubscription(url: url, name: name.isEmpty ? nil : name) {
                                dismiss()
                            }
                        }
                    }
                    .disabled(url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || appState.busyAction == "import-sub")
                }
            }
        }
    }
}

private struct ImportNodeURISheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var uri = ""
    @State private var customName = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("节点分享链接") {
                    TextEditor(text: $uri)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 110)
                    TextField("自定义名称 (可选)", text: $customName)
                }
                Section {
                    Text("支持 vless://（含 REALITY / Vision / WS）、trojan://、ss://、socks5://、http://")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("导入节点链接")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        Task {
                            if await appState.importShareURI(uri, customName: customName.isEmpty ? nil : customName) {
                                dismiss()
                            }
                        }
                    }
                    .disabled(uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

private struct StandaloneNodeDetourSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    let node: OutboundNode
    @State private var editedName: String
    @State private var selectedDetour: String

    init(node: OutboundNode) {
        self.node = node
        _editedName = State(initialValue: node.name)
        _selectedDetour = State(initialValue: node.detour ?? "")
    }

    private var candidates: [String] {
        guard let cfg = appState.config else { return [] }
        var list = cfg.outbounds.filter { $0.name != node.name }.map(\.name)
        list.append(contentsOf: (cfg.subscriptions ?? []).map(\.name))
        return list
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("节点属性") {
                    TextField("名称", text: $editedName)
                    LabeledContent("协议", value: node.protocolBadge)
                    LabeledContent("地址", value: "\(node.server):\(node.port)")
                }
                Section("链式代理前置跳板") {
                    Picker("前置跳板", selection: $selectedDetour) {
                        Text("无 (直连服务器)").tag("")
                        ForEach(candidates, id: \.self) { c in
                            Text(c).tag(c)
                        }
                    }
                }
            }
            .navigationTitle("编辑节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        var updated = node
                        updated.name = editedName.trimmingCharacters(in: .whitespacesAndNewlines)
                        updated.detour = selectedDetour.isEmpty ? nil : selectedDetour
                        Task {
                            if await appState.upsertStandaloneNode(updated, originalName: node.name) {
                                dismiss()
                            }
                        }
                    }
                    .disabled(editedName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

private struct AddSubInternalRuleSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    let sub: SubscriptionConfig
    let regions: [String]

    @State private var kind = "DOMAIN-SUFFIX"
    @State private var pattern = ""
    @State private var target = "AUTO"
    @State private var failover = "same-region"

    var body: some View {
        NavigationStack {
            Form {
                Section("匹配条件") {
                    Picker("规则类型", selection: $kind) {
                        Text("DOMAIN-SUFFIX").tag("DOMAIN-SUFFIX")
                        Text("DOMAIN").tag("DOMAIN")
                        Text("DOMAIN-KEYWORD").tag("DOMAIN-KEYWORD")
                        Text("IP-CIDR").tag("IP-CIDR")
                    }
                    TextField("域名或 CIDR (如 claude.ai)", text: $pattern)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section("订阅内部出口") {
                    Picker("目标出口", selection: $target) {
                        Text("全订阅最快 (AUTO)").tag("AUTO")
                        ForEach(regions.filter { $0 != "OTHER" }, id: \.self) { cc in
                            Text("\(PrometheusFormat.countryLabel(cc)) 自动优选 (REGION:\(cc))").tag("REGION:\(cc)")
                        }
                        ForEach(sub.nodes) { n in
                            Text(n.name).tag(n.name)
                        }
                    }
                    Picker("节点离线策略", selection: $failover) {
                        Text("同国自动容灾").tag("same-region")
                        Text("阻断保护 (REJECT)").tag("reject")
                    }
                }
            }
            .navigationTitle("新增内部规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let newRule = SubInternalRule(
                            id: "",
                            kind: kind,
                            pattern: pattern.trimmingCharacters(in: .whitespacesAndNewlines),
                            target: target,
                            target_country: nil,
                            failover: target.hasPrefix("REGION:") ? "same-region" : failover,
                            target_offline: false
                        )
                        let updated = [newRule] + (sub.internal_rules ?? [])
                        Task {
                            await appState.saveSubscriptionRules(id: sub.id, rules: updated)
                            dismiss()
                        }
                    }
                    .disabled(pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}
