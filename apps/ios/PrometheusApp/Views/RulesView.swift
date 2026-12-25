import SwiftUI

private func isDesktopOnlyProcessRule(_ kind: String) -> Bool {
    kind == "PROCESS-NAME" || kind == "PROCESS-PATH"
}

struct RulesView: View {
    @EnvironmentObject private var appState: AppState
    @State private var builtinExpanded = false
    @State private var showAddRule = false
    @State private var showSimulator = false
    @State private var editingIndex: Int?
    @State private var editMode: EditMode = .inactive
    @State private var searchText = ""

    private var rules: [String] {
        appState.config?.rules ?? ["BUILTIN-GROUP", "FINAL,DIRECT"]
    }

    private var isFiltering: Bool {
        !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var displayedRules: [(offset: Int, raw: String)] {
        let enumerated = Array(rules.enumerated()).map { (offset: $0.offset, raw: $0.element) }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return enumerated }
        return enumerated.filter { item in
            let parsed = ParsedTopRule.parse(item.raw)
            if parsed.isBuiltinGroup {
                return "内置规则组".contains(q) || "builtin".contains(q)
            }
            return item.raw.lowercased().contains(q)
                || parsed.kind.lowercased().contains(q)
                || parsed.pattern.lowercased().contains(q)
                || parsed.target.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if displayedRules.isEmpty {
                        ContentUnavailableView.search(text: searchText)
                    } else {
                        ForEach(displayedRules, id: \.offset) { item in
                            let parsed = ParsedTopRule.parse(item.raw)
                            if parsed.isBuiltinGroup {
                                builtinGroupRow(index: item.offset)
                                    .moveDisabled(isFiltering)
                            } else {
                                standardRuleRow(index: item.offset, parsed: parsed)
                                    .moveDisabled(isFiltering || parsed.isFinal)
                                    .deleteDisabled(parsed.isFinal)
                            }
                        }
                        .onMove(perform: handleMove)
                        .onDelete(perform: handleDelete)
                    }
                } header: {
                    Text(isFiltering ? "匹配到 \(displayedRules.count) 条规则" : "统一匹配管线（从上到下顺序匹配，可拖动调整优先级）")
                } footer: {
                    if !isFiltering {
                        Text("排在「内置规则组」上方的自定义规则将优先覆盖内置规则；本机回环始终最先受保护，FINAL 固定在末尾。macOS 进程类规则在 iOS 端保留配置但自动跳过。")
                    }
                }
            }
            .environment(\.editMode, $editMode)
            .searchable(text: $searchText, prompt: "搜索域名、IP 或出站目标...")
            .refreshable {
                await appState.refreshAll()
            }
            .navigationTitle("分流规则")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(editMode == .active ? "完成" : "排序") {
                        PrometheusHaptics.selection()
                        withAnimation {
                            if editMode != .active {
                                builtinExpanded = false
                                searchText = ""
                            }
                            editMode = (editMode == .active) ? .inactive : .active
                        }
                    }
                    .disabled(isFiltering && editMode != .active)
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        showSimulator = true
                    } label: {
                        Image(systemName: "flask")
                    }
                    Button {
                        showAddRule = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showAddRule) {
                AddTopRuleSheet()
            }
            .sheet(isPresented: $showSimulator) {
                RuleSimulatorSheet()
            }
            .sheet(
                isPresented: Binding(
                    get: { editingIndex != nil },
                    set: { if !$0 { editingIndex = nil } }
                )
            ) {
                if let idx = editingIndex, idx < rules.count {
                    EditTopRuleSheet(index: idx, rawRule: rules[idx])
                }
            }
        }
    }

    @ViewBuilder
    private func builtinGroupRow(index: Int) -> some View {
        let builtin = appState.config?.effectiveBuiltinRules ?? .defaultConfig
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Text("\(index + 1)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.tertiary)
                    .frame(width: 22, alignment: .trailing)

                // Explicit HStack avoids SwiftUI List's default wide-column LabelStyle padding
                HStack(spacing: 4) {
                    Image(systemName: "shield.lefthalf.filled")
                    Text("内置规则组")
                }
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(PrometheusTheme.accent.opacity(0.14), in: Capsule())
                .foregroundStyle(PrometheusTheme.accent)
                .fixedSize()

                VStack(alignment: .leading, spacing: 2) {
                    Text("系统内置分流")
                        .font(.subheadline.weight(.medium))
                        .lineLimit(1)
                    Text("已启用 \(builtin.enabledCount) / 6 项")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Image(systemName: builtinExpanded ? "chevron.up" : "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                PrometheusHaptics.selection()
                withAnimation(.easeInOut(duration: 0.2)) {
                    builtinExpanded.toggle()
                }
            }

            if builtinExpanded {
                Divider()
                builtinToggle("局域网与私有地址直连", expr: "PRIVATE-NET · DIRECT", keyPath: \.private_direct)
                builtinToggle("广告与追踪域名拦截", expr: "GEOSITE,ADS · REJECT", keyPath: \.reject_ads)
                builtinToggle("Apple 大陆 CDN / 推送直连", expr: "APPLE-CN & 17/8 · DIRECT", keyPath: \.apple_cn_direct)
                builtinToggle("中国大陆常见域名直连", expr: "GEOSITE,CN · DIRECT", keyPath: \.geosite_cn_direct)
                builtinToggle("中国大陆 IP 网段直连", expr: "GEOIP,CN · no-resolve", keyPath: \.geoip_cn_direct)
                builtinToggle("QUIC (UDP 443) 阻断降级", expr: "PROTOCOL,QUIC · REJECT", keyPath: \.block_quic)

                Divider()
                HStack {
                    if let rs = appState.engineStatus?.builtin_ruleset {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(rs.source_label)
                                .font(.caption.weight(.medium))
                            Text("CN 域名 \(rs.geosite_cn_count) · CN IP \(rs.geoip_cn_count)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button {
                        PrometheusHaptics.impact(.light)
                        Task { await appState.refreshBuiltinRulesets() }
                    } label: {
                        HStack(spacing: 4) {
                            if appState.busyAction == "refresh-rulesets" {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "arrow.clockwise")
                            }
                            Text("更新规则库")
                        }
                        .font(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(.vertical, 4)
        .deleteDisabled(true)
    }

    private func builtinToggle(
        _ title: String,
        expr: String,
        keyPath: WritableKeyPath<BuiltinRulesConfig, Bool>
    ) -> some View {
        let current = appState.config?.effectiveBuiltinRules ?? .defaultConfig
        return Toggle(
            isOn: Binding(
                get: { current[keyPath: keyPath] },
                set: { newVal in
                    var updated = current
                    updated[keyPath: keyPath] = newVal
                    Task { await appState.saveBuiltinRules(updated) }
                }
            )
        ) {
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.footnote.weight(.medium))
                Text(expr).font(.caption2.monospaced()).foregroundStyle(.secondary)
            }
        }
        .tint(PrometheusTheme.accent)
    }

    private func standardRuleRow(index: Int, parsed: ParsedTopRule) -> some View {
        let desktopOnly = isDesktopOnlyProcessRule(parsed.kind)
        return HStack(spacing: 10) {
            Text("\(index + 1)")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.tertiary)
                .frame(width: 22, alignment: .trailing)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(parsed.kind)
                        .font(.caption2.monospaced().weight(.medium))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.secondary.opacity(0.14), in: RoundedRectangle(cornerRadius: 5))
                    if desktopOnly {
                        Text("仅桌面端")
                            .font(.caption2)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(.secondary.opacity(0.10), in: Capsule())
                            .foregroundStyle(.secondary)
                    } else if let opt = parsed.option {
                        Text(opt)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                Text(parsed.isFinal ? "默认兜底路由（未命中流量）" : parsed.pattern)
                    .font(parsed.isFinal ? .footnote : .footnote.monospaced())
                    .foregroundStyle(parsed.isFinal || desktopOnly ? .secondary : .primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .layoutPriority(1)

            Spacer(minLength: 6)

            Text(parsed.target)
                .font(.caption.monospaced().weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(targetColor(parsed.target).opacity(0.14), in: Capsule())
                .foregroundStyle(targetColor(parsed.target))
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: 136, alignment: .trailing)
        }
        .opacity(desktopOnly ? 0.72 : 1.0)
        .contentShape(Rectangle())
        .onTapGesture {
            editingIndex = index
        }
    }

    private func targetColor(_ target: String) -> Color {
        if target == "DIRECT" { return PrometheusTheme.ok }
        if target == "REJECT" { return PrometheusTheme.danger }
        return PrometheusTheme.accent
    }

    private func handleMove(from source: IndexSet, to destination: Int) {
        guard !isFiltering else { return }
        var next = rules
        let finalIdx = next.firstIndex(where: { ParsedTopRule.parse($0).isFinal })
        // Guard: never move FINAL or drop anything after FINAL
        if let f = finalIdx, source.contains(f) { return }
        let clampedDest = finalIdx.map { min(destination, $0) } ?? destination
        next.move(fromOffsets: source, toOffset: clampedDest)
        Task { await appState.saveRules(next) }
    }

    private func handleDelete(at offsets: IndexSet) {
        let visible = displayedRules
        let realOffsets = offsets.compactMap { idx -> Int? in
            guard idx < visible.count else { return nil }
            return visible[idx].offset
        }
        var next = rules
        for realIdx in realOffsets.sorted(by: >) {
            guard realIdx < next.count else { continue }
            let parsed = ParsedTopRule.parse(next[realIdx])
            if !parsed.isFinal && !parsed.isBuiltinGroup {
                next.remove(at: realIdx)
            }
        }
        Task { await appState.saveRules(next) }
    }
}

private struct AddTopRuleSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var kind = "DOMAIN-SUFFIX"
    @State private var pattern = ""
    @State private var target = "DIRECT"

    var body: some View {
        NavigationStack {
            Form {
                Section("规则内容") {
                    Picker("类型", selection: $kind) {
                        Text("DOMAIN-SUFFIX").tag("DOMAIN-SUFFIX")
                        Text("DOMAIN").tag("DOMAIN")
                        Text("DOMAIN-KEYWORD").tag("DOMAIN-KEYWORD")
                        Text("IP-CIDR").tag("IP-CIDR")
                        Text("IP-CIDR6").tag("IP-CIDR6")
                    }
                    TextField("域名或 CIDR 网段", text: $pattern)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("出站策略", selection: $target) {
                        ForEach(appState.topLevelTargets, id: \.self) { t in
                            Text(t).tag(t)
                        }
                    }
                }
                Section {
                    Text("新规则将默认插入「内置规则组」上方以立即生效，随时可在列表内拖动调整顺序。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("添加分流规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("添加") {
                        let cleanPat = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
                        let formatted = "\(kind),\(cleanPat),\(target)"
                        var next = appState.config?.rules ?? ["BUILTIN-GROUP", "FINAL,DIRECT"]
                        let builtinIdx = next.firstIndex(where: { ParsedTopRule.parse($0).isBuiltinGroup })
                        let finalIdx = next.firstIndex(where: { ParsedTopRule.parse($0).isFinal })
                        if let ins = builtinIdx ?? finalIdx {
                            next.insert(formatted, at: ins)
                        } else {
                            next.append(formatted)
                        }
                        PrometheusHaptics.notify(.success)
                        Task {
                            await appState.saveRules(next)
                            dismiss()
                        }
                    }
                    .disabled(pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

private struct EditTopRuleSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    let index: Int
    let isFinal: Bool
    let isDesktopProcess: Bool

    @State private var kind: String
    @State private var pattern: String
    @State private var target: String
    @State private var option: String?

    init(index: Int, rawRule: String) {
        self.index = index
        let parsed = ParsedTopRule.parse(rawRule)
        self.isFinal = parsed.isFinal
        self.isDesktopProcess = isDesktopOnlyProcessRule(parsed.kind)
        _kind = State(initialValue: parsed.kind)
        _pattern = State(initialValue: parsed.pattern)
        _target = State(initialValue: parsed.target)
        _option = State(initialValue: parsed.option)
    }

    var body: some View {
        NavigationStack {
            Form {
                if !isFinal {
                    Section {
                        if isDesktopProcess {
                            LabeledContent("类型") {
                                Text("\(kind)（仅桌面端）")
                                    .font(.footnote.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        } else {
                            Picker("类型", selection: $kind) {
                                Text("DOMAIN-SUFFIX").tag("DOMAIN-SUFFIX")
                                Text("DOMAIN").tag("DOMAIN")
                                Text("DOMAIN-KEYWORD").tag("DOMAIN-KEYWORD")
                                Text("IP-CIDR").tag("IP-CIDR")
                                Text("IP-CIDR6").tag("IP-CIDR6")
                            }
                        }
                        TextField("匹配内容", text: $pattern)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } header: {
                        Text("匹配条件")
                    } footer: {
                        if isDesktopProcess {
                            Text("iOS 系统沙盒不允许按进程分流，该规则仅在 macOS 端生效；保存在此可继续保持双端配置同步。")
                        }
                    }
                }
                Section("出站策略") {
                    Picker("目标出口", selection: $target) {
                        ForEach(appState.topLevelTargets, id: \.self) { t in
                            Text(t).tag(t)
                        }
                    }
                }
            }
            .navigationTitle(isFinal ? "编辑兜底路由" : "编辑规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        var next = appState.config?.rules ?? []
                        guard index < next.count else { dismiss(); return }
                        if isFinal {
                            next[index] = "FINAL,\(target)"
                        } else {
                            let clean = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
                            var line = "\(kind),\(clean),\(target)"
                            if (kind == "IP-CIDR" || kind == "IP-CIDR6"), let opt = option {
                                line += ",\(opt)"
                            }
                            next[index] = line
                        }
                        PrometheusHaptics.notify(.success)
                        Task {
                            await appState.saveRules(next)
                            dismiss()
                        }
                    }
                    .disabled(!isFinal && pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

private struct RuleSimulatorSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var target = "https://claude.ai"
    @State private var result: RouteDecisionDTO?

    var body: some View {
        NavigationStack {
            Form {
                Section("输入测试域名、IP 或 URL") {
                    TextField("如 www.qq.com 或 https://claude.ai", text: $target)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("运行测试") {
                        Task {
                            result = await appState.testRule(target: target)
                        }
                    }
                    .disabled(target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if let result {
                    Section("匹配结果") {
                        LabeledContent("命中规则", value: result.matched_rule)
                        LabeledContent("出站目标", value: result.target)
                    }
                }
            }
            .navigationTitle("规则模拟测试")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}
