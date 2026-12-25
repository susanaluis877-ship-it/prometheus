import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var showFileImporter = false
    @State private var showPasteYamlSheet = false
    @State private var showDiagnosticsLogSheet = false
    @State private var exportedYAML: String?

    var body: some View {
        NavigationStack {
            Form {
                // Config Sync (Import/Export macOS config.yaml!)
                Section {
                    Button {
                        showFileImporter = true
                    } label: {
                        Label("从「文件」导入 config.yaml", systemImage: "doc.badge.plus")
                    }

                    Button {
                        showPasteYamlSheet = true
                    } label: {
                        Label("粘贴 / 编辑完整 YAML 配置", systemImage: "doc.on.clipboard")
                    }

                    Button {
                        Task {
                            if let yaml = await appState.exportConfigYAML() {
                                UIPasteboard.general.string = yaml
                                exportedYAML = yaml
                                appState.showToast("已复制当前 config.yaml 到剪贴板")
                            }
                        }
                    } label: {
                        Label("复制当前 config.yaml", systemImage: "square.on.square")
                    }

                    if let yaml = exportedYAML {
                        ShareLink(item: yaml, preview: SharePreview("config.yaml")) {
                            Label("隔空投送 / 分享 config.yaml", systemImage: "square.and.arrow.up")
                        }
                    }
                } header: {
                    Text("与 macOS 版配置互通")
                } footer: {
                    Text("可直接把 macOS 端 ~/.config/prometheus/config.yaml 通过隔空投送或 iCloud Drive 导入 iPhone，节点、订阅、跳板与统一分流规则完全通用。")
                }

                // Latency Display Mode
                Section("测速显示口径") {
                    Picker(
                        "延迟口径",
                        selection: Binding(
                            get: { appState.latencyMode },
                            set: { appState.setLatencyMode($0) }
                        )
                    ) {
                        ForEach(LatencyDisplayMode.allCases) { mode in
                            Text(mode.label).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                // Builtin Rulesets
                Section("内置规则库") {
                    if let rs = appState.engineStatus?.builtin_ruleset {
                        LabeledContent("来源", value: rs.source_label)
                        LabeledContent("CN 域名 / 网段", value: "\(rs.geosite_cn_count) / \(rs.geoip_cn_count)")
                        LabeledContent("Apple / 广告", value: "\(rs.apple_cn_count) / \(rs.ads_count)")
                    }
                    Button {
                        Task { await appState.refreshBuiltinRulesets() }
                    } label: {
                        if appState.busyAction == "refresh-rulesets" {
                            HStack {
                                ProgressView().controlSize(.small)
                                Text("正在更新规则库...")
                            }
                        } else {
                            Label("立即校验并更新规则库", systemImage: "arrow.clockwise")
                        }
                    }
                }

                // Diagnostics
                Section("运行时与隧道诊断") {
                    let fallbackVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.0"
                    LabeledContent("内核版本", value: appState.engineStatus?.version ?? fallbackVersion)
                    if let diag = appState.tunnelDiagnostics {
                        LabeledContent("隧道内存占用") {
                            Text(String(format: "%.1f / 50 MB (PID %d)", diag.memory_mb, diag.pid))
                                .font(.footnote.monospacedDigit())
                                .foregroundStyle(diag.memory_mb > 35 ? PrometheusTheme.warning : PrometheusTheme.ok)
                        }
                    }
                    if let lastErr = appState.lastDisconnectError {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("最近断连原因")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(lastErr)
                                .font(.caption2.monospaced())
                                .foregroundStyle(PrometheusTheme.danger)
                        }
                    }
                    Button {
                        showDiagnosticsLogSheet = true
                    } label: {
                        Label("查看隧道诊断日志", systemImage: "doc.text.magnifyingglass")
                    }
                    LabeledContent("App Group", value: PrometheusConstants.appGroupID)
                    LabeledContent("Tunnel ID", value: PrometheusConstants.tunnelBundleID)
                }
            }
            .navigationTitle("偏好与配置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.plainText, .yaml, .data],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                    if let raw = try? String(contentsOf: url, encoding: .utf8) {
                        Task { _ = await appState.importConfigYAML(raw) }
                    } else {
                        appState.showToast("无法读取所选配置文件", isError: true)
                    }
                case .failure(let err):
                    appState.showToast(err.localizedDescription, isError: true)
                }
            }
            .sheet(isPresented: $showPasteYamlSheet) {
                RawYamlEditorSheet()
            }
            .sheet(isPresented: $showDiagnosticsLogSheet) {
                DiagnosticsLogSheet()
            }
        }
    }
}

private struct DiagnosticsLogSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var selectedFile = "tunnel.log"
    @State private var content = ""

    private let files = ["tunnel.log", "app.log", "tunnel-panic.log"]

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("日志文件", selection: $selectedFile) {
                    ForEach(files, id: \.self) { name in
                        Text(name).tag(name)
                    }
                }
                .pickerStyle(.segmented)
                .padding()

                ScrollView {
                    Text(content.isEmpty ? "暂无日志记录" : content)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal)
                        .padding(.bottom, 20)
                }
            }
            .navigationTitle("隧道诊断日志")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        UIPasteboard.general.string = content
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .disabled(content.isEmpty)

                    Button {
                        PrometheusDiagnostics.clearLog(file: selectedFile)
                        reload()
                    } label: {
                        Image(systemName: "trash")
                    }
                }
            }
            .onAppear { reload() }
            .onChange(of: selectedFile) { _, _ in reload() }
        }
    }

    private func reload() {
        content = PrometheusDiagnostics.readLog(file: selectedFile)
    }
}

private struct RawYamlEditorSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var loaded = false

    var body: some View {
        NavigationStack {
            TextEditor(text: $text)
                .font(.caption.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(8)
                .navigationTitle("编辑 / 粘贴 YAML")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { dismiss() }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("校验并应用") {
                            Task {
                                if await appState.importConfigYAML(text) {
                                    dismiss()
                                }
                            }
                        }
                        .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
                .task {
                    guard !loaded else { return }
                    loaded = true
                    if let cur = await appState.exportConfigYAML() {
                        text = cur
                    }
                }
        }
    }
}
