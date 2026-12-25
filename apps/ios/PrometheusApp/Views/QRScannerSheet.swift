import AVFoundation
import CoreImage
import PhotosUI
import SwiftUI
import UIKit
import Vision

// MARK: - Smart QR Payload Classifier

enum QRImportPayload: Equatable {
    case subscription(url: String, suggestedName: String?)
    case proxyNode(uri: String, protocolBadge: String, hostSummary: String, suggestedName: String?)
    case unsupported(rawPreview: String)

    /// Classifies raw QR code text into either a subscription URL (unwrapping `sub://`, `clash://`,
    /// `shadowrocket://`, `sing-box://`, `surge://` wrappers) or a single proxy node share URI
    /// (`vless://`, `trojan://`, `ss://`, `socks5://`, `http://`).
    static func classify(_ raw: String) -> QRImportPayload {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .unsupported(rawPreview: "")
        }

        let lower = trimmed.lowercased()

        // 1. Direct single-node proxy share URIs
        if lower.hasPrefix("vless://") {
            return makeNodePayload(trimmed, badge: "VLESS")
        }
        if lower.hasPrefix("trojan://") {
            return makeNodePayload(trimmed, badge: "Trojan")
        }
        if lower.hasPrefix("ss://") {
            return makeNodePayload(trimmed, badge: "Shadowsocks")
        }
        if lower.hasPrefix("socks5://") || lower.hasPrefix("socks://") {
            return makeNodePayload(trimmed, badge: "SOCKS5")
        }

        // 2. Shadowrocket / Clash `sub://<base64>[#remark]` subscription wrapper
        if lower.hasPrefix("sub://") {
            let body = String(trimmed.dropFirst(6))
            let parts = body.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
            let b64Part = String(parts[0])
            let remark = parts.count > 1 ? String(parts[1]).removingPercentEncoding?.trimmingCharacters(in: .whitespacesAndNewlines) : nil
            if let decoded = decodeBase64Flexible(b64Part)?.trimmingCharacters(in: .whitespacesAndNewlines),
               decoded.lowercased().hasPrefix("http://") || decoded.lowercased().hasPrefix("https://") {
                return .subscription(url: decoded, suggestedName: remark?.isEmpty == false ? remark : nil)
            }
        }

        // 3. Deep-link subscription wrappers (`clash://install-config?url=...`, `shadowrocket://...`, `sing-box://...`, `surge://...`)
        if lower.hasPrefix("clash://") || lower.hasPrefix("clashmeta://")
            || lower.hasPrefix("sing-box://") || lower.hasPrefix("surge://")
            || lower.hasPrefix("shadowrocket://") {
            if let comps = URLComponents(string: trimmed),
               let items = comps.queryItems,
               let rawURL = items.first(where: { $0.name.lowercased() == "url" })?.value?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawURL.isEmpty {
                let innerURL = rawURL.removingPercentEncoding ?? rawURL
                let name = items.first(where: { $0.name.lowercased() == "name" })?.value?
                    .removingPercentEncoding?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if innerURL.lowercased().hasPrefix("http://") || innerURL.lowercased().hasPrefix("https://") {
                    return .subscription(url: innerURL, suggestedName: name?.isEmpty == false ? name : nil)
                }
            }
            // Handle `shadowrocket://add/sub://<base64>`
            if let range = trimmed.range(of: "sub://", options: .caseInsensitive) {
                return classify(String(trimmed[range.lowerBound...]))
            }
        }

        // 4. Direct HTTP/HTTPS URLs: distinguish HTTP proxy node (`http://user:pass@ip:port`) vs Subscription URL
        if lower.hasPrefix("https://") {
            let suggested = extractFragmentName(trimmed) ?? extractHostHint(trimmed)
            return .subscription(url: trimmed, suggestedName: suggested)
        }
        if lower.hasPrefix("http://") {
            if let comps = URLComponents(string: trimmed) {
                let hasCreds = !(comps.user ?? "").isEmpty || !(comps.password ?? "").isEmpty
                let hasExplicitPort = comps.port != nil
                let isEmptyPath = comps.path.isEmpty || comps.path == "/"
                let hasNoQuery = (comps.queryItems ?? []).isEmpty
                if (hasCreds && isEmptyPath && hasNoQuery) || (hasExplicitPort && isEmptyPath && hasNoQuery && isIPv4(comps.host ?? "")) {
                    return makeNodePayload(trimmed, badge: "HTTP")
                }
            }
            let suggested = extractFragmentName(trimmed) ?? extractHostHint(trimmed)
            return .subscription(url: trimmed, suggestedName: suggested)
        }

        // 5. Fallback: if QR text is multi-line and first valid line is a node URI or HTTPS URL
        if trimmed.contains("\n") {
            for line in trimmed.split(whereSeparator: \.isNewline) {
                let candidate = classify(String(line))
                if case .unsupported = candidate { continue }
                return candidate
            }
        }

        let preview = trimmed.count > 120 ? String(trimmed.prefix(120)) + "…" : trimmed
        return .unsupported(rawPreview: preview)
    }

    private static func makeNodePayload(_ uri: String, badge: String) -> QRImportPayload {
        let name = extractFragmentName(uri)
        var summary = ""
        if let comps = URLComponents(string: uri), let host = comps.host, !host.isEmpty {
            if let port = comps.port {
                summary = "\(host):\(port)"
            } else {
                summary = host
            }
        } else if uri.lowercased().hasPrefix("ss://") {
            // SIP002 or legacy `ss://base64(method:pass@host:port)#name`
            let body = String(uri.dropFirst(5)).split(separator: "#", maxSplits: 1).first.map(String.init) ?? ""
            if let atIdx = body.lastIndex(of: "@") {
                summary = String(body[body.index(after: atIdx)...]).split(separator: "?").first.map(String.init) ?? ""
            } else if let decoded = decodeBase64Flexible(body), let atIdx = decoded.lastIndex(of: "@") {
                summary = String(decoded[decoded.index(after: atIdx)...])
            }
        }
        return .proxyNode(uri: uri, protocolBadge: badge, hostSummary: summary, suggestedName: name)
    }

    private static func extractFragmentName(_ raw: String) -> String? {
        guard let hash = raw.lastIndex(of: "#") else { return nil }
        let frag = String(raw[raw.index(after: hash)...])
        let decoded = frag.removingPercentEncoding ?? frag
        let cleaned = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    private static func extractHostHint(_ raw: String) -> String? {
        guard let host = URLComponents(string: raw)?.host, !host.isEmpty else { return nil }
        let parts = host.split(separator: ".")
        if parts.count >= 2 {
            return String(parts[parts.count - 2])
        }
        return host
    }

    private static func isIPv4(_ host: String) -> Bool {
        let segs = host.split(separator: ".")
        return segs.count == 4 && segs.allSatisfy { UInt8($0) != nil }
    }

    private static func decodeBase64Flexible(_ raw: String) -> String? {
        var std = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = std.count % 4
        if rem != 0 {
            std.append(String(repeating: "=", count: 4 - rem))
        }
        guard let data = Data(base64Encoded: std) else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

// MARK: - Vision Static Image QR Detector

enum QRImageDetector {
    static func detectFirstQR(in imageData: Data) -> String? {
        guard let ciImage = CIImage(data: imageData) else { return nil }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(ciImage: ciImage, options: [:])
        do {
            try handler.perform([request])
            for obs in request.results ?? [] {
                if let payload = obs.payloadStringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !payload.isEmpty {
                    return payload
                }
            }
        } catch {
            return nil
        }
        return nil
    }
}

// MARK: - Full-Screen QR Scanner Sheet (Camera + Photo Library + Confirmation)

struct QRScannerImportSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var cameraAuthStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var isTorchOn = false
    @State private var isScanning = true
    @State private var scannedPayload: QRImportPayload?
    @State private var customName = ""
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var photoError: String?
    @State private var isImporting = false

    var body: some View {
        NavigationStack {
            Group {
                if let payload = scannedPayload {
                    confirmationView(payload)
                } else {
                    cameraScannerView
                }
            }
            .navigationTitle(scannedPayload == nil ? "扫码导入" : "确认导入")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarColorScheme(scannedPayload == nil ? .dark : nil, for: .navigationBar)
            .toolbarBackground(
                scannedPayload == nil ? .visible : .automatic,
                for: .navigationBar
            )
            .toolbarBackground(
                scannedPayload == nil ? Color.black.opacity(0.45) : Color.clear,
                for: .navigationBar
            )
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                if scannedPayload == nil {
                    ToolbarItemGroup(placement: .topBarTrailing) {
                        if cameraAuthStatus == .authorized && AVCaptureDevice.default(for: .video)?.hasTorch == true {
                            Button {
                                PrometheusHaptics.selection()
                                isTorchOn.toggle()
                            } label: {
                                Image(systemName: isTorchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                            }
                            .accessibilityLabel(isTorchOn ? "关闭手电筒" : "打开手电筒")
                        }

                        PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                            Image(systemName: "photo.on.rectangle")
                        }
                        .accessibilityLabel("从相册识别二维码")
                    }
                }
            }
            .task {
                await requestCameraIfNeeded()
            }
            .onChange(of: selectedPhotoItem) { _, newItem in
                guard let newItem else { return }
                Task { await handlePickedPhoto(newItem) }
            }
        }
    }

    // MARK: - Live Camera View

    private var cameraScannerView: some View {
        ZStack {
            if cameraAuthStatus == .authorized {
                QRCameraPreviewView(
                    isScanning: $isScanning,
                    isTorchOn: $isTorchOn,
                    onCodeDetected: handleScannedText
                )
                .ignoresSafeArea(edges: .bottom)

                // Dark scrim with centered clear reticle
                ScannerOverlayView()
                    .allowsHitTesting(false)

                VStack {
                    Spacer()
                    VStack(spacing: 12) {
                        Text("将订阅链接或自建节点二维码放入框内")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.white)
                            .shadow(radius: 3)

                        Text("自动识别订阅（https://、sub://、clash://）与节点（vless / trojan / ss / socks5）")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.82))
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 28)

                        if let photoError {
                            Text(photoError)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                                .background(PrometheusTheme.danger.opacity(0.9), in: Capsule())
                        }

                        PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                            HStack(spacing: 6) {
                                Image(systemName: "photo")
                                Text("从相册选图识别")
                            }
                            .font(.subheadline.weight(.medium))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            .background(.ultraThinMaterial, in: Capsule())
                            .foregroundStyle(.white)
                        }
                        .padding(.top, 4)
                    }
                    .padding(.bottom, 42)
                }
            } else {
                VStack(spacing: 18) {
                    Image(systemName: "camera.viewfinder")
                        .font(.system(size: 52))
                        .foregroundStyle(PrometheusTheme.accent)

                    Text(cameraAuthStatus == .notDetermined ? "正在请求相机权限..." : "未获得相机访问权限")
                        .font(.headline)

                    Text("你可以在系统设置中开启相机权限，或直接从相册选择二维码截图进行识别导入。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)

                    if let photoError {
                        Text(photoError)
                            .font(.caption)
                            .foregroundStyle(PrometheusTheme.danger)
                    }

                    VStack(spacing: 10) {
                        PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                            HStack(spacing: 6) {
                                Image(systemName: "photo.on.rectangle")
                                Text("从相册选择二维码图片")
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)

                        if cameraAuthStatus == .denied || cameraAuthStatus == .restricted {
                            Button("前往系统设置开启相机") {
                                if let url = URL(string: UIApplication.openSettingsURLString) {
                                    UIApplication.shared.open(url)
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding(.horizontal, 32)
                }
                .padding()
            }
        }
    }

    // MARK: - Confirmation View After Detection

    @ViewBuilder
    private func confirmationView(_ payload: QRImportPayload) -> some View {
        Form {
            switch payload {
            case .subscription(let url, _):
                Section("识别结果") {
                    HStack(spacing: 10) {
                        Image(systemName: "square.stack.3d.up.fill")
                            .font(.title3)
                            .foregroundStyle(PrometheusTheme.accent)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("订阅链接")
                                .font(.headline)
                            Text("将自动拉取并解析 Clash / Base64 节点列表")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("订阅地址")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(url)
                            .font(.caption.monospaced())
                            .foregroundStyle(.primary)
                            .lineLimit(3)
                            .textSelection(.enabled)
                    }
                }

                Section("订阅名称") {
                    TextField("可选，留空自动识别", text: $customName)
                }

                Section {
                    Button {
                        Task { await confirmImport(payload) }
                    } label: {
                        HStack(spacing: 8) {
                            if isImporting {
                                ProgressView().controlSize(.small).tint(.white)
                            } else {
                                Image(systemName: "arrow.down.circle.fill")
                            }
                            Text(isImporting ? "正在拉取并导入订阅..." : "确认导入订阅")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(isImporting)
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                    .listRowBackground(Color.clear)

                    Button("重新扫码") {
                        resetScanner()
                    }
                    .frame(maxWidth: .infinity)
                    .disabled(isImporting)
                }

            case .proxyNode(_, let badge, let hostSummary, _):
                Section("识别结果") {
                    HStack(spacing: 10) {
                        Image(systemName: "bolt.shield.fill")
                            .font(.title3)
                            .foregroundStyle(PrometheusTheme.accent)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text("自建节点")
                                    .font(.headline)
                                Text(badge)
                                    .font(.caption2.monospaced().weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(PrometheusTheme.accent.opacity(0.14), in: Capsule())
                                    .foregroundStyle(PrometheusTheme.accent)
                            }
                            if !hostSummary.isEmpty {
                                Text(hostSummary)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }

                Section("节点名称") {
                    TextField("留空使用链接默认名称", text: $customName)
                }

                Section {
                    Button {
                        Task { await confirmImport(payload) }
                    } label: {
                        HStack(spacing: 8) {
                            if isImporting {
                                ProgressView().controlSize(.small).tint(.white)
                            } else {
                                Image(systemName: "plus.circle.fill")
                            }
                            Text(isImporting ? "正在导入节点..." : "确认导入节点")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(isImporting)
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                    .listRowBackground(Color.clear)

                    Button("重新扫码") {
                        resetScanner()
                    }
                    .frame(maxWidth: .infinity)
                    .disabled(isImporting)
                }

            case .unsupported(let rawPreview):
                Section("未识别为代理订阅或节点") {
                    Text("该二维码内容不符合常见的订阅链接（https://、sub://、clash://）或节点协议（vless://、trojan://、ss://、socks5://）。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if !rawPreview.isEmpty {
                        Text(rawPreview)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.tertiary)
                            .textSelection(.enabled)
                    }
                }
                Section {
                    Button("重新扫码") {
                        resetScanner()
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    // MARK: - Actions

    private func requestCameraIfNeeded() async {
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        cameraAuthStatus = status
        if status == .notDetermined {
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            cameraAuthStatus = granted ? .authorized : .denied
        }
    }

    private func handleScannedText(_ raw: String) {
        guard scannedPayload == nil else { return }
        isScanning = false
        isTorchOn = false
        photoError = nil
        let classified = QRImportPayload.classify(raw)
        switch classified {
        case .subscription(_, let suggested):
            customName = suggested ?? ""
            PrometheusHaptics.notify(.success)
        case .proxyNode(_, _, _, let suggested):
            customName = suggested ?? ""
            PrometheusHaptics.notify(.success)
        case .unsupported:
            PrometheusHaptics.notify(.warning)
        }
        withAnimation(.easeInOut(duration: 0.2)) {
            scannedPayload = classified
        }
    }

    private func handlePickedPhoto(_ item: PhotosPickerItem) async {
        selectedPhotoItem = nil
        photoError = nil
        do {
            guard let data = try await item.loadTransferable(type: Data.self) else {
                photoError = "无法读取所选图片"
                return
            }
            if let qrText = QRImageDetector.detectFirstQR(in: data) {
                handleScannedText(qrText)
            } else {
                PrometheusHaptics.notify(.error)
                photoError = "图片中未检测到有效二维码"
            }
        } catch {
            PrometheusHaptics.notify(.error)
            photoError = "读取图片失败：\(error.localizedDescription)"
        }
    }

    private func resetScanner() {
        PrometheusHaptics.selection()
        scannedPayload = nil
        customName = ""
        photoError = nil
        isScanning = true
    }

    private func confirmImport(_ payload: QRImportPayload) async {
        isImporting = true
        defer { isImporting = false }
        let trimmedName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
        let optName = trimmedName.isEmpty ? nil : trimmedName

        let ok: Bool
        switch payload {
        case .subscription(let url, _):
            ok = await appState.importSubscription(url: url, name: optName)
        case .proxyNode(let uri, _, _, _):
            ok = await appState.importShareURI(uri, customName: optName)
        case .unsupported:
            ok = false
        }

        if ok {
            PrometheusHaptics.notify(.success)
            dismiss()
        } else {
            PrometheusHaptics.notify(.error)
        }
    }
}

// MARK: - Viewfinder Scrim & Corner Brackets

private struct ScannerOverlayView: View {
    var body: some View {
        GeometryReader { geo in
            let boxSize = min(geo.size.width * 0.68, 270)
            let centerY = geo.size.height * 0.42
            let rect = CGRect(
                x: (geo.size.width - boxSize) / 2,
                y: centerY - boxSize / 2,
                width: boxSize,
                height: boxSize
            )

            ZStack {
                Path { path in
                    path.addRect(CGRect(origin: .zero, size: geo.size))
                    path.addRoundedRect(in: rect, cornerSize: CGSize(width: 20, height: 20))
                }
                .fill(Color.black.opacity(0.55), style: FillStyle(eoFill: true))

                RoundedRectangle(cornerRadius: 20)
                    .stroke(PrometheusTheme.accent, lineWidth: 3)
                    .frame(width: boxSize, height: boxSize)
                    .position(x: geo.size.width / 2, y: centerY)
            }
        }
        .ignoresSafeArea()
    }
}

// MARK: - AVFoundation Camera UIViewControllerRepresentable

private struct QRCameraPreviewView: UIViewControllerRepresentable {
    @Binding var isScanning: Bool
    @Binding var isTorchOn: Bool
    let onCodeDetected: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerCameraViewController {
        let vc = ScannerCameraViewController()
        vc.onCodeDetected = onCodeDetected
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerCameraViewController, context: Context) {
        uiViewController.setScanning(isScanning)
        uiViewController.setTorch(isTorchOn)
    }
}

private final class ScannerCameraViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCodeDetected: ((String) -> Void)?

    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "com.prometheus.qr.camera")
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var isConfigured = false
    private var allowDetection = true

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer

        configureSession()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        setScanning(true)
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        setTorch(false)
        sessionQueue.async { [weak self] in
            guard let self, self.session.isRunning else { return }
            self.session.stopRunning()
        }
    }

    private func configureSession() {
        let shouldRun = allowDetection
        sessionQueue.async { [weak self] in
            guard let self, !self.isConfigured else { return }
            var setupOK = false
            self.session.beginConfiguration()
            if let device = AVCaptureDevice.default(for: .video),
               let input = try? AVCaptureDeviceInput(device: device),
               self.session.canAddInput(input) {
                self.session.addInput(input)
                let output = AVCaptureMetadataOutput()
                if self.session.canAddOutput(output) {
                    self.session.addOutput(output)
                    output.setMetadataObjectsDelegate(self, queue: .main)
                    if output.availableMetadataObjectTypes.contains(.qr) {
                        output.metadataObjectTypes = [.qr]
                    }
                    setupOK = true
                }
            }
            self.session.commitConfiguration()

            guard setupOK else { return }
            self.isConfigured = true
            if shouldRun {
                self.session.startRunning()
            }
        }
    }

    func setScanning(_ enabled: Bool) {
        allowDetection = enabled
        sessionQueue.async { [weak self] in
            guard let self, self.isConfigured else { return }
            if enabled && !self.session.isRunning {
                self.session.startRunning()
            } else if !enabled && self.session.isRunning {
                self.session.stopRunning()
            }
        }
    }

    func setTorch(_ on: Bool) {
        sessionQueue.async {
            guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
            do {
                try device.lockForConfiguration()
                device.torchMode = on ? .on : .off
                device.unlockForConfiguration()
            } catch {
                // Ignore torch error on unsupported states
            }
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard allowDetection else { return }
        for obj in metadataObjects {
            if let readable = obj as? AVMetadataMachineReadableCodeObject,
               readable.type == .qr,
               let text = readable.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
               !text.isEmpty {
                allowDetection = false
                onCodeDetected?(text)
                break
            }
        }
    }
}
