import Foundation
import PrometheusCore

enum PrometheusBridgeError: LocalizedError {
    case engineInitFailed(String)
    case tunnelStartFailed(String)
    case rpcFailed(String)
    case decodeFailed(String)
    case notInitialized

    var errorDescription: String? {
        switch self {
        case .engineInitFailed(let msg): return msg
        case .tunnelStartFailed(let msg): return msg
        case .rpcFailed(let msg): return msg
        case .decodeFailed(let msg): return msg
        case .notInitialized: return "Prometheus 引擎尚未初始化"
        }
    }
}

private struct RawRpcEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: String?
}

/// Thread-safe Swift wrapper around the Rust `PrometheusCore` C ABI (`core-ios`).
final class PrometheusBridge: @unchecked Sendable {
    private static let protoIPv4 = NSNumber(value: AF_INET)
    private static let protoIPv6 = NSNumber(value: AF_INET6)

    private let lock = NSLock()
    private var handle: OpaquePointer?
    private var egressBatchHandler: (([Data], [NSNumber]) -> Void)?

    init(configPath: String) throws {
        prometheus_ios_init_logging()
        var errPtr: UnsafeMutablePointer<CChar>? = nil
        let h = configPath.withCString { cPath in
            prometheus_ios_engine_create(cPath, &errPtr)
        }
        if let errPtr {
            let msg = String(cString: errPtr)
            prometheus_ios_string_free(errPtr)
            throw PrometheusBridgeError.engineInitFailed(msg)
        }
        guard let h else {
            throw PrometheusBridgeError.engineInitFailed("初始化 Rust 引擎返回空句柄")
        }
        self.handle = h
    }

    deinit {
        close()
    }

    func close() {
        lock.lock()
        let h = handle
        handle = nil
        egressBatchHandler = nil
        lock.unlock()

        if let h {
            prometheus_ios_tunnel_stop(h)
            prometheus_ios_engine_destroy(h)
        }
    }

    private func currentEgressBatchHandler() -> (([Data], [NSNumber]) -> Void)? {
        lock.lock()
        let handler = egressBatchHandler
        lock.unlock()
        return handler
    }

    /// Starts the userspace packet tunnel. Egress IP packets arrive batched from Rust Tokio worker
    /// threads and are decoded inside an explicit `autoreleasepool` so zero Objective-C `NSData` /
    /// `NSArray` objects ever leak on non-Cocoa Rust pthreads.
    func startTunnel(mtu: UInt16, onEgressBatch: @escaping ([Data], [NSNumber]) -> Void) throws {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            throw PrometheusBridgeError.notInitialized
        }
        self.egressBatchHandler = onEgressBatch
        lock.unlock()

        var errPtr: UnsafeMutablePointer<CChar>? = nil
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        let ok = prometheus_ios_tunnel_start(
            h,
            mtu,
            { userCtx, dataPtr, len in
                guard let userCtx, let dataPtr, len >= 4 else { return }
                autoreleasepool {
                    let bridge = Unmanaged<PrometheusBridge>.fromOpaque(userCtx).takeUnretainedValue()
                    guard let handler = bridge.currentEgressBatchHandler() else { return }

                    var packets: [Data] = []
                    var protos: [NSNumber] = []
                    packets.reserveCapacity(8)
                    protos.reserveCapacity(8)

                    var offset = 0
                    while offset + 4 <= len {
                        let b0 = UInt32(dataPtr[offset])
                        let b1 = UInt32(dataPtr[offset + 1]) << 8
                        let b2 = UInt32(dataPtr[offset + 2]) << 16
                        let b3 = UInt32(dataPtr[offset + 3]) << 24
                        let pktLen = Int(b0 | b1 | b2 | b3)
                        offset += 4
                        guard pktLen > 0, offset + pktLen <= len else { break }

                        let version = dataPtr[offset] >> 4
                        let proto = (version == 6) ? PrometheusBridge.protoIPv6 : PrometheusBridge.protoIPv4
                        packets.append(Data(bytes: dataPtr.advanced(by: offset), count: pktLen))
                        protos.append(proto)
                        offset += pktLen
                    }

                    if !packets.isEmpty {
                        handler(packets, protos)
                    }
                }
            },
            ctx,
            &errPtr
        )
        if !ok {
            let msg: String
            if let errPtr {
                msg = String(cString: errPtr)
                prometheus_ios_string_free(errPtr)
            } else {
                msg = "启动 PacketTunnel 协议栈失败"
            }
            lock.lock()
            self.egressBatchHandler = nil
            lock.unlock()
            throw PrometheusBridgeError.tunnelStartFailed(msg)
        }
    }

    @discardableResult
    func injectPacket(_ packet: Data) -> Bool {
        lock.lock()
        let h = handle
        lock.unlock()
        guard let h, !packet.isEmpty else { return false }
        return packet.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return false }
            return prometheus_ios_tunnel_inject_packet(h, base, packet.count)
        }
    }

    func stopTunnel() {
        lock.lock()
        let h = handle
        egressBatchHandler = nil
        lock.unlock()
        if let h {
            prometheus_ios_tunnel_stop(h)
        }
    }

    /// Executes a raw JSON RPC request synchronously on the Rust engine and returns the raw UTF-8 JSON reply.
    func callRawRPC(_ requestData: Data) -> Data {
        lock.lock()
        let h = handle
        lock.unlock()
        guard let h else {
            return Data(#"{"ok":false,"error":"Prometheus 引擎未启动"}"#.utf8)
        }
        guard let reqString = String(data: requestData, encoding: .utf8) else {
            return Data(#"{"ok":false,"error":"无效的 UTF-8 RPC 请求"}"#.utf8)
        }
        let rawPtr = reqString.withCString { cReq in
            prometheus_ios_rpc(h, cReq)
        }
        guard let rawPtr else {
            return Data(#"{"ok":false,"error":"Rust RPC 返回空指针"}"#.utf8)
        }
        defer { prometheus_ios_string_free(rawPtr) }
        return Data(String(cString: rawPtr).utf8)
    }

    /// Typed convenience helper decoding `{"ok": true, "data": T}`.
    func callRPC<T: Decodable>(_ payload: [String: Any], as type: T.Type = T.self) throws -> T {
        let reqData = try JSONSerialization.data(withJSONObject: payload, options: [])
        let respData = callRawRPC(reqData)
        return try Self.decodeEnvelope(respData, as: type)
    }

    static func decodeEnvelope<T: Decodable>(_ data: Data, as type: T.Type = T.self) throws -> T {
        let decoder = JSONDecoder()
        let env: RawRpcEnvelope<T>
        do {
            env = try decoder.decode(RawRpcEnvelope<T>.self, from: data)
        } catch {
            let preview = String(data: data.prefix(240), encoding: .utf8) ?? "<binary>"
            throw PrometheusBridgeError.decodeFailed("解析响应失败: \(error.localizedDescription) (\(preview))")
        }
        if env.ok, let value = env.data {
            return value
        }
        throw PrometheusBridgeError.rpcFailed(env.error ?? "未知引擎错误")
    }
}
