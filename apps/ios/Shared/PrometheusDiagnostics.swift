import Darwin
import Foundation
import NetworkExtension

struct TunnelDiagnosticsDTO: Codable, Equatable {
    let memory_mb: Double
    let pid: Int32
    let uptime_sec: Int
}

enum PrometheusDiagnostics {
    private static let logLock = NSLock()
    private static let maxLogBytes = 48 * 1024
    private static let isoFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    /// Returns the exact Darwin `phys_footprint` in MiB — the metric iOS Jetsam uses to enforce
    /// the 50 MB memory limit on `NEPacketTunnelProvider`.
    static func currentFootprintMB() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.stride / MemoryLayout<natural_t>.stride
        )
        let kr: kern_return_t = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return -1 }
        return Double(info.phys_footprint) / (1024.0 * 1024.0)
    }

    static func logFileURL(name: String) -> URL {
        PrometheusConstants.sharedContainerDirectory().appendingPathComponent(name)
    }

    static func appendLog(file: String, message: String) {
        let mem = currentFootprintMB()
        let memStr = mem >= 0 ? String(format: "%.1fMB", mem) : "?MB"
        let pid = getpid()
        let ts = isoFormatter.string(from: Date())
        let line = "[\(ts)] [pid=\(pid)] [ram=\(memStr)] \(message)\n"
        guard let data = line.data(using: .utf8) else { return }

        logLock.lock()
        defer { logLock.unlock() }

        let url = logFileURL(name: file)
        let fm = FileManager.default
        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? Int,
           size > maxLogBytes,
           let existing = try? Data(contentsOf: url) {
            // Keep the newest half of the log so disk stays tiny and recent events are preserved.
            let tail = existing.suffix(maxLogBytes / 2)
            try? tail.write(to: url, options: .atomic)
        }

        if fm.fileExists(atPath: url.path),
           let fh = try? FileHandle(forWritingTo: url) {
            defer { try? fh.close() }
            _ = try? fh.seekToEnd()
            try? fh.write(contentsOf: data)
        } else {
            try? data.write(to: url, options: .atomic)
        }
    }

    static func readLog(file: String, maxBytes: Int = 16 * 1024) -> String {
        logLock.lock()
        defer { logLock.unlock() }

        let url = logFileURL(name: file)
        guard let data = try? Data(contentsOf: url), !data.isEmpty else {
            return ""
        }
        let slice = data.count > maxBytes ? data.suffix(maxBytes) : data
        return String(data: slice, encoding: .utf8) ?? ""
    }

    static func clearLog(file: String) {
        logLock.lock()
        defer { logLock.unlock() }
        try? FileManager.default.removeItem(at: logFileURL(name: file))
    }

    static func describeStopReason(_ reason: NEProviderStopReason) -> String {
        switch reason {
        case .none: return "none(0)"
        case .userInitiated: return "userInitiated(1)"
        case .providerFailed: return "providerFailed(2)"
        case .noNetworkAvailable: return "noNetworkAvailable(3)"
        case .unrecoverableNetworkChange: return "unrecoverableNetworkChange(4)"
        case .providerDisabled: return "providerDisabled(5)"
        case .authenticationCanceled: return "authenticationCanceled(6)"
        case .configurationFailed: return "configurationFailed(7)"
        case .idleTimeout: return "idleTimeout(8)"
        case .configurationDisabled: return "configurationDisabled(9)"
        case .configurationRemoved: return "configurationRemoved(10)"
        case .superceded: return "superceded(11)"
        case .userLogout: return "userLogout(12)"
        case .userSwitch: return "userSwitch(13)"
        case .connectionFailed: return "connectionFailed(14)"
        case .sleep: return "sleep(15)"
        case .appUpdate: return "appUpdate(16)"
        case .internalError: return "internalError(17)"
        @unknown default: return "unknown(\(reason.rawValue))"
        }
    }

    static func describeVPNStatus(_ status: NEVPNStatus) -> String {
        switch status {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown(\(status.rawValue))"
        }
    }
}
