import Foundation

enum PrometheusConstants {
    static var appGroupID: String {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "PrometheusAppGroupID") as? String,
           !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           !raw.contains("$(") {
            return raw.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return "group.com.prometheus.router.ios"
    }

    static var tunnelBundleID: String {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "PrometheusTunnelBundleID") as? String,
           !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           !raw.contains("$(") {
            return raw.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return "com.prometheus.router.ios.tunnel"
    }

    /// Returns the shared App Group persistent data directory (`Library/Application Support/Prometheus`),
    /// which complies with Apple's container access policy and allows direct `devicectl` sync.
    static func sharedContainerDirectory() -> URL {
        if let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            let dir = root
                .appendingPathComponent("Library", isDirectory: true)
                .appendingPathComponent("Application Support", isDirectory: true)
                .appendingPathComponent("Prometheus", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }
        let fallback = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("prometheus", isDirectory: true)
        try? FileManager.default.createDirectory(at: fallback, withIntermediateDirectories: true)
        return fallback
    }

    static func sharedConfigFileURL() -> URL {
        sharedContainerDirectory().appendingPathComponent("config.yaml")
    }
}
