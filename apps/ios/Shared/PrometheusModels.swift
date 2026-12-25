import Foundation

enum RoutingMode: String, Codable, CaseIterable, Identifiable {
    case rule
    case global
    case direct

    var id: String { rawValue }

    var label: String {
        switch self {
        case .rule: return "规则分流"
        case .global: return "全局代理"
        case .direct: return "全局直连"
        }
    }
}

enum LatencyDisplayMode: String, Codable, CaseIterable, Identifiable {
    case balanced
    case real

    var id: String { rawValue }

    var label: String {
        switch self {
        case .balanced: return "平衡延迟"
        case .real: return "真实延迟"
        }
    }
}

enum SubDefaultMode: String, Codable, CaseIterable, Identifiable {
    case autoFastest = "auto-fastest"
    case manual

    var id: String { rawValue }

    var label: String {
        switch self {
        case .autoFastest: return "自动优选"
        case .manual: return "手动指定"
        }
    }
}

struct TunnelParams: Codable {
    let gateway_ip: String
    let dns_server_ip: String
    let prefix_len: UInt8
    let network_ip: String
    let subnet_mask: String
    let mtu: UInt16
}

struct BuiltinRulesConfig: Codable, Equatable {
    var private_direct: Bool
    var reject_ads: Bool
    var apple_cn_direct: Bool
    var geosite_cn_direct: Bool
    var geoip_cn_direct: Bool
    var block_quic: Bool

    static let defaultConfig = BuiltinRulesConfig(
        private_direct: true,
        reject_ads: false,
        apple_cn_direct: true,
        geosite_cn_direct: true,
        geoip_cn_direct: true,
        block_quic: false
    )

    var enabledCount: Int {
        [private_direct, reject_ads, apple_cn_direct, geosite_cn_direct, geoip_cn_direct, block_quic]
            .filter { $0 }
            .count
    }
}

struct BuiltinRulesetStatus: Codable {
    let source_label: String
    let updated_at_ms: UInt64?
    let geoip_cn_count: Int
    let geosite_cn_count: Int
    let apple_cn_count: Int
    let ads_count: Int
}

struct SubInternalRule: Codable, Identifiable, Equatable {
    var id: String
    var kind: String
    var pattern: String
    var target: String
    var target_country: String?
    var failover: String
    var target_offline: Bool?
}

struct SubscriptionUserInfo: Codable, Equatable {
    let upload_bytes: UInt64
    let download_bytes: UInt64
    let total_bytes: UInt64
    let expire_unix: UInt64?
}

/// Flat Codable representation matching Rust's `#[serde(tag = "type", rename_all = "lowercase")]` OutboundConfig.
struct OutboundNode: Codable, Identifiable, Equatable {
    var type: String
    var name: String
    var server: String
    var port: Int
    var username: String?
    var password: String?
    var cipher: String?
    var uuid: String?
    var transport: String?
    var flow: String?
    var sni: String?
    var reality_public_key: String?
    var reality_short_id: String?
    var fingerprint: String?
    var ws_path: String?
    var ws_host: String?
    var skip_cert_verify: Bool?
    var exit_ip: String?
    var country_code: String?
    var subscription_id: String?
    var detour: String?

    var id: String { "\(type)::\(name)::\(server):\(port)" }

    var protocolBadge: String {
        if type == "vless", let t = transport {
            return "VLESS · \(t.uppercased())"
        }
        return type.uppercased()
    }
}

struct SubscriptionConfig: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var url: String
    var updated_at_ms: UInt64
    var update_interval_hours: UInt64?
    var user_info: SubscriptionUserInfo?
    var nodes: [OutboundNode]
    var internal_rules: [SubInternalRule]?
    var default_mode: SubDefaultMode
    var selected_node: String?
    var tolerance_ms: UInt64
    var detour: String?
}

struct TunConfigDTO: Codable, Equatable {
    var enabled: Bool
    var mtu: UInt16
    var fake_ip_range: String
}

struct InboundConfigDTO: Codable, Equatable {
    var mixed_port: UInt16
    var bind_address: String
    var allow_lan: Bool?
    var system_proxy: Bool
    var tun: TunConfigDTO
}

struct DnsConfigDTO: Codable, Equatable {
    var nameservers: [String]
    var nameserver_policy: [String: String]?
    var fake_ip_filter: [String]?
}

struct AppConfigDTO: Codable, Equatable {
    var inbound: InboundConfigDTO
    var mode: RoutingMode
    var selected_global: String?
    var dns: DnsConfigDTO
    var builtin_rules: BuiltinRulesConfig?
    var outbounds: [OutboundNode]
    var subscriptions: [SubscriptionConfig]?
    var rules: [String]

    var effectiveBuiltinRules: BuiltinRulesConfig {
        builtin_rules ?? .defaultConfig
    }

    var allTopLevelTargets: [String] {
        var list = ["DIRECT", "REJECT"]
        list.append(contentsOf: outbounds.map { $0.name })
        list.append(contentsOf: (subscriptions ?? []).map { $0.name })
        return list
    }
}

struct NodeProbeResult: Codable {
    let latency_ms: UInt64
    let real_latency_ms: UInt64?
    let exit_ip: String?
    let country_code: String?
    let colo: String?
}

struct NodeRuntimeTelemetry: Codable {
    let latency_ms: UInt64?
    let real_latency_ms: UInt64?
    let exit_ip: String?
    let country_code: String?
    let consecutive_failures: UInt32

    func displayLatency(mode: LatencyDisplayMode) -> UInt64? {
        switch mode {
        case .balanced: return latency_ms ?? real_latency_ms
        case .real: return real_latency_ms ?? latency_ms
        }
    }
}

struct TrafficSnapshot: Codable {
    let upload_total: UInt64
    let download_total: UInt64
    let upload_speed: UInt64
    let download_speed: UInt64
    let active_connections: Int
}

struct EngineStatus: Codable {
    let running: Bool
    let version: String?
    let tun_enabled: Bool
    let tun_interface: String?
    let mode: RoutingMode
    let selected_global: String?
    let outbound_names: [String]
    let sub_active_defaults: [String: String]
    let node_telemetry: [String: NodeRuntimeTelemetry]
    let unresolved_events: Int
    let builtin_ruleset: BuiltinRulesetStatus?
    let traffic: TrafficSnapshot
}

struct ConnectionRecord: Codable, Identifiable, Equatable {
    let id: UInt64
    let timestamp_ms: UInt64
    let closed_at_ms: UInt64?
    let inbound: String
    let source: String
    let process_name: String?
    let destination: String
    let resolved_ip: String?
    let matched_rule: String
    let outbound: String
    let status: String
    let error_message: String?
    let upload_bytes: UInt64
    let download_bytes: UInt64

    var isLive: Bool {
        status == "active" || status == "connecting"
    }
}

struct RouterEvent: Codable, Identifiable, Equatable {
    let id: String
    let created_at_ms: UInt64
    let updated_at_ms: UInt64
    let kind: String
    let severity: String
    let subscription_id: String
    let subscription_name: String
    let rule_id: String
    let rule_expr: String
    let failed_node: String
    let expected_country: String?
    let backup_node: String?
    let blocked_hits: UInt64
    let message: String
    let resolved: Bool
}

struct RouteDecisionDTO: Codable {
    let target: String
    let matched_rule: String
}

struct ImportUriResponseDTO: Codable {
    let name: String
    let config: AppConfigDTO
}

struct SubscriptionSyncSummaryDTO: Codable {
    let subscription: SubscriptionConfig
    let imported_nodes: Int
    let skipped_proxies: Int
    let config: AppConfigDTO
}

struct ExportYamlDTO: Codable {
    let yaml: String
}

struct PingOutboundResponseDTO: Codable {
    let resolved_node: String
    let probe: NodeProbeResult
}

struct PingSubscriptionResponseDTO: Codable {
    let winner: String?
}

struct CloseConnResponseDTO: Codable {
    let closed: Bool?
    let closed_count: Int?
}

struct EventResolveResponseDTO: Codable {
    let config: AppConfigDTO
    let events: [RouterEvent]
}

// MARK: - Unified Rule Parsing Helpers

struct ParsedTopRule: Equatable {
    static let builtinGroupToken = "BUILTIN-GROUP"

    let raw: String
    let kind: String
    let pattern: String
    let target: String
    let option: String?
    let isFinal: Bool
    let isBuiltinGroup: Bool

    static func parse(_ raw: String) -> ParsedTopRule {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.uppercased() == builtinGroupToken {
            return ParsedTopRule(
                raw: builtinGroupToken,
                kind: builtinGroupToken,
                pattern: "",
                target: "",
                option: nil,
                isFinal: false,
                isBuiltinGroup: true
            )
        }
        let parts = raw.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let kind = parts.first ?? "DOMAIN-SUFFIX"
        let isFinal = kind == "FINAL" || kind == "MATCH"
        if isFinal {
            return ParsedTopRule(
                raw: raw,
                kind: "FINAL",
                pattern: "",
                target: parts.count > 1 ? parts[1] : "DIRECT",
                option: nil,
                isFinal: true,
                isBuiltinGroup: false
            )
        }
        let lastLower = parts.count >= 4 ? parts[parts.count - 1].lowercased() : ""
        let opt = (lastLower == "no-resolve" || lastLower == "resolve") ? lastLower : nil
        let target: String
        if opt != nil {
            target = parts.count >= 3 ? parts[parts.count - 2] : "DIRECT"
        } else {
            target = parts.last ?? "DIRECT"
        }
        return ParsedTopRule(
            raw: raw,
            kind: kind,
            pattern: parts.count > 1 ? parts[1] : "",
            target: target,
            option: opt,
            isFinal: false,
            isBuiltinGroup: false
        )
    }
}

// MARK: - Display & Formatting Helpers

enum PrometheusFormat {
    static func bytes(_ value: UInt64) -> String {
        if value < 1024 { return "\(value) B" }
        let kb = Double(value) / 1024.0
        if kb < 1024 { return String(format: "%.1f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024 { return String(format: "%.2f MB", mb) }
        return String(format: "%.2f GB", mb / 1024.0)
    }

    static func speed(_ bytesPerSec: UInt64) -> String {
        "\(bytes(bytesPerSec))/s"
    }

    static func time24h(_ epochMs: UInt64) -> String {
        let date = Date(timeIntervalSince1970: Double(epochMs) / 1000.0)
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: date)
    }

    static func parseOutboundChain(_ raw: String) -> (exit: String, via: String?, isRelayFallback: Bool) {
        let parts = raw.components(separatedBy: " → ").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard parts.count >= 2 else {
            return (raw, nil, false)
        }
        let exitNode = parts.last ?? raw
        let viaChain = parts.dropLast().joined(separator: " → ")
        let isFallback = raw.contains("跳板降级")
        return (exitNode, viaChain, isFallback)
    }

    static func inferCountryCode(node: OutboundNode, telemetry: NodeRuntimeTelemetry?) -> String {
        if let cc = telemetry?.country_code ?? node.country_code, !cc.isEmpty {
            return cc.uppercased()
        }
        let n = node.name
        let low = n.lowercased()
        if n.contains("🇭🇰") || low.contains("香港") || low.contains("hong") || low.contains("hk") { return "HK" }
        if n.contains("🇹🇼") || low.contains("台湾") || low.contains("taiwan") || low.contains("tw") { return "TW" }
        if n.contains("🇯🇵") || low.contains("日本") || low.contains("japan") || low.contains("tokyo") || low.contains("osaka") || low.contains("jp") { return "JP" }
        if n.contains("🇸🇬") || low.contains("新加坡") || low.contains("狮城") || low.contains("singapore") || low.contains("sg") { return "SG" }
        if n.contains("🇺🇸") || low.contains("美国") || low.contains("united states") || low.contains("us") { return "US" }
        if n.contains("🇰🇷") || low.contains("韩国") || low.contains("korea") || low.contains("kr") { return "KR" }
        if n.contains("🇬🇧") || low.contains("英国") || low.contains("uk") || low.contains("gb") { return "GB" }
        if n.contains("🇩🇪") || low.contains("德国") || low.contains("germany") || low.contains("de") { return "DE" }
        return "OTHER"
    }

    static func countryLabel(_ code: String) -> String {
        switch code.uppercased() {
        case "HK": return "🇭🇰 香港"
        case "TW": return "中国台湾"
        case "JP": return "🇯🇵 日本"
        case "SG": return "🇸🇬 新加坡"
        case "US": return "🇺🇸 美国"
        case "KR": return "🇰🇷 韩国"
        case "GB": return "🇬🇧 英国"
        case "DE": return "🇩🇪 德国"
        case "FR": return "🇫🇷 法国"
        case "NL": return "🇳🇱 荷兰"
        case "CA": return "🇨🇦 加拿大"
        case "AU": return "🇦🇺 澳大利亚"
        case "OTHER": return "🌐 其他"
        default: return code.uppercased()
        }
    }

    static func splitHostPort(_ dest: String) -> (host: String, port: String, isIP: Bool) {
        if dest.hasPrefix("["), let closeIdx = dest.firstIndex(of: "]") {
            let host = String(dest[dest.index(after: dest.startIndex)..<closeIdx])
            let after = dest.index(after: closeIdx)
            let port = after < dest.endIndex && dest[after] == ":" ? String(dest[dest.index(after: after)...]) : ""
            return (host, port, true)
        }
        if let colon = dest.lastIndex(of: ":") {
            let host = String(dest[..<colon])
            let port = String(dest[dest.index(after: colon)...])
            let isIP = host.split(separator: ".").count == 4 && host.allSatisfy { $0.isNumber || $0 == "." }
            return (host, port, isIP)
        }
        let isIP = dest.split(separator: ".").count == 4 && dest.allSatisfy { $0.isNumber || $0 == "." }
        return (dest, "", isIP)
    }

    static func extractRootDomain(_ host: String) -> String {
        let parts = host.lowercased().split(separator: ".").map(String.init)
        guard parts.count >= 2 else { return host.lowercased() }
        let lastTwo = parts.suffix(2).joined(separator: ".")
        let multiTlds: Set<String> = ["com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.jp", "co.uk", "com.hk", "com.tw", "com.sg"]
        if parts.count >= 3 && multiTlds.contains(lastTwo) {
            return parts.suffix(3).joined(separator: ".")
        }
        return lastTwo
    }
}
