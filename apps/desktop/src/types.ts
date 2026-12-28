export type RoutingMode = "rule" | "global" | "direct";

export type LatencyDisplayMode = "balanced" | "real";

export type VlessTransport = "tcp" | "tls" | "reality" | "ws" | "ws-tls";

export type SubDefaultMode = "auto-fastest" | "manual";

export type RuleFailoverPolicy = "reject" | "same-region";

export type EventKind =
  | "rule-target-offline"
  | "same-region-failover"
  | "same-region-exhausted"
  | "relay-fallback-direct";

export type EventSeverity = "critical" | "warning" | "info";

export interface SubInternalRule {
  id: string;
  kind: string;
  pattern: string;
  target: string; // "AUTO" or private node name inside the subscription
  target_country?: string;
  failover: RuleFailoverPolicy;
  target_offline?: boolean;
}

export interface SubscriptionUserInfo {
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  expire_unix?: number;
}

export type OutboundConfig =
  | {
      type: "http";
      name: string;
      server: string;
      port: number;
      username?: string;
      password?: string;
      exit_ip?: string;
      country_code?: string;
      detour?: string | null;
    }
  | {
      type: "socks5";
      name: string;
      server: string;
      port: number;
      username?: string;
      password?: string;
      exit_ip?: string;
      country_code?: string;
      detour?: string | null;
    }
  | {
      type: "shadowsocks";
      name: string;
      server: string;
      port: number;
      cipher: string;
      password: string;
      exit_ip?: string;
      country_code?: string;
      detour?: string | null;
    }
  | {
      type: "trojan";
      name: string;
      server: string;
      port: number;
      password: string;
      sni?: string;
      skip_cert_verify?: boolean;
      ws_path?: string;
      ws_host?: string;
      exit_ip?: string;
      country_code?: string;
      detour?: string | null;
    }
  | {
      type: "vless";
      name: string;
      server: string;
      port: number;
      uuid: string;
      transport: VlessTransport;
      flow?: string;
      sni?: string;
      reality_public_key?: string;
      reality_short_id?: string;
      fingerprint?: string;
      ws_path?: string;
      ws_host?: string;
      skip_cert_verify?: boolean;
      exit_ip?: string;
      country_code?: string;
      detour?: string | null;
    };

export interface SubscriptionConfig {
  id: string;
  name: string;
  url: string;
  updated_at_ms: number;
  update_interval_hours?: number;
  user_info?: SubscriptionUserInfo;
  nameserver_policy?: Record<string, string>;
  nodes: OutboundConfig[];
  internal_rules?: SubInternalRule[];
  default_mode: SubDefaultMode;
  selected_node?: string;
  tolerance_ms: number;
  detour?: string | null;
}

export interface BuiltinRulesConfig {
  private_direct: boolean;
  reject_ads: boolean;
  apple_cn_direct: boolean;
  geosite_cn_direct: boolean;
  geoip_cn_direct: boolean;
  block_quic: boolean;
}

export interface BuiltinRulesetStatus {
  source_label: string;
  updated_at_ms?: number | null;
  geoip_cn_count: number;
  geosite_cn_count: number;
  apple_cn_count: number;
  ads_count: number;
}

export interface AppConfig {
  inbound: {
    mixed_port: number;
    bind_address: string;
    allow_lan?: boolean;
    system_proxy: boolean;
    tun: {
      enabled: boolean;
      mtu: number;
      fake_ip_range: string;
    };
  };
  mode: RoutingMode;
  selected_global: string | null;
  dns: {
    nameservers: string[];
    nameserver_policy?: Record<string, string>;
    fake_ip_filter?: string[];
  };
  builtin_rules?: BuiltinRulesConfig;
  outbounds: OutboundConfig[];
  subscriptions?: SubscriptionConfig[];
  rules: string[];
}

export interface NodeProbeResult {
  latency_ms: number;
  real_latency_ms?: number;
  exit_ip?: string | null;
  country_code?: string | null;
  colo?: string | null;
}

export interface NodeRuntimeTelemetry {
  latency_ms?: number | null;
  real_latency_ms?: number | null;
  exit_ip?: string | null;
  country_code?: string | null;
  consecutive_failures: number;
}

export interface SubscriptionSyncSummary {
  subscription: SubscriptionConfig;
  imported_nodes: number;
  skipped_proxies: number;
  config: AppConfig;
}

export interface RouterEvent {
  id: string;
  created_at_ms: number;
  updated_at_ms: number;
  kind: EventKind;
  severity: EventSeverity;
  subscription_id: string;
  subscription_name: string;
  rule_id: string;
  rule_expr: string;
  failed_node: string;
  expected_country?: string | null;
  backup_node?: string | null;
  blocked_hits: number;
  message: string;
  resolved: boolean;
}

export interface TrafficSnapshot {
  upload_total: number;
  download_total: number;
  upload_speed: number;
  download_speed: number;
  active_connections: number;
}

export interface EngineStatus {
  running: boolean;
  pid?: number;
  version?: string;
  is_root: boolean;
  service_mode?: boolean;
  standby?: boolean;
  config_path: string;
  mixed_port: number;
  bind_address?: string;
  allow_lan?: boolean;
  lan_ip?: string | null;
  system_proxy_enabled: boolean;
  tun_enabled: boolean;
  tun_interface: string | null;
  physical_interface: string | null;
  mode: RoutingMode;
  selected_global: string | null;
  outbound_names: string[];
  sub_active_defaults: Record<string, string>;
  node_telemetry: Record<string, NodeRuntimeTelemetry>;
  unresolved_events: number;
  builtin_ruleset?: BuiltinRulesetStatus;
  traffic: TrafficSnapshot;
}

export interface ConnectionRecord {
  id: number;
  timestamp_ms: number;
  closed_at_ms?: number | null;
  inbound: string;
  source: string;
  process_pid?: number | null;
  process_name: string | null;
  process_path?: string | null;
  destination: string;
  resolved_ip?: string | null;
  matched_rule: string;
  outbound: string;
  status: string;
  error_message?: string | null;
  upload_bytes: number;
  download_bytes: number;
}

export interface TelemetryEvent {
  status: EngineStatus;
  recent_connections: ConnectionRecord[];
  events?: RouterEvent[];
}

export interface UpdateCheckInfo {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  release_name: string;
  release_notes: string;
  published_at?: string | null;
  html_url: string;
  asset_name?: string | null;
  asset_url?: string | null;
  asset_size: number;
  sha256_url?: string | null;
  can_auto_install: boolean;
  install_target_path: string;
}

export interface UpdateProgressPayload {
  stage: string;
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
  message: string;
}

export interface SystemServiceStatus {
  supported: boolean;
  launch_at_login: boolean;
  service_installed: boolean;
  service_running: boolean;
  service_needs_repair: boolean;
  app_path: string;
  can_install: boolean;
  block_reason?: string | null;
}
