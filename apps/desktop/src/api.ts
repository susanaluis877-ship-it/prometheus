import { invoke } from "@tauri-apps/api/core";
import { fmt, getMessages } from "./i18n";
import type {
  AppConfig,
  BuiltinRulesConfig,
  BuiltinRulesetStatus,
  ConnectionRecord,
  EngineStatus,
  NodeProbeResult,
  OutboundConfig,
  RouterEvent,
  RoutingMode,
  SubDefaultMode,
  SubInternalRule,
  SubscriptionSyncSummary,
  SystemServiceStatus,
  UpdateCheckInfo,
} from "./types";

export const DAEMON_HTTP = "http://127.0.0.1:19090";
export const DAEMON_WS = "ws://127.0.0.1:19090/ws/events";

export class ApiClientError extends Error {
  code: string;
  constructor(message: string, code = "UNKNOWN") {
    super(message);
    this.code = code;
  }
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

interface DaemonIpcResponse {
  status: number;
  body: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (isTauriRuntime()) {
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? init.body : null;
    const ipcRes = await invoke<DaemonIpcResponse>("daemon_request", {
      method,
      path,
      body,
    });
    if (ipcRes.status < 200 || ipcRes.status >= 300) {
      let payload = { error: `HTTP ${ipcRes.status}`, code: "HTTP_ERROR" };
      try {
        payload = JSON.parse(ipcRes.body);
      } catch {
        // ignore
      }
      throw new ApiClientError(
        payload.error || fmt(getMessages().common.requestFailed, { status: ipcRes.status }),
        payload.code
      );
    }
    return JSON.parse(ipcRes.body) as T;
  }

  const res = await fetch(`${DAEMON_HTTP}${path}`, {
    headers: {
      "Content-Type": "application/json",
    },
    ...init,
  });
  if (!res.ok) {
    let payload = { error: `HTTP ${res.status}`, code: "HTTP_ERROR" };
    try {
      payload = await res.json();
    } catch {
      // ignore
    }
    throw new ApiClientError(
      payload.error || fmt(getMessages().common.requestFailed, { status: res.status }),
      payload.code
    );
  }
  return res.json() as Promise<T>;
}

export const api = {
  async ensureDaemon(): Promise<void> {
    if (!isTauriRuntime()) return;
    await invoke("ensure_daemon_running");
  },

  async elevateDaemonForTun(): Promise<void> {
    await invoke("elevate_daemon_for_tun");
  },

  async getSystemServiceStatus(): Promise<SystemServiceStatus> {
    if (!isTauriRuntime()) {
      return {
        supported: false,
        launch_at_login: false,
        service_installed: false,
        service_running: false,
        service_needs_repair: false,
        app_path: "/Applications/Prometheus.app",
        can_install: false,
        block_reason: getMessages().common.desktopOnly,
      };
    }
    return invoke<SystemServiceStatus>("get_system_service_status");
  },

  async setLaunchAtLogin(enabled: boolean): Promise<SystemServiceStatus> {
    return invoke<SystemServiceStatus>("set_launch_at_login", { enabled });
  },

  async installTunService(): Promise<SystemServiceStatus> {
    return invoke<SystemServiceStatus>("install_tun_service");
  },

  async uninstallTunService(): Promise<SystemServiceStatus> {
    return invoke<SystemServiceStatus>("uninstall_tun_service");
  },

  async checkAppUpdate(): Promise<UpdateCheckInfo> {
    return invoke<UpdateCheckInfo>("check_app_update");
  },

  async downloadAndInstallUpdate(): Promise<void> {
    await invoke("download_and_install_update");
  },

  getStatus: () => request<EngineStatus>("/api/status"),
  getConfig: () => request<AppConfig>("/api/config"),
  getConnections: () => request<ConnectionRecord[]>("/api/connections"),
  closeConnection: (id: number) =>
    request<{ ok: boolean; closed: boolean }>("/api/connections/close", {
      method: "POST",
      body: JSON.stringify({ id }),
    }),
  closeAllConnections: () =>
    request<{ ok: boolean; closed_count: number }>("/api/connections/close-all", {
      method: "POST",
      body: "{}",
    }),
  saveConfig: (cfg: AppConfig) =>
    request<AppConfig>("/api/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),

  getRawConfig: () => request<{ content: string }>("/api/config/raw"),
  saveRawConfig: (content: string) =>
    request<AppConfig>("/api/config/raw", {
      method: "PUT",
      body: JSON.stringify({ content }),
    }),

  setMode: (mode: RoutingMode, selected_global: string | null) =>
    request<EngineStatus>("/api/mode", {
      method: "POST",
      body: JSON.stringify({ mode, selected_global }),
    }),

  setAllowLan: (enabled: boolean) =>
    request<EngineStatus>("/api/allow-lan", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),

  setSystemProxy: (enabled: boolean) =>
    request<EngineStatus>("/api/system-proxy", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),

  setTun: (enabled: boolean) =>
    request<EngineStatus>("/api/tun", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),

  importUri: (uri: string) =>
    request<OutboundConfig>("/api/outbounds/import-uri", {
      method: "POST",
      body: JSON.stringify({ uri }),
    }),

  upsertOutbound: (original_name: string | null, outbound: OutboundConfig) =>
    request<AppConfig>("/api/outbounds/upsert", {
      method: "POST",
      body: JSON.stringify({ original_name, outbound }),
    }),

  deleteOutbound: (name: string) =>
    request<AppConfig>("/api/outbounds/delete", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),

  pingOutbound: (name: string) =>
    request<{
      name: string;
      resolved_node: string;
      latency_ms: number;
      real_latency_ms?: number;
      exit_ip?: string | null;
      country_code?: string | null;
    }>("/api/outbounds/ping", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),

  // Subscription Sub-Router APIs
  importSubscription: (url: string, name?: string) =>
    request<SubscriptionSyncSummary>("/api/subscriptions/import", {
      method: "POST",
      body: JSON.stringify({ url, name: name?.trim() || null }),
    }),

  refreshSubscription: (id: string) =>
    request<SubscriptionSyncSummary>("/api/subscriptions/refresh", {
      method: "POST",
      body: JSON.stringify({ id }),
    }),

  deleteSubscription: (id: string) =>
    request<AppConfig>("/api/subscriptions/delete", {
      method: "POST",
      body: JSON.stringify({ id }),
    }),

  probeSubscription: (id: string, node_name?: string) =>
    request<{
      id: string;
      winner?: string | null;
      results: Record<string, NodeProbeResult | null>;
      config: AppConfig;
    }>("/api/subscriptions/probe", {
      method: "POST",
      body: JSON.stringify({ id, node_name: node_name || null }),
    }),

  setSubscriptionDefaultExit: (
    id: string,
    default_mode: SubDefaultMode,
    selected_node?: string | null
  ) =>
    request<AppConfig>("/api/subscriptions/default-exit", {
      method: "POST",
      body: JSON.stringify({ id, default_mode, selected_node: selected_node || null }),
    }),

  saveSubscriptionRules: (id: string, internal_rules: SubInternalRule[]) =>
    request<AppConfig>("/api/subscriptions/rules", {
      method: "POST",
      body: JSON.stringify({ id, internal_rules }),
    }),

  setSubscriptionDetour: (id: string, detour: string | null) =>
    request<AppConfig>("/api/subscriptions/detour", {
      method: "POST",
      body: JSON.stringify({ id, detour: detour?.trim() || null }),
    }),

  // Event Center APIs
  getEvents: () => request<RouterEvent[]>("/api/events"),

  resolveEventRebind: (event_id: string, new_target: string) =>
    request<{ config: AppConfig; events: RouterEvent[] }>("/api/events/resolve-rebind", {
      method: "POST",
      body: JSON.stringify({ event_id, new_target }),
    }),

  resolveEventSameRegion: (event_id: string) =>
    request<{
      config: AppConfig;
      events: RouterEvent[];
      chosen_backup?: string | null;
    }>("/api/events/resolve-same-region", {
      method: "POST",
      body: JSON.stringify({ event_id }),
    }),

  retryRelayEvent: (event_id: string) =>
    request<RouterEvent[]>("/api/events/retry-relay", {
      method: "POST",
      body: JSON.stringify({ event_id }),
    }),

  dismissEvent: (event_id: string) =>
    request<RouterEvent[]>("/api/events/dismiss", {
      method: "POST",
      body: JSON.stringify({ event_id }),
    }),

  clearResolvedEvents: () =>
    request<RouterEvent[]>("/api/events/clear-resolved", {
      method: "POST",
      body: "{}",
    }),

  saveCustomRules: (rules: string[]) =>
    request<AppConfig>("/api/rules/custom", {
      method: "POST",
      body: JSON.stringify({ rules }),
    }),

  saveBuiltinRules: (builtin_rules: BuiltinRulesConfig) =>
    request<AppConfig>("/api/rules/builtin", {
      method: "POST",
      body: JSON.stringify(builtin_rules),
    }),

  refreshBuiltinRulesets: () =>
    request<BuiltinRulesetStatus>("/api/rules/builtin/refresh", {
      method: "POST",
      body: "{}",
    }),

  testRule: (target: string, process_name?: string) =>
    request<{ target: string; matched_rule: string }>("/api/rules/test", {
      method: "POST",
      body: JSON.stringify({ target, process_name: process_name || null }),
    }),
};
