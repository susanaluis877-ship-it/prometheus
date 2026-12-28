import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  ArrowLeft,
  Check,
  ChevronRight,
  Copy,
  ExternalLink,
  Globe,
  Layers,
  Power,
  RefreshCw,
  Server,
  Settings,
  Shield,
  Wifi,
} from "lucide-react";
import { api, ApiClientError, DAEMON_WS } from "./api";
import {
  countryNameShort,
  formatCountry,
  parseOutboundChainDisplay,
  useI18n,
  type ResolvedLocale,
} from "./i18n";
import {
  formatLatencyTooltip,
  LATENCY_MODE_EVENT,
  LATENCY_MODE_STORAGE_KEY,
  pickLatencyMs,
  readStoredLatencyMode,
} from "./latency";
import { ProcessIcon, requestProcessIcons } from "./processIcons";
import type {
  AppConfig,
  ConnectionRecord,
  EngineStatus,
  LatencyDisplayMode,
  NodeRuntimeTelemetry,
  OutboundConfig,
  RoutingMode,
  SubscriptionConfig,
  TelemetryEvent,
} from "./types";

type TrayTab = "route" | "status";
type TrayDrillPeer = { kind: "sub"; id: string } | { kind: "node"; name: string };

const REGION_PRIORITY_ORDER = [
  "HK",
  "TW",
  "JP",
  "SG",
  "US",
  "KR",
  "GB",
  "DE",
  "FR",
  "NL",
  "CA",
  "AU",
];

function inferCountryFromNodeName(name: string): string | null {
  const s = name.toLowerCase();
  if (name.includes("🇭🇰") || s.includes("香港") || s.includes("hongkong") || s.includes("hong kong") || /\bhk\b/.test(s)) return "HK";
  if (name.includes("🇹🇼") || s.includes("台湾") || s.includes("台灣") || s.includes("taiwan") || /\btw\b/.test(s)) return "TW";
  if (name.includes("🇯🇵") || s.includes("日本") || s.includes("japan") || s.includes("tokyo") || s.includes("osaka") || /\bjp\b/.test(s)) return "JP";
  if (name.includes("🇸🇬") || s.includes("新加坡") || s.includes("狮城") || s.includes("singapore") || /\bsg\b/.test(s)) return "SG";
  if (name.includes("🇺🇸") || s.includes("美国") || s.includes("美國") || s.includes("united states") || s.includes("america") || /\busa?\b/.test(s)) return "US";
  if (name.includes("🇰🇷") || s.includes("韩国") || s.includes("韓國") || s.includes("korea") || s.includes("seoul") || /\bkr\b/.test(s)) return "KR";
  if (name.includes("🇬🇧") || s.includes("英国") || s.includes("英國") || s.includes("united kingdom") || s.includes("london") || /\b(uk|gb)\b/.test(s)) return "GB";
  if (name.includes("🇩🇪") || s.includes("德国") || s.includes("germany") || s.includes("frankfurt") || /\bde\b/.test(s)) return "DE";
  if (name.includes("🇫🇷") || s.includes("法国") || s.includes("france") || /\bfr\b/.test(s)) return "FR";
  if (name.includes("🇳🇱") || s.includes("荷兰") || s.includes("netherlands") || /\bnl\b/.test(s)) return "NL";
  if (name.includes("🇨🇦") || s.includes("加拿大") || s.includes("canada") || /\bca\b/.test(s)) return "CA";
  if (name.includes("🇦🇺") || s.includes("澳大利亚") || s.includes("澳洲") || s.includes("australia") || /\bau\b/.test(s)) return "AU";
  return null;
}

interface TrayEnrichedNode {
  node: OutboundConfig;
  countryCode: string;
  latencyMs: number | null;
  telemetry?: NodeRuntimeTelemetry;
  isFailed: boolean;
}

interface TrayRegionGroup {
  code: string;
  label: string;
  nodes: TrayEnrichedNode[];
}

function groupSubNodes(
  sub: SubscriptionConfig,
  telemetry?: Record<string, NodeRuntimeTelemetry>,
  latencyMode: LatencyDisplayMode = "balanced",
  locale?: ResolvedLocale
): TrayRegionGroup[] {
  const buckets = new Map<string, TrayEnrichedNode[]>();
  for (const node of sub.nodes) {
    const key = `sub::${sub.id}::${node.name}`;
    const tel = telemetry?.[key];
    const cc = (
      tel?.country_code ??
      node.country_code ??
      inferCountryFromNodeName(node.name) ??
      "OTHER"
    ).toUpperCase();
    const latencyMs = pickLatencyMs(tel, latencyMode);
    const isFailed = (tel?.consecutive_failures ?? 0) > 0 && latencyMs == null;
    const arr = buckets.get(cc) ?? [];
    arr.push({ node, countryCode: cc, latencyMs, telemetry: tel, isFailed });
    buckets.set(cc, arr);
  }
  const groups: TrayRegionGroup[] = [];
  for (const [code, list] of buckets.entries()) {
    list.sort((a, b) => {
      const aTier = a.latencyMs != null ? 0 : a.isFailed ? 2 : 1;
      const bTier = b.latencyMs != null ? 0 : b.isFailed ? 2 : 1;
      if (aTier !== bTier) return aTier - bTier;
      return (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999);
    });
    groups.push({ code, label: countryNameShort(code, locale), nodes: list });
  }
  groups.sort((a, b) => {
    if (a.code === "OTHER") return 1;
    if (b.code === "OTHER") return -1;
    const ia = REGION_PRIORITY_ORDER.indexOf(a.code);
    const ib = REGION_PRIORITY_ORDER.indexOf(b.code);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return b.nodes.length - a.nodes.length;
  });
  return groups;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function splitHost(dest: string): string {
  const t = dest.trim();
  if (t.startsWith("[")) {
    const close = t.indexOf("]");
    if (close > 0) return t.slice(1, close);
  }
  const idx = t.lastIndexOf(":");
  return idx > 0 ? t.slice(0, idx) : t;
}

function CompactSwitch({
  checked,
  disabled,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  onChange: () => void;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onChange}
      className="relative h-[20px] w-[36px] shrink-0 rounded-full transition-colors duration-200 disabled:opacity-50"
      style={{
        backgroundColor: checked ? "var(--accent)" : "var(--border-strong)",
      }}
    >
      <span
        className={`block h-[16px] w-[16px] transform rounded-full bg-white shadow-sm transition-transform duration-200 ${
          checked ? "translate-x-[18px]" : "translate-x-[2px]"
        }`}
      />
    </button>
  );
}

export default function TrayPopover() {
  const { locale, m, fmt } = useI18n();
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [connections, setConnections] = useState<ConnectionRecord[]>([]);
  const [wsConnected, setWsConnected] = useState(false);

  useEffect(() => {
    if (connections.length === 0) return;
    requestProcessIcons(connections.slice(0, 4).map((c) => c.process_path));
  }, [connections]);

  const [trayTab, setTrayTab] = useState<TrayTab>("route");
  const [drillPeer, setDrillPeer] = useState<TrayDrillPeer | null>(null);
  const [regionFilter, setRegionFilter] = useState<string>("ALL");
  const [showAllRegions, setShowAllRegions] = useState(false);
  const [latencyMode, setLatencyMode] = useState<LatencyDisplayMode>(() =>
    readStoredLatencyMode()
  );
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [toast, setToast] = useState<{ type: "ok" | "err"; msg: string } | null>(null);

  const notify = useCallback((type: "ok" | "err", msg: string) => {
    setToast({ type, msg });
    setTimeout(() => {
      setToast((prev) => (prev?.msg === msg ? null : prev));
    }, 2400);
  }, []);

  const refreshData = useCallback(async () => {
    try {
      const [st, cfg, conns] = await Promise.all([
        api.getStatus(),
        api.getConfig(),
        api.getConnections(),
      ]);
      setStatus(st);
      setConfig(cfg);
      setConnections(conns.slice(0, 8));
    } catch {
      // ignore if daemon starting up
    }
  }, []);

  // Theme sync (Main Window + macOS system appearance)
  useEffect(() => {
    const applyStoredTheme = () => {
      const pref = localStorage.getItem("prometheus-theme") || "system";
      const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
      document.documentElement.classList.toggle(
        "dark",
        pref === "dark" || (pref === "system" && sysDark)
      );
    };
    applyStoredTheme();

    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMq = () => applyStoredTheme();
    mq.addEventListener("change", onMq);

    const onStorage = (e: StorageEvent) => {
      if (e.key === "prometheus-theme") applyStoredTheme();
      if (e.key === LATENCY_MODE_STORAGE_KEY) {
        setLatencyMode(readStoredLatencyMode());
      }
    };
    window.addEventListener("storage", onStorage);

    let unlistenSync: (() => void) | null = null;
    let unlistenLatencySync: (() => void) | null = null;
    let unlistenOpened: (() => void) | null = null;
    let unlistenWinTheme: (() => void) | null = null;

    listen<{ resolved: string }>("prometheus-theme-sync", (ev) => {
      document.documentElement.classList.toggle("dark", ev.payload.resolved === "dark");
    })
      .then((fn) => {
        unlistenSync = fn;
      })
      .catch(() => {});

    listen<LatencyDisplayMode>(LATENCY_MODE_EVENT, (ev) => {
      if (ev.payload === "balanced" || ev.payload === "real") {
        setLatencyMode(ev.payload);
      }
    })
      .then((fn) => {
        unlistenLatencySync = fn;
      })
      .catch(() => {});

    listen("prometheus-tray-opened", () => {
      setDrillPeer(null);
      setRegionFilter("ALL");
      setShowAllRegions(false);
      setLatencyMode(readStoredLatencyMode());
      refreshData();
    })
      .then((fn) => {
        unlistenOpened = fn;
      })
      .catch(() => {});

    try {
      getCurrentWindow()
        .onThemeChanged(({ payload }) => {
          const pref = localStorage.getItem("prometheus-theme") || "system";
          if (pref === "system") {
            document.documentElement.classList.toggle("dark", payload === "dark");
          }
        })
        .then((fn) => {
          unlistenWinTheme = fn;
        })
        .catch(() => {});
    } catch {
      // ignore outside Tauri
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (drillPeer) {
          setDrillPeer(null);
        } else {
          invoke("hide_tray_window").catch(() => {});
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      mq.removeEventListener("change", onMq);
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("keydown", onKeyDown);
      if (unlistenSync) unlistenSync();
      if (unlistenLatencySync) unlistenLatencySync();
      if (unlistenOpened) unlistenOpened();
      if (unlistenWinTheme) unlistenWinTheme();
    };
  }, [drillPeer, refreshData]);

  // Initial fetch & lightweight live WebSocket telemetry stream (`?lite=1`, max 8 recent conns)
  useEffect(() => {
    refreshData();
    let activeWs: WebSocket | null = null;
    let closed = false;
    let daemonClosing = false;
    let lastMessageAt = Date.now();
    let retry: ReturnType<typeof setTimeout> | null = null;
    let unlistenClosing: (() => void) | null = null;
    let unlistenTrayWake: (() => void) | null = null;

    const clearRetry = () => {
      if (retry) {
        clearTimeout(retry);
        retry = null;
      }
    };

    const connect = () => {
      if (closed || daemonClosing) return;
      clearRetry();
      const ws = new WebSocket(`${DAEMON_WS}?lite=1`);
      activeWs = ws;
      lastMessageAt = Date.now();

      ws.onopen = () => {
        if (ws !== activeWs) return;
        lastMessageAt = Date.now();
        setWsConnected(true);
        refreshData();
      };
      ws.onmessage = (ev) => {
        if (ws !== activeWs) return;
        lastMessageAt = Date.now();
        try {
          const data = JSON.parse(ev.data) as TelemetryEvent;
          setStatus(data.status);
          setConnections(data.recent_connections);
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        if (ws !== activeWs) return;
        activeWs = null;
        setWsConnected(false);
        if (!closed && !daemonClosing) {
          clearRetry();
          retry = setTimeout(() => {
            api
              .ensureDaemon()
              .catch(() => {})
              .finally(() => {
                if (!closed && !daemonClosing) connect();
              });
          }, 1500);
        }
      };
      ws.onerror = () => {
        if (ws !== activeWs) return;
        ws.close();
      };
    };

    const forceReconnect = () => {
      if (closed || daemonClosing) return;
      clearRetry();
      const prev = activeWs;
      activeWs = null;
      if (prev) {
        try {
          prev.close();
        } catch {
          // ignore
        }
      }
      setWsConnected(false);
      connect();
    };

    const ensureFresh = () => {
      if (closed || daemonClosing) return;
      if (
        !activeWs ||
        activeWs.readyState !== WebSocket.OPEN ||
        Date.now() - lastMessageAt > 3000
      ) {
        forceReconnect();
      }
    };

    listen("prometheus-daemon-closing", () => {
      daemonClosing = true;
      clearRetry();
      const prev = activeWs;
      activeWs = null;
      prev?.close();
    })
      .then((fn) => {
        unlistenClosing = fn;
      })
      .catch(() => {});

    listen("prometheus-tray-opened", () => {
      ensureFresh();
    })
      .then((fn) => {
        unlistenTrayWake = fn;
      })
      .catch(() => {});

    const watchdog = setInterval(() => {
      if (closed || daemonClosing) return;
      if (activeWs && activeWs.readyState === WebSocket.OPEN && Date.now() - lastMessageAt > 5000) {
        forceReconnect();
      }
    }, 2500);

    const onWake = () => {
      if (document.visibilityState === "hidden") return;
      ensureFresh();
    };
    window.addEventListener("focus", onWake);
    document.addEventListener("visibilitychange", onWake);

    connect();
    return () => {
      closed = true;
      clearRetry();
      clearInterval(watchdog);
      window.removeEventListener("focus", onWake);
      document.removeEventListener("visibilitychange", onWake);
      if (unlistenClosing) unlistenClosing();
      if (unlistenTrayWake) unlistenTrayWake();
      const prev = activeWs;
      activeWs = null;
      prev?.close();
    };
  }, [refreshData]);

  const subscriptions = useMemo(() => config?.subscriptions ?? [], [config]);
  const outbounds = useMemo(() => config?.outbounds ?? [], [config]);

  const activeSub = useMemo(() => {
    if (drillPeer?.kind === "sub") {
      return subscriptions.find((s) => s.id === drillPeer.id) ?? null;
    }
    return null;
  }, [drillPeer, subscriptions]);

  const activeNode = useMemo(() => {
    if (drillPeer?.kind === "node") {
      return outbounds.find((o) => o.name === drillPeer.name) ?? null;
    }
    return null;
  }, [drillPeer, outbounds]);

  const effectiveAllowLan = useMemo(() => {
    if (status?.allow_lan !== undefined) return status.allow_lan;
    if (config?.inbound.allow_lan) return true;
    const bind = config?.inbound.bind_address?.trim();
    return !!bind && bind !== "127.0.0.1" && bind !== "::1" && bind !== "localhost";
  }, [status, config]);

  const openMain = (opts?: {
    tab?: string;
    openSettings?: boolean;
    peerKind?: string;
    peerId?: string;
    subTab?: string;
  }) => {
    invoke("open_main_window", {
      tab: opts?.tab ?? null,
      openSettings: opts?.openSettings ?? null,
      peerKind: opts?.peerKind ?? null,
      peerId: opts?.peerId ?? null,
      subTab: opts?.subTab ?? null,
    }).catch(() => {});
  };

  const handleModeChange = async (mode: RoutingMode, selectedGlobal?: string | null) => {
    try {
      const chosen = selectedGlobal !== undefined ? selectedGlobal : status?.selected_global ?? null;
      setStatus(await api.setMode(mode, chosen));
      setConfig(await api.getConfig());
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    }
  };

  const handleToggleSystemProxy = async () => {
    if (!status) return;
    setBusyAction("sysproxy");
    try {
      const next = !status.system_proxy_enabled;
      setStatus(await api.setSystemProxy(next));
      notify("ok", next ? m.toasts.sysProxyEnabled : m.toasts.sysProxyDisabled);
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleTun = async () => {
    if (!status) return;
    setBusyAction("tun");
    const target = !status.tun_enabled;
    try {
      setStatus(await api.setTun(target));
      notify("ok", target ? m.toasts.tunStartedShort : m.toasts.tunStoppedShort);
    } catch (e: unknown) {
      if (e instanceof ApiClientError && e.code === "REQUIRES_ROOT" && target) {
        try {
          notify("ok", m.toasts.tunAuthPromptShort);
          await api.elevateDaemonForTun();
          await refreshData();
          notify("ok", m.toasts.tunStartedShort);
        } catch (elevErr: unknown) {
          notify("err", elevErr instanceof Error ? elevErr.message : String(elevErr));
        }
      } else {
        notify("err", e instanceof Error ? e.message : String(e));
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleAllowLan = async () => {
    if (!status) return;
    setBusyAction("allow-lan");
    const next = !effectiveAllowLan;
    try {
      const nextStatus = await api.setAllowLan(next);
      setStatus(nextStatus);
      setConfig(await api.getConfig());
      notify("ok", next ? m.toasts.lanEnabled : m.toasts.lanDisabledShort);
    } catch (e: unknown) {
      if (config && e instanceof ApiClientError && e.message.includes("404")) {
        try {
          const saved = await api.saveConfig({
            ...config,
            inbound: {
              ...config.inbound,
              allow_lan: next,
              bind_address: next ? "0.0.0.0" : "127.0.0.1",
            },
          });
          setConfig(saved);
          setStatus(await api.getStatus());
          notify("ok", next ? m.toasts.lanEnabled : m.toasts.lanDisabledShort);
          return;
        } catch (err2: unknown) {
          notify("err", err2 instanceof Error ? err2.message : String(err2));
          return;
        }
      }
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleSelectSubExit = async (
    subId: string,
    mode: "auto-fastest" | "manual",
    nodeName?: string | null
  ) => {
    try {
      setConfig(await api.setSubscriptionDefaultExit(subId, mode, nodeName ?? null));
      setStatus(await api.getStatus());
      notify(
        "ok",
        mode === "auto-fastest"
          ? m.toasts.traySubExitAuto
          : fmt(m.toasts.traySubExitManual, { node: nodeName ?? "" })
      );
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    }
  };

  const handleProbeSub = async (subId: string) => {
    setBusyAction(`probe-${subId}`);
    try {
      const res = await api.probeSubscription(subId);
      setConfig(res.config);
      setStatus(await api.getStatus());
      notify(
        "ok",
        res.winner
          ? fmt(m.toasts.trayProbeFinishedWinner, { winner: res.winner })
          : m.toasts.trayProbeFinished
      );
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handlePingStandalone = async (name: string) => {
    setBusyAction(`ping-${name}`);
    try {
      const res = await api.pingOutbound(name);
      const [cfg, st] = await Promise.all([api.getConfig(), api.getStatus()]);
      setConfig(cfg);
      setStatus(st);
      const shown =
        latencyMode === "real" ? res.real_latency_ms ?? res.latency_ms : res.latency_ms;
      const dual =
        res.real_latency_ms != null
          ? latencyMode === "real"
            ? fmt(m.latency.pingDualBalancedCompact, { ms: res.latency_ms })
            : fmt(m.latency.pingDualRealCompact, { ms: res.real_latency_ms })
          : "";
      notify("ok", `${name}: ${shown} ms${dual}`);
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div
      className="relative flex h-screen w-screen flex-col overflow-hidden rounded-[16px] text-xs"
      style={{
        backgroundColor: "var(--bg-app)",
        color: "var(--text-primary)",
        border: "1px solid var(--border-strong)",
      }}
    >
      {/* Floating Quiet Toast inside Popover */}
      {toast && (
        <div
          className="cl-card pointer-events-none fixed left-3 right-3 top-2.5 z-50 flex items-center gap-2 px-3 py-1.5 text-[11px] shadow-md"
        >
          <span
            className="h-1.5 w-1.5 shrink-0 rounded-full"
            style={{
              backgroundColor:
                toast.type === "ok" ? "var(--ok-text)" : "var(--danger-text)",
            }}
          />
          <span className="truncate">{toast.msg}</span>
        </div>
      )}

      {/* ====================================================================
          LEVEL 2A: SUBSCRIPTION DRILL-IN (Claude Projects Paradigm inside Tray!)
         ==================================================================== */}
      {activeSub ? (
        (() => {
          const groups = groupSubNodes(activeSub, status?.node_telemetry, latencyMode, locale);
          const effRegion = groups.some((g) => g.code === regionFilter)
            ? regionFilter
            : "ALL";
          const listNodes =
            effRegion === "ALL"
              ? groups.flatMap((g) => g.nodes)
              : groups.find((g) => g.code === effRegion)?.nodes ?? [];
          const visibleRegions = showAllRegions
            ? groups
            : groups.filter((rg, idx) => idx < 4 || rg.code === effRegion);
          const hiddenCount = groups.length - visibleRegions.length;
          const activeDef =
            status?.sub_active_defaults?.[activeSub.id] ?? activeSub.nodes[0]?.name;

          return (
            <>
              {/* Level-2 Header: Back + Title + Quick Probe */}
              <div
                className="flex shrink-0 items-center justify-between gap-2 px-3 pb-2.5 pt-3"
                style={{ borderBottom: "1px solid var(--border-subtle)" }}
              >
                <button
                  type="button"
                  onClick={() => {
                    setDrillPeer(null);
                    setRegionFilter("ALL");
                    setShowAllRegions(false);
                  }}
                  className="cl-btn-ghost -ml-1 inline-flex items-center gap-1 px-2 py-1 text-xs font-medium"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>{m.common.back}</span>
                </button>

                <span className="min-w-0 flex-1 truncate text-center text-[13px] font-semibold">
                  {activeSub.name}
                </span>

                <button
                  type="button"
                  disabled={busyAction === `probe-${activeSub.id}`}
                  onClick={() => handleProbeSub(activeSub.id)}
                  className="cl-btn-ghost inline-flex items-center gap-1 px-2 py-1 text-[11px]"
                  title={m.tray.probeAllTooltip}
                >
                  <RefreshCw
                    className={`h-3 w-3 ${
                      busyAction === `probe-${activeSub.id}` ? "animate-spin" : ""
                    }`}
                  />
                  <span>{m.common.testSpeed}</span>
                </button>
              </div>

              {/* Auto-Fastest Quick Row + Collapsible Region Pills */}
              <div
                className="shrink-0 space-y-2 px-3 py-2.5"
                style={{ borderBottom: "1px solid var(--border-subtle)" }}
              >
                <button
                  type="button"
                  onClick={() => handleSelectSubExit(activeSub.id, "auto-fastest", null)}
                  className="flex w-full items-center justify-between gap-2 rounded-xl px-3 py-2 text-left transition-colors"
                  style={{
                    backgroundColor:
                      activeSub.default_mode === "auto-fastest"
                        ? "var(--accent-soft)"
                        : "var(--bg-subtle)",
                  }}
                >
                  <div className="min-w-0">
                    <div
                      className="text-[12px] font-medium"
                      style={{
                        color:
                          activeSub.default_mode === "auto-fastest"
                            ? "var(--accent-text)"
                            : "var(--text-primary)",
                      }}
                    >
                      {m.tray.autoFastestTitle}
                    </div>
                    <div
                      className="truncate font-mono text-[10.5px]"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {fmt(m.tray.currentBest, { name: activeDef ?? "-" })}
                    </div>
                  </div>
                  {activeSub.default_mode === "auto-fastest" && (
                    <Check
                      className="h-3.5 w-3.5 shrink-0"
                      style={{ color: "var(--accent-text)" }}
                    />
                  )}
                </button>

                {status?.mode === "global" && status.selected_global !== activeSub.name && (
                  <button
                    type="button"
                    onClick={() => handleModeChange("global", activeSub.name)}
                    className="cl-btn-secondary w-full py-1.5 text-[11px]"
                  >
                    {fmt(m.tray.setSubAsGlobal, { name: activeSub.name })}
                  </button>
                )}

                <div className="flex flex-wrap items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setRegionFilter("ALL")}
                    className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium transition ${
                      effRegion === "ALL" ? "cl-pill-accent" : "cl-pill"
                    }`}
                  >
                    {fmt(m.outbounds.allNodesCount, { count: activeSub.nodes.length })}
                  </button>
                  {visibleRegions.map((rg) => (
                    <button
                      key={rg.code}
                      type="button"
                      onClick={() => setRegionFilter(rg.code)}
                      className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium transition ${
                        effRegion === rg.code ? "cl-pill-accent" : "cl-pill"
                      }`}
                    >
                      {rg.label} {rg.nodes.length}
                    </button>
                  ))}
                  {(hiddenCount > 0 || showAllRegions) && groups.length > 4 && (
                    <button
                      type="button"
                      onClick={() => setShowAllRegions((v) => !v)}
                      className="rounded-full px-2 py-0.5 text-[10.5px]"
                      style={{
                        color: "var(--text-secondary)",
                        border: "1px dashed var(--border-strong)",
                      }}
                    >
                      {showAllRegions ? m.common.collapse : `+${hiddenCount} ▾`}
                    </button>
                  )}
                </div>
              </div>

              {/* Scrollable Internal Node Picker */}
              <div className="min-h-0 flex-1 divide-y overflow-y-auto px-1">
                {listNodes.map((item) => {
                  const isPicked =
                    activeSub.default_mode === "manual" &&
                    activeSub.selected_node === item.node.name;
                  return (
                    <button
                      key={item.node.name}
                      type="button"
                      onClick={() =>
                        handleSelectSubExit(activeSub.id, "manual", item.node.name)
                      }
                      className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-subtle)]"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <div className="flex min-w-0 items-center gap-1.5">
                        {item.countryCode !== "OTHER" && (
                          <span className="cl-pill shrink-0 px-1.5 py-0.5 text-[10px]">
                            {countryNameShort(item.countryCode, locale)}
                          </span>
                        )}
                        <span
                          className="truncate text-[12px]"
                          style={{
                            fontWeight: isPicked ? 600 : 400,
                            color: isPicked
                              ? "var(--accent-text)"
                              : "var(--text-primary)",
                          }}
                        >
                          {item.node.name}
                        </span>
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        <span
                          title={formatLatencyTooltip(item.telemetry, locale)}
                          className={`font-mono text-[10.5px] tabular-nums ${
                            item.latencyMs != null
                              ? "cl-pill-ok px-1.5 py-0.5"
                              : item.isFailed
                              ? "cl-pill-danger px-1.5 py-0.5"
                              : ""
                          }`}
                          style={
                            item.latencyMs == null && !item.isFailed
                              ? { color: "var(--text-muted)" }
                              : undefined
                          }
                        >
                          {item.latencyMs != null
                            ? `${item.latencyMs}ms`
                            : item.isFailed
                            ? m.common.timeout
                            : "-"}
                        </span>
                        {isPicked && (
                          <Check
                            className="h-3.5 w-3.5"
                            style={{ color: "var(--accent-text)" }}
                          />
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Level-2 Footer */}
              <div
                className="flex shrink-0 items-center justify-between px-3.5 py-2.5"
                style={{ borderTop: "1px solid var(--border-subtle)" }}
              >
                <button
                  type="button"
                  onClick={() =>
                    openMain({
                      tab: "outbounds",
                      peerKind: "sub",
                      peerId: activeSub.id,
                      subTab: "rules",
                    })
                  }
                  className="cl-btn-ghost -ml-1.5 inline-flex items-center gap-1.5 px-2 py-1 text-xs"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>{m.tray.manageSubRules}</span>
                </button>

                <button
                  type="button"
                  onClick={() => invoke("quit_app").catch(() => {})}
                  className="cl-btn-ghost -mr-1.5 inline-flex items-center gap-1.5 px-2 py-1 text-xs"
                >
                  <Power className="h-3.5 w-3.5" />
                  <span>{m.common.quit}</span>
                </button>
              </div>
            </>
          );
        })()
      ) : activeNode ? (
        /* ==================================================================
           LEVEL 2B: STANDALONE NODE QUICK INSPECTOR
           ================================================================== */
        (() => {
          const tel = status?.node_telemetry?.[`top::${activeNode.name}`];
          const cc = tel?.country_code ?? activeNode.country_code;
          const exitIp = tel?.exit_ip ?? activeNode.exit_ip;
          const ms = pickLatencyMs(tel, latencyMode);
          const balancedMs = tel?.latency_ms ?? null;
          const realMs = tel?.real_latency_ms ?? null;
          const isGlobal =
            status?.mode === "global" && status.selected_global === activeNode.name;
          const protoLabel =
            activeNode.type === "vless" && activeNode.transport === "reality"
              ? "VLESS · REALITY"
              : activeNode.type.toUpperCase();

          return (
            <>
              <div
                className="flex shrink-0 items-center justify-between gap-2 px-3 pb-2.5 pt-3"
                style={{ borderBottom: "1px solid var(--border-subtle)" }}
              >
                <button
                  type="button"
                  onClick={() => setDrillPeer(null)}
                  className="cl-btn-ghost -ml-1 inline-flex items-center gap-1 px-2 py-1 text-xs font-medium"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>{m.common.back}</span>
                </button>
                <span className="min-w-0 flex-1 truncate text-center text-[13px] font-semibold">
                  {activeNode.name}
                </span>
                <span className="w-12" />
              </div>

              <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
                <div className="cl-card divide-y overflow-hidden">
                  <div
                    className="flex items-center justify-between px-3.5 py-2.5"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span style={{ color: "var(--text-muted)" }}>{m.tray.protocol}</span>
                    <span className="cl-pill px-2 py-0.5 font-mono text-[10.5px]">
                      {protoLabel}
                    </span>
                  </div>
                  <div
                    className="flex items-center justify-between gap-2 px-3.5 py-2.5"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span style={{ color: "var(--text-muted)" }}>{m.tray.entryAddress}</span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard
                          ?.writeText(`${activeNode.server}:${activeNode.port}`)
                          .catch(() => {});
                        notify("ok", m.toasts.serverAddressCopied);
                      }}
                      className="inline-flex items-center gap-1 font-mono text-[11px] hover:opacity-80"
                    >
                      <span>
                        {activeNode.server}:{activeNode.port}
                      </span>
                      <Copy className="h-3 w-3 opacity-55" />
                    </button>
                  </div>
                  <div
                    className="flex items-center justify-between px-3.5 py-2.5"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.region}</span>
                    <span className="font-mono text-[11px]">
                      {cc ? formatCountry(cc, locale) : m.common.pendingProbe}
                    </span>
                  </div>
                  <div
                    className="flex items-center justify-between gap-2 px-3.5 py-2.5"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.latency}</span>
                    <div
                      className="flex items-center gap-1.5 font-mono text-[11px] tabular-nums"
                      title={formatLatencyTooltip(tel, locale)}
                    >
                      {balancedMs != null && realMs != null ? (
                        <>
                          <span
                            style={{
                              color:
                                latencyMode === "balanced"
                                  ? "var(--ok-text)"
                                  : "var(--text-secondary)",
                              fontWeight: latencyMode === "balanced" ? 600 : 400,
                            }}
                          >
                            {fmt(m.common.balancedCompact, { ms: balancedMs })}
                          </span>
                          <span style={{ color: "var(--text-muted)" }}>·</span>
                          <span
                            style={{
                              color:
                                latencyMode === "real"
                                  ? "var(--ok-text)"
                                  : "var(--text-secondary)",
                              fontWeight: latencyMode === "real" ? 600 : 400,
                            }}
                          >
                            {fmt(m.common.realCompact, { ms: realMs })}
                          </span>
                        </>
                      ) : (
                        <span>{ms != null ? `${ms} ms` : m.common.pendingProbe}</span>
                      )}
                    </div>
                  </div>
                  {exitIp && (
                    <div
                      className="flex items-center justify-between px-3.5 py-2.5"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.testedExitIp}</span>
                      <span className="font-mono text-[11px]">{exitIp}</span>
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  <button
                    type="button"
                    disabled={busyAction === `ping-${activeNode.name}`}
                    onClick={() => handlePingStandalone(activeNode.name)}
                    className="cl-btn-secondary flex w-full items-center justify-center gap-1.5 py-2 text-xs"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${
                        busyAction === `ping-${activeNode.name}` ? "animate-spin" : ""
                      }`}
                    />
                    <span>
                      {busyAction === `ping-${activeNode.name}`
                        ? m.tray.probingAndGeo
                        : m.tray.probeAndGeoNow}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleModeChange("global", activeNode.name)}
                    className={`${
                      isGlobal ? "cl-btn-secondary" : "cl-btn-primary"
                    } flex w-full items-center justify-center gap-1.5 py-2 text-xs`}
                  >
                    {isGlobal && (
                      <Check
                        className="h-3.5 w-3.5"
                        style={{ color: "var(--ok-text)" }}
                      />
                    )}
                    <span>
                      {isGlobal ? m.tray.currentGlobalExit : m.tray.switchToGlobalExit}
                    </span>
                  </button>
                </div>
              </div>

              <div
                className="flex shrink-0 items-center justify-between px-3.5 py-2.5"
                style={{ borderTop: "1px solid var(--border-subtle)" }}
              >
                <button
                  type="button"
                  onClick={() =>
                    openMain({
                      tab: "outbounds",
                      peerKind: "node",
                      peerId: activeNode.name,
                    })
                  }
                  className="cl-btn-ghost -ml-1.5 inline-flex items-center gap-1.5 px-2 py-1 text-xs"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>{m.tray.editInMainWindow}</span>
                </button>

                <button
                  type="button"
                  onClick={() => invoke("quit_app").catch(() => {})}
                  className="cl-btn-ghost -mr-1.5 inline-flex items-center gap-1.5 px-2 py-1 text-xs"
                >
                  <Power className="h-3.5 w-3.5" />
                  <span>{m.common.quit}</span>
                </button>
              </div>
            </>
          );
        })()
      ) : (
        /* ==================================================================
           LEVEL 1: CC-SWITCH × CLAUDE EDITORIAL POPOVER HOME
           ================================================================== */
        <>
          {/* Header: Brand Wordmark + Quiet Status Dot + Settings Icon */}
          <header className="flex shrink-0 items-center justify-between px-4 pb-2.5 pt-3.5">
            <div className="flex items-center gap-2">
              <span className="cl-heading text-[16px] font-semibold">Prometheus</span>
              <span
                className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 font-mono text-[10px] tabular-nums"
                style={{
                  backgroundColor: "var(--bg-subtle)",
                  color: "var(--text-secondary)",
                }}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    wsConnected ? "" : "animate-pulse"
                  }`}
                  style={{
                    backgroundColor: wsConnected ? "var(--ok-text)" : "#d97706",
                  }}
                />
                <span>:{status?.mixed_port ?? 7890}</span>
              </span>
            </div>

            <button
              type="button"
              onClick={() => openMain({ openSettings: true })}
              className="cl-btn-ghost -mr-1.5 p-1.5"
              title={m.tray.settingsTooltip}
            >
              <Settings className="h-4 w-4" />
            </button>
          </header>

          {/* CC Switch-Style Full-Width Segmented Switcher */}
          <div className="shrink-0 px-4 pb-3">
            <div className="cl-segmented grid grid-cols-2 text-xs">
              <button
                type="button"
                data-active={trayTab === "route"}
                onClick={() => setTrayTab("route")}
                className="cl-segmented-item py-1.5 font-medium"
              >
                {m.tray.tabRoute}
              </button>
              <button
                type="button"
                data-active={trayTab === "status"}
                onClick={() => setTrayTab("status")}
                className="cl-segmented-item py-1.5 font-medium"
              >
                {m.tray.tabStatus}
              </button>
            </div>
          </div>

          {/* Middle Dynamic Workspace */}
          {trayTab === "route" ? (
            <div className="min-h-0 flex-1 overflow-y-auto px-3 pb-2">
              {/* 1-Click Routing Mode Row */}
              <div className="mb-2.5 grid grid-cols-3 gap-1.5 px-1">
                {(
                  [
                    { id: "rule", label: m.overview.modeRule },
                    { id: "global", label: m.overview.modeGlobal },
                    { id: "direct", label: m.overview.modeDirect },
                  ] as const
                ).map((modeOpt) => {
                  const active = status?.mode === modeOpt.id;
                  return (
                    <button
                      key={modeOpt.id}
                      type="button"
                      onClick={() => handleModeChange(modeOpt.id)}
                      className="rounded-lg py-1.5 text-[11.5px] font-medium transition-colors"
                      style={{
                        backgroundColor: active
                          ? "var(--accent-soft)"
                          : "var(--bg-subtle)",
                        color: active ? "var(--accent-text)" : "var(--text-secondary)",
                      }}
                    >
                      {modeOpt.label}
                    </button>
                  );
                })}
              </div>

              {/* CC Switch-Style Peer List (Subscriptions & Standalone Nodes with `›` Drill-In) */}
              {subscriptions.length === 0 && outbounds.length === 0 ? (
                <div className="py-10 text-center">
                  <div className="text-xs font-medium">{m.tray.emptyPeers}</div>
                  <button
                    type="button"
                    onClick={() => openMain({ tab: "outbounds" })}
                    className="mt-2 text-[11px] font-medium hover:opacity-80"
                    style={{ color: "var(--accent-text)" }}
                  >
                    {m.tray.openMainToAdd}
                  </button>
                </div>
              ) : (
                <div className="space-y-0.5">
                  {subscriptions.map((sub) => {
                    const activeDef =
                      status?.sub_active_defaults?.[sub.id] ?? sub.nodes[0]?.name;
                    const activeTel = activeDef
                      ? status?.node_telemetry?.[`sub::${sub.id}::${activeDef}`]
                      : undefined;
                    const activeMs = pickLatencyMs(activeTel, latencyMode);
                    const isGlobalSelected =
                      status?.mode === "global" && status.selected_global === sub.name;

                    return (
                      <button
                        key={sub.id}
                        type="button"
                        onClick={() => setDrillPeer({ kind: "sub", id: sub.id })}
                        className="group flex w-full items-center gap-3 rounded-xl px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-subtle)]"
                      >
                        <div
                          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full"
                          style={{
                            backgroundColor: "var(--accent-soft)",
                            color: "var(--accent-text)",
                          }}
                        >
                          <Layers className="h-4 w-4" />
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-[13px] font-semibold">
                              {sub.name}
                            </span>
                            {isGlobalSelected && (
                              <span className="cl-pill-accent shrink-0 px-1.5 py-0.5 text-[9.5px] font-medium">
                                {m.common.global}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 flex items-center gap-1 truncate text-[11px]">
                            <span style={{ color: "var(--text-secondary)" }}>
                              {sub.default_mode === "auto-fastest" ? m.common.auto : m.common.manual} ·
                            </span>
                            <span
                              className="truncate font-medium"
                              style={{ color: "var(--accent-text)" }}
                            >
                              {activeDef ?? fmt(m.common.nodesUnit, { count: sub.nodes.length })}
                            </span>
                            {activeMs != null && (
                              <span
                                title={formatLatencyTooltip(activeTel, locale)}
                                className="shrink-0 font-mono text-[10px] tabular-nums"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {activeMs}ms
                              </span>
                            )}
                          </div>
                        </div>

                        <ChevronRight
                          className="h-4 w-4 shrink-0 transition-transform group-hover:translate-x-0.5"
                          style={{ color: "var(--text-muted)" }}
                        />
                      </button>
                    );
                  })}

                  {outbounds.map((node) => {
                    const tel = status?.node_telemetry?.[`top::${node.name}`];
                    const cc = tel?.country_code ?? node.country_code;
                    const ms = pickLatencyMs(tel, latencyMode);
                    const isGlobalSelected =
                      status?.mode === "global" && status.selected_global === node.name;

                    return (
                      <button
                        key={node.name}
                        type="button"
                        onClick={() => setDrillPeer({ kind: "node", name: node.name })}
                        className="group flex w-full items-center gap-3 rounded-xl px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-subtle)]"
                      >
                        <div
                          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full"
                          style={{
                            backgroundColor: "var(--bg-subtle)",
                            color: "var(--text-secondary)",
                          }}
                        >
                          <Server className="h-4 w-4" />
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-[13px] font-semibold">
                              {node.name}
                            </span>
                            {isGlobalSelected && (
                              <span className="cl-pill-accent shrink-0 px-1.5 py-0.5 text-[9.5px] font-medium">
                                {m.common.global}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 flex items-center gap-1.5 truncate text-[11px]">
                            <span
                              className="uppercase"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {node.type}
                            </span>
                            {cc && (
                              <>
                                <span style={{ color: "var(--text-muted)" }}>·</span>
                                <span style={{ color: "var(--text-secondary)" }}>
                                  {countryNameShort(cc, locale)}
                                </span>
                              </>
                            )}
                            {ms != null && (
                              <>
                                <span style={{ color: "var(--text-muted)" }}>·</span>
                                <span
                                  title={formatLatencyTooltip(tel, locale)}
                                  className="font-mono font-medium tabular-nums"
                                  style={{ color: "var(--ok-text)" }}
                                >
                                  {ms} ms
                                </span>
                              </>
                            )}
                          </div>
                        </div>

                        <ChevronRight
                          className="h-4 w-4 shrink-0 transition-transform group-hover:translate-x-0.5"
                          style={{ color: "var(--text-muted)" }}
                        />
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          ) : (
            /* Tab 2: Live Traffic & Recent Connections Peek */
            <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto px-4 pb-2">
              <div className="cl-card overflow-hidden">
                <div className="grid grid-cols-2 divide-x p-3">
                  <div className="pr-3">
                    <div
                      className="text-[10.5px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {m.tray.liveUpload}
                    </div>
                    <div className="mt-0.5 font-mono text-[14px] font-semibold tabular-nums">
                      ↑ {formatBytes(status?.traffic.upload_speed ?? 0)}/s
                    </div>
                  </div>
                  <div
                    className="pl-3"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div
                      className="text-[10.5px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {m.tray.liveDownload}
                    </div>
                    <div className="mt-0.5 font-mono text-[14px] font-semibold tabular-nums">
                      ↓ {formatBytes(status?.traffic.download_speed ?? 0)}/s
                    </div>
                  </div>
                </div>

                <div
                  className="flex items-center justify-between px-3 py-2 font-mono text-[10.5px] tabular-nums"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    borderTop: "1px solid var(--border-subtle)",
                    color: "var(--text-secondary)",
                  }}
                >
                  <span>
                    {fmt(m.tray.activeCount, {
                      count: status?.traffic.active_connections ?? 0,
                    })}
                  </span>
                  <span>
                    {m.tray.cumulativePrefix}↑{formatBytes(status?.traffic.upload_total ?? 0)} / ↓
                    {formatBytes(status?.traffic.download_total ?? 0)}
                  </span>
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between px-0.5 text-[11px]">
                  <span style={{ color: "var(--text-secondary)" }}>
                    {m.tray.recentConnections}
                  </span>
                  <button
                    type="button"
                    onClick={() => openMain({ tab: "activity" })}
                    className="font-medium hover:opacity-80"
                    style={{ color: "var(--accent-text)" }}
                  >
                    {m.tray.viewAll}
                  </button>
                </div>

                <div className="cl-card divide-y overflow-hidden">
                  {connections.length === 0 ? (
                    <div
                      className="py-5 text-center text-[11px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {m.tray.noLiveRequests}
                    </div>
                  ) : (
                    connections.slice(0, 4).map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => openMain({ tab: "activity" })}
                        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors hover:bg-[var(--bg-subtle)]"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <ProcessIcon
                            processPath={c.process_path}
                            processName={c.process_name}
                            size={18}
                          />
                          <div className="min-w-0">
                            <div className="truncate font-mono text-[11.5px] font-medium">
                              {splitHost(c.destination)}
                            </div>
                            {c.process_name && (
                              <div
                                className="truncate text-[10px]"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {c.process_name}
                              </div>
                            )}
                          </div>
                        </div>
                        {(() => {
                          const chain = parseOutboundChainDisplay(c.outbound, locale);
                          return (
                            <span
                              title={chain.full}
                              className={`max-w-[116px] shrink-0 truncate px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                                c.status === "rejected" || c.outbound.includes("REJECT")
                                  ? "cl-pill-danger"
                                  : c.outbound === "DIRECT"
                                  ? "cl-pill-ok"
                                  : chain.isRelayFallback
                                  ? "cl-pill"
                                  : "cl-pill-accent"
                              }`}
                              style={
                                chain.isRelayFallback
                                  ? {
                                      color: "#b45309",
                                      backgroundColor: "rgba(217, 119, 6, 0.12)",
                                      borderColor: "rgba(217, 119, 6, 0.28)",
                                    }
                                  : undefined
                              }
                            >
                              {chain.via ? `↳ ${chain.exit}` : chain.exit}
                            </span>
                          );
                        })()}
                      </button>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Persistent Quick Toggles Section (EXACT CC Switch Bottom Rhythm) */}
          <div
            className="shrink-0 space-y-2.5 px-4 py-3"
            style={{ borderTop: "1px solid var(--border-subtle)" }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 text-[12.5px]">
                <Globe
                  className="h-3.5 w-3.5 shrink-0"
                  style={{ color: "var(--text-secondary)" }}
                />
                <span>{m.tray.systemProxy}</span>
              </div>
              <CompactSwitch
                checked={!!status?.system_proxy_enabled}
                disabled={busyAction === "sysproxy"}
                onChange={handleToggleSystemProxy}
              />
            </div>

            <div className="flex items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2.5 text-[12.5px]">
                <Shield
                  className="h-3.5 w-3.5 shrink-0"
                  style={{ color: "var(--text-secondary)" }}
                />
                <span className="truncate">{m.tray.tunInterface}</span>
                {status?.tun_interface ? (
                  <span className="cl-pill-ok shrink-0 px-1.5 py-0.5 font-mono text-[9.5px]">
                    {status.tun_interface}
                  </span>
                ) : status?.service_mode && status?.is_root ? (
                  <span className="cl-pill-ok shrink-0 px-1.5 py-0.5 text-[9.5px]">
                    {m.tray.passwordlessShort}
                  </span>
                ) : null}
              </div>
              <CompactSwitch
                checked={!!status?.tun_enabled}
                disabled={busyAction === "tun"}
                onChange={handleToggleTun}
              />
            </div>

            <div className="flex items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2.5 text-[12.5px]">
                <Wifi
                  className="h-3.5 w-3.5 shrink-0"
                  style={{ color: "var(--text-secondary)" }}
                />
                <span className="shrink-0">{m.tray.lanConnections}</span>
                {effectiveAllowLan && status?.lan_ip && (
                  <button
                    type="button"
                    onClick={() => {
                      const ep = `${status.lan_ip}:${status.mixed_port}`;
                      navigator.clipboard?.writeText(ep).catch(() => {});
                      notify("ok", fmt(m.common.copiedValue, { value: ep }));
                    }}
                    className="cl-pill-ok inline-flex min-w-0 items-center gap-1 truncate px-1.5 py-0.5 font-mono text-[9.5px] hover:opacity-80"
                    title={m.tray.copyLanShortTooltip}
                  >
                    <span className="truncate">{status.lan_ip}</span>
                    <Copy className="h-2.5 w-2.5 shrink-0" />
                  </button>
                )}
              </div>
              <CompactSwitch
                checked={effectiveAllowLan}
                disabled={busyAction === "allow-lan"}
                onChange={handleToggleAllowLan}
              />
            </div>
          </div>

          {/* Bottom Action Footer: Open Main Window + Quit (EXACT CC Switch Layout!) */}
          <footer
            className="flex shrink-0 items-center justify-between px-4 py-2.5"
            style={{ borderTop: "1px solid var(--border-subtle)" }}
          >
            <button
              type="button"
              onClick={() => openMain()}
              className="cl-btn-ghost -ml-1.5 inline-flex items-center gap-1.5 px-2 py-1 text-[12.5px]"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>{m.tray.openMainWindow}</span>
            </button>

            <button
              type="button"
              onClick={() => invoke("quit_app").catch(() => {})}
              className="cl-btn-ghost -mr-1.5 inline-flex items-center gap-1.5 px-2 py-1 text-[12.5px]"
            >
              <Power className="h-3.5 w-3.5" />
              <span>{m.common.quit}</span>
            </button>
          </footer>
        </>
      )}
    </div>
  );
}
