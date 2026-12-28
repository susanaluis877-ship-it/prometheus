import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { emit, listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  Bell,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Download,
  FlaskConical,
  GripVertical,
  Layers,
  Monitor,
  Moon,
  Pencil,
  Plus,
  RefreshCw,
  Route,
  Search,
  Server,
  Shield,
  SlidersHorizontal,
  Sun,
  Trash2,
  Unplug,
  X,
} from "lucide-react";
import { api, ApiClientError, DAEMON_WS } from "./api";
import {
  countryNameShort,
  fmt as i18nFmt,
  formatCountry,
  getMessages,
  localizeDaemonText,
  localizeUpdateProgress,
  parseOutboundChainDisplay,
  SUPPORTED_LANGUAGES,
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
  BuiltinRulesConfig,
  ConnectionRecord,
  EngineStatus,
  LatencyDisplayMode,
  NodeRuntimeTelemetry,
  OutboundConfig,
  RouterEvent,
  RoutingMode,
  RuleFailoverPolicy,
  SubDefaultMode,
  SubInternalRule,
  SubscriptionConfig,
  SystemServiceStatus,
  TelemetryEvent,
  UpdateCheckInfo,
  UpdateProgressPayload,
  VlessTransport,
} from "./types";

type NavTab = "overview" | "outbounds" | "rules" | "activity";
type ConnStatusFilter = "all" | "active" | "closed" | "rejected" | "failed";
type ThemeMode = "light" | "dark" | "system";
type SelectedPeer = { kind: "sub"; id: string } | { kind: "node"; name: string };

const THEME_STORAGE_KEY = "prometheus-theme";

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
  if (name.includes("🇷🇺") || s.includes("俄罗斯") || s.includes("russia") || /\bru\b/.test(s)) return "RU";
  if (name.includes("🇮🇳") || s.includes("印度") || s.includes("india") || /\bin\b/.test(s)) return "IN";
  if (name.includes("🇲🇾") || s.includes("马来西亚") || s.includes("大马") || s.includes("malaysia") || /\bmy\b/.test(s)) return "MY";
  if (name.includes("🇹🇭") || s.includes("泰国") || s.includes("thailand") || /\bth\b/.test(s)) return "TH";
  if (name.includes("🇹🇷") || s.includes("土耳其") || s.includes("turkey") || /\btr\b/.test(s)) return "TR";
  return null;
}

export interface EnrichedSubNode {
  node: OutboundConfig;
  countryCode: string; // e.g. "US" or "OTHER"
  exitIp?: string | null;
  latencyMs?: number | null;
  telemetry?: NodeRuntimeTelemetry;
  isFailed: boolean;
}

export interface SubRegionGroup {
  code: string;
  label: string;
  nodes: EnrichedSubNode[];
  bestLatencyMs: number | null;
}

function groupSubNodesByRegion(
  sub: SubscriptionConfig,
  telemetry?: Record<string, NodeRuntimeTelemetry>,
  latencyMode: LatencyDisplayMode = "balanced",
  locale?: ResolvedLocale
): SubRegionGroup[] {
  const buckets = new Map<string, EnrichedSubNode[]>();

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
    const item: EnrichedSubNode = {
      node,
      countryCode: cc,
      exitIp: tel?.exit_ip ?? node.exit_ip ?? null,
      latencyMs,
      telemetry: tel,
      isFailed,
    };
    const arr = buckets.get(cc) ?? [];
    arr.push(item);
    buckets.set(cc, arr);
  }

  const groups: SubRegionGroup[] = [];
  for (const [code, list] of buckets.entries()) {
    list.sort((a, b) => {
      const aTier = a.latencyMs != null ? 0 : a.isFailed ? 2 : 1;
      const bTier = b.latencyMs != null ? 0 : b.isFailed ? 2 : 1;
      if (aTier !== bTier) return aTier - bTier;
      return (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999);
    });
    const bestLatencyMs =
      list.find((x) => x.latencyMs != null)?.latencyMs ?? null;
    groups.push({
      code,
      label: countryNameShort(code, locale),
      nodes: list,
      bestLatencyMs,
    });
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

function formatSubRuleTargetLabel(
  ir: SubInternalRule,
  locale?: ResolvedLocale
): string {
  const ob = getMessages(locale).outbounds;
  if (ir.target === "AUTO") return ob.subTargetAllAuto;
  if (ir.target.startsWith("REGION:")) {
    const cc = ir.target.slice("REGION:".length).toUpperCase();
    return i18nFmt(ob.subTargetRegionAuto, {
      region: countryNameShort(cc, locale),
      code: cc,
    });
  }
  return ir.target_country ? `[${ir.target_country}] ${ir.target}` : ir.target;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatRate(bytesPerSec: number): string {
  if (bytesPerSec < 1) return "0 B/s";
  if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)} B/s`;
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

const UNKNOWN_PROCESS_KEY = "__unknown__";

function getConnProcessKey(c: ConnectionRecord): string {
  const name = c.process_name?.trim();
  return name && name.length > 0 ? name : UNKNOWN_PROCESS_KEY;
}

function getProcessDisplayName(key: string, locale?: ResolvedLocale): string {
  return key === UNKNOWN_PROCESS_KEY ? getMessages(locale).common.unknownProcess : key;
}

interface ProcessTrafficSummary {
  key: string;
  label: string;
  samplePath: string | null;
  totalCount: number;
  activeCount: number;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  upBps: number;
  downBps: number;
}

const BUILTIN_GROUP_RULE_TOKEN = "BUILTIN-GROUP";

interface ParsedTopRule {
  kind: string;
  pattern: string;
  target: string;
  option?: string;
  noResolve: boolean;
  isFinal: boolean;
  isBuiltinGroup: boolean;
}

function parseTopRule(raw: string): ParsedTopRule {
  const trimmed = raw.trim();
  if (trimmed.toUpperCase() === BUILTIN_GROUP_RULE_TOKEN) {
    return {
      kind: BUILTIN_GROUP_RULE_TOKEN,
      pattern: "",
      target: "",
      option: undefined,
      noResolve: false,
      isFinal: false,
      isBuiltinGroup: true,
    };
  }
  const parts = raw.split(",").map((p) => p.trim());
  const rawKind = parts[0] ?? "DOMAIN-SUFFIX";
  const isFinal = rawKind === "FINAL" || rawKind === "MATCH";
  if (isFinal) {
    return {
      kind: "FINAL",
      pattern: "",
      target: parts[1] ?? "DIRECT",
      option: undefined,
      noResolve: false,
      isFinal: true,
      isBuiltinGroup: false,
    };
  }
  const lastLower = parts.length >= 4 ? parts[parts.length - 1].toLowerCase() : "";
  const option =
    lastLower === "no-resolve" || lastLower === "resolve" ? lastLower : undefined;
  const noResolve = option === "no-resolve";
  const target = option
    ? parts[parts.length - 2] ?? "DIRECT"
    : parts[parts.length - 1] ?? "DIRECT";
  return {
    kind: rawKind,
    pattern: parts[1] ?? "",
    target,
    option,
    noResolve,
    isFinal: false,
    isBuiltinGroup: false,
  };
}

function formatTopRule(parsed: ParsedTopRule): string {
  if (parsed.isBuiltinGroup) {
    return BUILTIN_GROUP_RULE_TOKEN;
  }
  if (parsed.isFinal) {
    return `FINAL,${parsed.target.trim()}`;
  }
  const base = `${parsed.kind.trim()},${parsed.pattern.trim()},${parsed.target.trim()}`;
  const isCidr = parsed.kind === "IP-CIDR" || parsed.kind === "IP-CIDR6";
  if (isCidr && parsed.option) {
    return `${base},${parsed.option}`;
  }
  return isCidr && parsed.noResolve ? `${base},no-resolve` : base;
}

const MULTI_PART_TLDS = new Set([
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "ac.cn",
  "com.hk",
  "edu.hk",
  "org.hk",
  "com.tw",
  "org.tw",
  "co.jp",
  "ne.jp",
  "or.jp",
  "co.kr",
  "co.uk",
  "org.uk",
  "com.au",
  "com.sg",
]);

function splitDestinationHostPort(dest: string): {
  host: string;
  port: string;
  isIp: boolean;
  isIpv6: boolean;
} {
  const trimmed = dest.trim();
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 0) {
      const host = trimmed.slice(1, closeIdx);
      const port = trimmed.slice(closeIdx + 2);
      return { host, port, isIp: true, isIpv6: true };
    }
  }
  const lastColon = trimmed.lastIndexOf(":");
  const host = lastColon > 0 ? trimmed.slice(0, lastColon) : trimmed;
  const port = lastColon > 0 ? trimmed.slice(lastColon + 1) : "";
  const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  const isIpv6 = host.includes(":");
  return { host, port, isIp: isIpv4 || isIpv6, isIpv6 };
}

function extractRootDomainSuffix(domain: string): string {
  const clean = domain.trim().replace(/^\.+|\.+$/g, "").toLowerCase();
  const labels = clean.split(".").filter(Boolean);
  if (labels.length <= 2) return clean;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && labels.length >= 3) {
    return `${labels[labels.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function extractAppBundlePrefix(procPath?: string | null): string | null {
  if (!procPath) return null;
  const idx = procPath.indexOf(".app/");
  if (idx <= 0) return null;
  return procPath.slice(0, idx + 5);
}

function formatTime24h(tsMs: number): string {
  return new Date(tsMs).toLocaleTimeString("en-GB", { hour12: false });
}

function isConnectionLive(status: string): boolean {
  return status === "active" || status === "connecting";
}

function formatConnDuration(startMs: number, endMs?: number | null, nowMs?: number): string {
  const end = endMs ?? nowMs ?? Date.now();
  const deltaMs = Math.max(0, end - startMs);
  if (deltaMs < 1000) {
    return endMs != null ? `${deltaMs}ms` : "<1s";
  }
  const totalSec = Math.floor(deltaMs / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m ${secs.toString().padStart(2, "0")}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${remMins.toString().padStart(2, "0")}m`;
}

function getConnectionStatusMeta(
  status: string,
  locale?: ResolvedLocale
): {
  label: string;
  dotColor: string;
  textColor: string;
  pillClass: string;
  pulse: boolean;
} {
  const st = getMessages(locale).status;
  switch (status) {
    case "active":
      return {
        label: st.active,
        dotColor: "var(--ok-text)",
        textColor: "var(--ok-text)",
        pillClass: "cl-pill-ok",
        pulse: true,
      };
    case "connecting":
      return {
        label: st.connecting,
        dotColor: "var(--accent)",
        textColor: "var(--accent-text)",
        pillClass: "cl-pill-accent",
        pulse: true,
      };
    case "rejected":
      return {
        label: st.rejected,
        dotColor: "#d97706",
        textColor: "#b45309",
        pillClass: "cl-pill",
        pulse: false,
      };
    case "error":
      return {
        label: st.error,
        dotColor: "var(--danger-text)",
        textColor: "var(--danger-text)",
        pillClass: "cl-pill-danger",
        pulse: false,
      };
    default:
      return {
        label: st.closed,
        dotColor: "var(--text-muted)",
        textColor: "var(--text-secondary)",
        pillClass: "cl-pill",
        pulse: false,
      };
  }
}

function formatCompactProcessPath(procPath?: string | null): string {
  if (!procPath) return "";
  const idx = procPath.indexOf(".app/Contents/");
  if (idx > 0) {
    const appPart = procPath.slice(0, idx + 4);
    const binName = procPath.slice(procPath.lastIndexOf("/") + 1);
    return `${appPart}/…/${binName}`;
  }
  return procPath;
}

function formatMatchedRuleShort(
  rawRule: string,
  locale?: ResolvedLocale
): string {
  const mr = getMessages(locale).matchedRule;
  const trimmed = rawRule.trim();
  if (trimmed.startsWith("[内置]")) {
    if (trimmed.includes("PRIVATE-NET")) return mr.builtinPrivate;
    if (trimmed.includes("CATEGORY-ADS")) return mr.builtinAds;
    if (trimmed.includes("APPLE-CN")) return mr.builtinAppleCn;
    if (trimmed.includes("GEOSITE,CN")) return mr.builtinGeositeCn;
    if (trimmed.includes("GEOIP,CN")) return mr.builtinGeoipCn;
    if (trimmed.includes("PROTOCOL,QUIC")) return mr.builtinQuic;
    return trimmed;
  }
  if (trimmed.startsWith("FINAL,") || trimmed.startsWith("MATCH,")) {
    return mr.final;
  }
  if (trimmed.startsWith("LOOPBACK")) {
    return mr.loopback;
  }
  if (trimmed.startsWith("PROXY-SERVER-BYPASS")) {
    return mr.bypass;
  }
  if (trimmed.startsWith("STALE-FAKEIP")) {
    return mr.fakeIp;
  }
  if (trimmed === "MODE:GLOBAL") return mr.modeGlobal;
  if (trimmed === "MODE:DIRECT") return mr.modeDirect;

  const parts = trimmed.split(",").map((s) => s.trim());
  if (parts.length >= 3) {
    return `${parts[0]} · ${parts[1]}`;
  }
  return trimmed;
}

export interface DetourCandidate {
  name: string;
  kind: "node" | "sub";
}

const DEFAULT_BUILTIN_RULES: BuiltinRulesConfig = {
  private_direct: true,
  reject_ads: false,
  apple_cn_direct: true,
  geosite_cn_direct: true,
  geoip_cn_direct: true,
  block_quic: false,
};

const BUILTIN_RULE_ITEMS: ReadonlyArray<{
  key: keyof BuiltinRulesConfig;
  priority: number;
  expr: string;
  target: "DIRECT" | "REJECT";
}> = [
  {
    key: "private_direct",
    priority: 1,
    expr: "PRIVATE-NET",
    target: "DIRECT",
  },
  {
    key: "reject_ads",
    priority: 2,
    expr: "GEOSITE,CATEGORY-ADS",
    target: "REJECT",
  },
  {
    key: "apple_cn_direct",
    priority: 3,
    expr: "GEOSITE,APPLE-CN",
    target: "DIRECT",
  },
  {
    key: "geosite_cn_direct",
    priority: 4,
    expr: "GEOSITE,CN",
    target: "DIRECT",
  },
  {
    key: "geoip_cn_direct",
    priority: 5,
    expr: "GEOIP,CN · no-resolve",
    target: "DIRECT",
  },
  {
    key: "block_quic",
    priority: 6,
    expr: "PROTOCOL,QUIC",
    target: "REJECT",
  },
];

/// Returns all valid first-class upstream jump candidates for `ownerName`, filtering out self-loops,
/// directed cycles (`A -> B -> A`), and chains that would exceed the 4-hop engine limit.
function computeValidDetourTargets(
  ownerName: string | null,
  outbounds: OutboundConfig[],
  subscriptions: SubscriptionConfig[]
): DetourCandidate[] {
  const detourMap = new Map<string, string>();
  const all: DetourCandidate[] = [];

  for (const s of subscriptions) {
    all.push({ name: s.name, kind: "sub" });
    if (s.detour?.trim()) detourMap.set(s.name, s.detour.trim());
  }
  for (const o of outbounds) {
    all.push({ name: o.name, kind: "node" });
    if (o.detour?.trim()) detourMap.set(o.name, o.detour.trim());
  }

  return all.filter((cand) => {
    if (ownerName && cand.name === ownerName) return false;
    let cur: string | undefined = cand.name;
    let hops = 1;
    const seen = new Set<string>();
    if (ownerName) seen.add(ownerName);

    while (cur) {
      if (seen.has(cur) || hops > 4) return false;
      seen.add(cur);
      const next = detourMap.get(cur);
      if (!next) break;
      hops += 1;
      cur = next;
    }
    return true;
  });
}

function applyResolvedDomTheme(isDark: boolean) {
  document.documentElement.classList.toggle("dark", isDark);
}

export default function App() {
  const { locale, m, fmt } = useI18n();
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") return saved;
    return "system";
  });
  const [latencyMode, setLatencyMode] = useState<LatencyDisplayMode>(() =>
    readStoredLatencyMode()
  );

  const updateLatencyMode = useCallback((next: LatencyDisplayMode) => {
    setLatencyMode(next);
    try {
      localStorage.setItem(LATENCY_MODE_STORAGE_KEY, next);
    } catch {
      // ignore
    }
    emit(LATENCY_MODE_EVENT, next).catch(() => {});
  }, []);

  const [tab, setTab] = useState<NavTab>("overview");
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [connections, setConnections] = useState<ConnectionRecord[]>([]);
  const [events, setEvents] = useState<RouterEvent[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [toast, setToast] = useState<{ type: "ok" | "err"; msg: string } | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Contextual Slide-Overs & Modals (Claude Paradigm: keep main workspace uncluttered!)
  const [showAddModal, setShowAddModal] = useState(false);
  const [showEventsDrawer, setShowEventsDrawer] = useState(false);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckInfo | null>(null);

  // Claude Projects Paradigm: Two-level full-width drill-in (`null` = overview index, non-null = focused project/node workspace)
  const [openedPeer, setOpenedPeer] = useState<SelectedPeer | null>(null);
  const [subDetailTab, setSubDetailTab] = useState<"nodes" | "rules">("nodes");
  const [subRegionFilter, setSubRegionFilter] = useState<string>("ALL");
  const [showAllRegions, setShowAllRegions] = useState(false);
  const [subNodeSearch, setSubNodeSearch] = useState("");
  const [testingKeys, setTestingKeys] = useState<Record<string, boolean>>({});

  // Subscription Internal Rule Composer
  const [subRuleKind, setSubRuleKind] = useState("DOMAIN-SUFFIX");
  const [subRulePattern, setSubRulePattern] = useState("");
  const [subRuleTarget, setSubRuleTarget] = useState("AUTO");
  const [subRuleFailover, setSubRuleFailover] = useState<RuleFailoverPolicy>("reject");

  // Unified Routing Rules Pipeline: expandable Built-in Rules group, pointer drag-and-drop & tester
  const [builtinGroupExpanded, setBuiltinGroupExpanded] = useState(false);
  const [dragRuleIdx, setDragRuleIdx] = useState<number | null>(null);
  const [dragOverSlot, setDragOverSlot] = useState<number | null>(null);
  const ruleRowRefs = useRef<Map<number, HTMLDivElement>>(new Map());
  const [showRuleTester, setShowRuleTester] = useState(false);
  const [simTarget, setSimTarget] = useState("https://claude.ai");
  const [simProcess, setSimProcess] = useState("");
  const [simResult, setSimResult] = useState<{ target: string; matched_rule: string } | null>(
    null
  );
  const [newRuleKind, setNewRuleKind] = useState("DOMAIN-SUFFIX");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleOutbound, setNewRuleOutbound] = useState("DIRECT");

  // Inline editing state for saved top-level rules (including `FINAL`)
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null);
  const [editRuleKind, setEditRuleKind] = useState("DOMAIN-SUFFIX");
  const [editRulePattern, setEditRulePattern] = useState("");
  const [editRuleTarget, setEditRuleTarget] = useState("DIRECT");
  const [editRuleNoResolve, setEditRuleNoResolve] = useState(false);
  const [editRuleOption, setEditRuleOption] = useState<string | undefined>(undefined);
  const [editRuleIsFinal, setEditRuleIsFinal] = useState(false);

  // Event remediation selections & Activity filter / Request Inspector Drawer
  const [rebindChoices, setRebindChoices] = useState<Record<string, string>>({});
  const [connFilter, setConnFilter] = useState("");
  const [connStatusFilter, setConnStatusFilter] = useState<ConnStatusFilter>("all");
  const [connProcessFilter, setConnProcessFilter] = useState<string>("all");
  const [processMenuOpen, setProcessMenuOpen] = useState(false);
  const [processMenuQuery, setProcessMenuQuery] = useState("");
  const processMenuRef = useRef<HTMLDivElement | null>(null);
  const connPrevBytesRef = useRef<Map<number, { up: number; down: number; ts: number }>>(new Map());
  const [processSpeedMap, setProcessSpeedMap] = useState<
    Record<string, { upBps: number; downBps: number }>
  >({});
  const [selectedConn, setSelectedConn] = useState<ConnectionRecord | null>(null);
  const [closingConnId, setClosingConnId] = useState<number | null>(null);
  const [closingAllConns, setClosingAllConns] = useState(false);
  const [closingProcessConns, setClosingProcessConns] = useState(false);

  // Close process picker popover on outside click or Escape
  useEffect(() => {
    if (!processMenuOpen) return;
    const onPointerDown = (ev: MouseEvent) => {
      if (processMenuRef.current && !processMenuRef.current.contains(ev.target as Node)) {
        setProcessMenuOpen(false);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") setProcessMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [processMenuOpen]);

  // Compute real-time per-process upload/download rates via per-connection positive deltas
  // (immune to 200-item history rolloff or connection eviction)
  useEffect(() => {
    const now = Date.now();
    const prevMap = connPrevBytesRef.current;
    const nextMap = new Map<number, { up: number; down: number; ts: number }>();
    const rates: Record<string, { upBps: number; downBps: number }> = {};

    for (const c of connections) {
      const prev = prevMap.get(c.id);
      if (prev) {
        const dtSec = (now - prev.ts) / 1000;
        if (dtSec >= 0.2 && dtSec <= 6.0) {
          const upDelta = Math.max(0, c.upload_bytes - prev.up);
          const downDelta = Math.max(0, c.download_bytes - prev.down);
          if (upDelta > 0 || downDelta > 0) {
            const pKey = getConnProcessKey(c);
            const cur = rates[pKey] ?? { upBps: 0, downBps: 0 };
            cur.upBps += upDelta / dtSec;
            cur.downBps += downDelta / dtSec;
            rates[pKey] = cur;
          }
        }
      }
      nextMap.set(c.id, { up: c.upload_bytes, down: c.download_bytes, ts: now });
    }
    connPrevBytesRef.current = nextMap;
    setProcessSpeedMap(rates);
  }, [connections]);

  useEffect(() => {
    localStorage.setItem(THEME_STORAGE_KEY, themeMode);
    let cancelled = false;

    const syncTheme = async () => {
      try {
        const resolved = await invoke<string>("set_window_theme", { mode: themeMode });
        if (!cancelled) applyResolvedDomTheme(resolved === "dark");
      } catch {
        const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
        const isDark = themeMode === "dark" || (themeMode === "system" && sysDark);
        if (!cancelled) applyResolvedDomTheme(isDark);
      }
    };

    syncTheme();

    if (themeMode !== "system") {
      return () => {
        cancelled = true;
      };
    }

    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMediaChange = (e: MediaQueryListEvent) => {
      if (!cancelled) applyResolvedDomTheme(e.matches);
    };
    mq.addEventListener("change", onMediaChange);

    let unlistenTauri: (() => void) | null = null;
    try {
      getCurrentWindow()
        .onThemeChanged(({ payload }) => {
          if (!cancelled) {
            applyResolvedDomTheme(payload === "dark");
            invoke("set_window_theme", { mode: "system" }).catch(() => {});
          }
        })
        .then((fn) => {
          unlistenTauri = fn;
        })
        .catch(() => {});
    } catch {
      // ignore outside Tauri
    }

    return () => {
      cancelled = true;
      mq.removeEventListener("change", onMediaChange);
      if (unlistenTauri) unlistenTauri();
    };
  }, [themeMode]);

  // Keep latency display mode synced between Main Window and macOS Menu Bar Tray Popover
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === LATENCY_MODE_STORAGE_KEY) {
        setLatencyMode(readStoredLatencyMode());
      }
    };
    window.addEventListener("storage", onStorage);

    let unlistenLatency: (() => void) | null = null;
    listen<LatencyDisplayMode>(LATENCY_MODE_EVENT, (ev) => {
      if (ev.payload === "balanced" || ev.payload === "real") {
        setLatencyMode(ev.payload);
      }
    })
      .then((fn) => {
        unlistenLatency = fn;
      })
      .catch(() => {});

    return () => {
      window.removeEventListener("storage", onStorage);
      if (unlistenLatency) unlistenLatency();
    };
  }, []);

  const notify = useCallback((type: "ok" | "err", msg: string) => {
    setToast({ type, msg });
    setTimeout(() => {
      setToast((prev) => (prev?.msg === msg ? null : prev));
    }, 3400);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      await api.ensureDaemon();
      const [st, cfg, evts, conns] = await Promise.all([
        api.getStatus(),
        api.getConfig(),
        api.getEvents(),
        api.getConnections(),
      ]);
      setStatus(st);
      setConfig(cfg);
      setEvents(evts);
      setConnections(conns);
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    }
  }, [notify]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Silent background check for new GitHub Releases ~2.5s after launch
  useEffect(() => {
    const timer = setTimeout(() => {
      api
        .checkAppUpdate()
        .then((info) => setUpdateInfo(info))
        .catch(() => {});
    }, 2500);
    return () => clearTimeout(timer);
  }, []);

  // Listen to deep-link navigation events triggered from the macOS Menu Bar Tray Popover
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    listen<{
      tab?: NavTab | null;
      open_settings?: boolean | null;
      peer_kind?: "sub" | "node" | null;
      peer_id?: string | null;
      sub_tab?: "nodes" | "rules" | null;
    }>("prometheus-navigate", (ev) => {
      const p = ev.payload;
      if (p.open_settings) {
        setShowSettingsModal(true);
      }
      if (p.tab) {
        setTab(p.tab);
      }
      if (p.peer_kind === "sub" && p.peer_id) {
        setTab("outbounds");
        setOpenedPeer({ kind: "sub", id: p.peer_id });
        if (p.sub_tab) setSubDetailTab(p.sub_tab);
      } else if (p.peer_kind === "node" && p.peer_id) {
        setTab("outbounds");
        setOpenedPeer({ kind: "node", name: p.peer_id });
      }
      refreshAll();
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, [refreshAll]);

  useEffect(() => {
    let activeWs: WebSocket | null = null;
    let closedByUnmount = false;
    let daemonClosing = false;
    let lastMessageAt = Date.now();
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let unlistenClosing: (() => void) | null = null;

    const clearRetry = () => {
      if (retryTimer) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }
    };

    const syncSnapshot = () => {
      Promise.all([
        api.getStatus(),
        api.getConfig(),
        api.getEvents(),
        api.getConnections(),
      ])
        .then(([st, cfg, evts, conns]) => {
          setStatus(st);
          setConfig(cfg);
          setEvents(evts);
          setConnections(conns);
        })
        .catch(() => {});
    };

    const connectWs = () => {
      if (closedByUnmount || daemonClosing) return;
      clearRetry();
      const ws = new WebSocket(DAEMON_WS);
      activeWs = ws;
      lastMessageAt = Date.now();

      ws.onopen = () => {
        if (ws !== activeWs) return;
        lastMessageAt = Date.now();
        setWsConnected(true);
        // Always sync authoritative config + live connections whenever daemon starts / reconnects!
        syncSnapshot();
      };
      ws.onmessage = (ev) => {
        if (ws !== activeWs) return;
        lastMessageAt = Date.now();
        try {
          const data = JSON.parse(ev.data) as TelemetryEvent;
          setStatus(data.status);
          setConnections(data.recent_connections);
          if (data.events) setEvents(data.events);
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        if (ws !== activeWs) return;
        activeWs = null;
        setWsConnected(false);
        if (!closedByUnmount && !daemonClosing) {
          clearRetry();
          retryTimer = setTimeout(() => {
            api
              .ensureDaemon()
              .catch(() => {})
              .finally(() => {
                if (!closedByUnmount && !daemonClosing) connectWs();
              });
          }, 1200);
        }
      };
      ws.onerror = () => {
        if (ws !== activeWs) return;
        ws.close();
      };
    };

    const forceReconnect = () => {
      if (closedByUnmount || daemonClosing) return;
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
      connectWs();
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

    // Stale-stream watchdog: recovers automatically if WKWebView / App Nap stalls TCP receive
    // without firing `ws.onclose` (daemon broadcasts at 1 Hz, so >5s silence means stalled).
    const watchdog = setInterval(() => {
      if (closedByUnmount || daemonClosing) return;
      if (activeWs && activeWs.readyState === WebSocket.OPEN && Date.now() - lastMessageAt > 5000) {
        forceReconnect();
        syncSnapshot();
      }
    }, 2000);

    const onWake = () => {
      if (closedByUnmount || daemonClosing) return;
      if (document.visibilityState === "hidden") return;
      if (
        !activeWs ||
        activeWs.readyState !== WebSocket.OPEN ||
        Date.now() - lastMessageAt > 3000
      ) {
        forceReconnect();
      } else {
        syncSnapshot();
      }
    };
    window.addEventListener("focus", onWake);
    document.addEventListener("visibilitychange", onWake);

    connectWs();
    return () => {
      closedByUnmount = true;
      clearRetry();
      clearInterval(watchdog);
      window.removeEventListener("focus", onWake);
      document.removeEventListener("visibilitychange", onWake);
      if (unlistenClosing) unlistenClosing();
      const prev = activeWs;
      activeWs = null;
      prev?.close();
    };
  }, []);

  const subscriptions = useMemo(() => config?.subscriptions ?? [], [config]);
  const outbounds = useMemo(() => config?.outbounds ?? [], [config]);

  const activeSub: SubscriptionConfig | null = useMemo(() => {
    if (openedPeer?.kind === "sub") {
      return subscriptions.find((s) => s.id === openedPeer.id) ?? null;
    }
    return null;
  }, [subscriptions, openedPeer]);

  const activeStandaloneNode: OutboundConfig | null = useMemo(() => {
    if (openedPeer?.kind === "node") {
      return outbounds.find((o) => o.name === openedPeer.name) ?? null;
    }
    return null;
  }, [outbounds, openedPeer]);

  const topLevelTargets = useMemo(() => {
    const names = ["DIRECT", "REJECT"];
    for (const ob of outbounds) names.push(ob.name);
    for (const s of subscriptions) names.push(s.name);
    return names;
  }, [outbounds, subscriptions]);

  const unresolvedEvents = useMemo(
    () => events.filter((e) => !e.resolved && e.severity !== "info"),
    [events]
  );

  const effectiveBuiltinRules: BuiltinRulesConfig = useMemo(
    () => ({
      ...DEFAULT_BUILTIN_RULES,
      ...(config?.builtin_rules ?? {}),
    }),
    [config]
  );

  const enabledBuiltinCount = useMemo(
    () =>
      BUILTIN_RULE_ITEMS.reduce(
        (acc, item) => acc + (effectiveBuiltinRules[item.key] ? 1 : 0),
        0
      ),
    [effectiveBuiltinRules]
  );

  const processSummaries = useMemo<ProcessTrafficSummary[]>(() => {
    const map = new Map<string, ProcessTrafficSummary>();
    for (const c of connections) {
      const key = getConnProcessKey(c);
      let entry = map.get(key);
      if (!entry) {
        const spd = processSpeedMap[key];
        entry = {
          key,
          label: getProcessDisplayName(key, locale),
          samplePath: c.process_path ?? null,
          totalCount: 0,
          activeCount: 0,
          uploadBytes: 0,
          downloadBytes: 0,
          totalBytes: 0,
          upBps: spd?.upBps ?? 0,
          downBps: spd?.downBps ?? 0,
        };
        map.set(key, entry);
      }
      entry.totalCount += 1;
      if (isConnectionLive(c.status)) entry.activeCount += 1;
      entry.uploadBytes += c.upload_bytes;
      entry.downloadBytes += c.download_bytes;
      entry.totalBytes += c.upload_bytes + c.download_bytes;
      if (!entry.samplePath && c.process_path) {
        entry.samplePath = c.process_path;
      }
    }
    return Array.from(map.values()).sort((a, b) => {
      // Keep unknown process group at the bottom so named apps stay effortless to scan
      if (a.key === UNKNOWN_PROCESS_KEY && b.key !== UNKNOWN_PROCESS_KEY) return 1;
      if (b.key === UNKNOWN_PROCESS_KEY && a.key !== UNKNOWN_PROCESS_KEY) return -1;
      const aLive = a.activeCount > 0 ? 1 : 0;
      const bLive = b.activeCount > 0 ? 1 : 0;
      if (aLive !== bLive) return bLive - aLive;
      const aRate = a.upBps + a.downBps;
      const bRate = b.upBps + b.downBps;
      if (aRate !== bRate) return bRate - aRate;
      if (a.totalBytes !== b.totalBytes) return b.totalBytes - a.totalBytes;
      if (a.totalCount !== b.totalCount) return b.totalCount - a.totalCount;
      return a.label.localeCompare(b.label);
    });
  }, [connections, processSpeedMap, locale]);

  const selectedProcessSummary = useMemo<ProcessTrafficSummary | null>(() => {
    if (connProcessFilter === "all") return null;
    const found = processSummaries.find((p) => p.key === connProcessFilter);
    if (found) return found;
    return {
      key: connProcessFilter,
      label: getProcessDisplayName(connProcessFilter, locale),
      samplePath: null,
      totalCount: 0,
      activeCount: 0,
      uploadBytes: 0,
      downloadBytes: 0,
      totalBytes: 0,
      upBps: 0,
      downBps: 0,
    };
  }, [connProcessFilter, processSummaries, locale]);

  const totalLiveConnCount = useMemo(
    () => connections.reduce((acc, c) => acc + (isConnectionLive(c.status) ? 1 : 0), 0),
    [connections]
  );

  const totalTrafficSummary = useMemo(() => {
    let uploadBytes = 0;
    let downloadBytes = 0;
    for (const c of connections) {
      uploadBytes += c.upload_bytes;
      downloadBytes += c.download_bytes;
    }
    return { uploadBytes, downloadBytes, totalBytes: uploadBytes + downloadBytes };
  }, [connections]);

  const processScopedConnections = useMemo(() => {
    if (connProcessFilter === "all") return connections;
    return connections.filter((c) => getConnProcessKey(c) === connProcessFilter);
  }, [connections, connProcessFilter]);

  // Batch-prefetch macOS app icons for visible connection processes (deduplicated & cached).
  useEffect(() => {
    if (connections.length === 0) return;
    requestProcessIcons(connections.map((c) => c.process_path));
  }, [connections]);

  const connCounts = useMemo(() => {
    let active = 0;
    let closed = 0;
    let rejected = 0;
    let failed = 0;
    for (const c of processScopedConnections) {
      if (isConnectionLive(c.status)) active += 1;
      else if (c.status === "rejected") rejected += 1;
      else if (c.status === "error") failed += 1;
      else closed += 1;
    }
    return { all: processScopedConnections.length, active, closed, rejected, failed };
  }, [processScopedConnections]);

  const filteredConnections = useMemo(() => {
    const q = connFilter.trim().toLowerCase();
    return processScopedConnections.filter((c) => {
      if (connStatusFilter === "active" && !isConnectionLive(c.status)) return false;
      if (connStatusFilter === "closed" && c.status !== "closed") return false;
      if (connStatusFilter === "rejected" && c.status !== "rejected") return false;
      if (connStatusFilter === "failed" && c.status !== "error") return false;
      if (!q) return true;
      return (
        c.destination.toLowerCase().includes(q) ||
        (c.resolved_ip ?? "").toLowerCase().includes(q) ||
        c.outbound.toLowerCase().includes(q) ||
        localizeDaemonText(c.outbound, locale).toLowerCase().includes(q) ||
        c.matched_rule.toLowerCase().includes(q) ||
        (c.process_name ?? "").toLowerCase().includes(q) ||
        (c.process_path ?? "").toLowerCase().includes(q) ||
        (c.error_message ?? "").toLowerCase().includes(q) ||
        localizeDaemonText(c.error_message, locale).toLowerCase().includes(q) ||
        getConnectionStatusMeta(c.status, locale).label.toLowerCase().includes(q)
      );
    });
  }, [processScopedConnections, connFilter, connStatusFilter, locale]);

  const handleCloseConnection = useCallback(
    async (conn: ConnectionRecord) => {
      if (closingConnId === conn.id) return;
      setClosingConnId(conn.id);
      try {
        const res = await api.closeConnection(conn.id);
        const host = splitDestinationHostPort(conn.destination).host;
        if (res.closed) {
          notify("ok", fmt(m.toasts.disconnectedHost, { host }));
        } else {
          notify("ok", fmt(m.toasts.connectionEnded, { host }));
        }
      } catch (e: unknown) {
        notify("err", e instanceof Error ? e.message : String(e));
      } finally {
        setClosingConnId(null);
      }
    },
    [closingConnId, notify, fmt, m]
  );

  const handleCloseProcessConnections = useCallback(
    async (procKey: string, procLabel: string) => {
      if (closingProcessConns) return;
      const targets = connections.filter(
        (c) => getConnProcessKey(c) === procKey && isConnectionLive(c.status)
      );
      if (targets.length === 0) {
        notify("ok", fmt(m.toasts.processNoActive, { label: procLabel }));
        return;
      }
      setClosingProcessConns(true);
      try {
        const settled = await Promise.allSettled(targets.map((c) => api.closeConnection(c.id)));
        const closedCount = settled.filter(
          (r) => r.status === "fulfilled" && r.value.closed
        ).length;
        notify(
          "ok",
          closedCount > 0
            ? fmt(m.toasts.disconnectedProcessCount, { label: procLabel, count: closedCount })
            : fmt(m.toasts.processActiveEnded, { label: procLabel })
        );
      } catch (e: unknown) {
        notify("err", e instanceof Error ? e.message : String(e));
      } finally {
        setClosingProcessConns(false);
      }
    },
    [closingProcessConns, connections, notify, fmt, m]
  );

  const handleCloseAllConnections = useCallback(async () => {
    if (closingAllConns) return;
    setClosingAllConns(true);
    try {
      const res = await api.closeAllConnections();
      notify(
        "ok",
        res.closed_count > 0
          ? fmt(m.toasts.disconnectedAllCount, { count: res.closed_count })
          : m.toasts.noActiveConnections
      );
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setClosingAllConns(false);
    }
  }, [closingAllConns, notify, fmt, m]);

  const effectiveAllowLan = useMemo(() => {
    if (status?.allow_lan !== undefined) return status.allow_lan;
    if (config?.inbound.allow_lan) return true;
    const bind = config?.inbound.bind_address?.trim();
    return !!bind && bind !== "127.0.0.1" && bind !== "::1" && bind !== "localhost";
  }, [status, config]);

  const handleToggleAllowLan = async () => {
    if (!status) return;
    setBusyAction("allow-lan");
    const next = !effectiveAllowLan;
    try {
      const nextStatus = await api.setAllowLan(next);
      setStatus(nextStatus);
      setConfig(await api.getConfig());
      const addrHint =
        next && nextStatus.lan_ip
          ? ` (${nextStatus.lan_ip}:${nextStatus.mixed_port})`
          : "";
      notify(
        "ok",
        next
          ? fmt(m.toasts.lanEnabledWithAddr, { hint: addrHint })
          : m.toasts.lanDisabled
      );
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
          notify("ok", next ? m.toasts.lanEnabled : m.toasts.lanDisabled);
          return;
        } catch (fallbackErr: unknown) {
          notify(
            "err",
            fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr)
          );
          return;
        }
      }
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyAction(null);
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
    const targetEnabled = !status.tun_enabled;
    try {
      setStatus(await api.setTun(targetEnabled));
      notify("ok", targetEnabled ? m.toasts.tunStarted : m.toasts.tunStopped);
    } catch (e: unknown) {
      if (e instanceof ApiClientError && e.code === "REQUIRES_ROOT" && targetEnabled) {
        try {
          notify("ok", m.toasts.tunAuthPrompt);
          await api.elevateDaemonForTun();
          await refreshAll();
          notify("ok", m.toasts.tunElevatedStarted);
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

  const handleModeChange = async (mode: RoutingMode, globalNode?: string | null) => {
    try {
      const chosen = globalNode !== undefined ? globalNode : status?.selected_global ?? null;
      setStatus(await api.setMode(mode, chosen));
      setConfig(await api.getConfig());
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    }
  };

  const handlePingTopPeer = async (name: string) => {
    const k = `top::${name}`;
    setTestingKeys((p) => ({ ...p, [k]: true }));
    try {
      const res = await api.pingOutbound(name);
      const [cfg, st] = await Promise.all([api.getConfig(), api.getStatus()]);
      setConfig(cfg);
      setStatus(st);
      const loc = res.country_code ? ` · ${formatCountry(res.country_code, locale)}` : "";
      const shownMs =
        latencyMode === "real" ? res.real_latency_ms ?? res.latency_ms : res.latency_ms;
      const dualNote =
        res.real_latency_ms != null
          ? latencyMode === "real"
            ? fmt(m.latency.pingDualBalanced, { ms: res.latency_ms })
            : fmt(m.latency.pingDualReal, { ms: res.real_latency_ms })
          : "";
      notify(
        "ok",
        `${name}${res.resolved_node !== name ? ` (${res.resolved_node})` : ""}: ${shownMs} ms${dualNote}${loc}`
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setTestingKeys((p) => ({ ...p, [k]: false }));
    }
  };

  const handleDeleteStandaloneNode = async (name: string) => {
    try {
      setConfig(await api.deleteOutbound(name));
      setEvents(await api.getEvents());
      if (openedPeer?.kind === "node" && openedPeer.name === name) {
        setOpenedPeer(null);
      }
      notify("ok", fmt(m.toasts.nodeRemoved, { name }));
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    }
  };

  const handleUpdateStandaloneNode = async (
    originalName: string,
    updatedNode: OutboundConfig
  ) => {
    const newName = updatedNode.name.trim();
    if (!newName) {
      notify("err", m.toasts.nodeNameRequired);
      return;
    }
    const saved = await api.upsertOutbound(originalName, updatedNode);
    setConfig(saved);
    setEvents(await api.getEvents());
    setOpenedPeer({ kind: "node", name: newName });
    notify("ok", fmt(m.toasts.nodeSaved, { name: newName }));
  };

  const handleSubDetourChange = async (subId: string, detour: string | null) => {
    try {
      setConfig(await api.setSubscriptionDetour(subId, detour));
      setEvents(await api.getEvents());
      notify(
        "ok",
        detour
          ? fmt(m.toasts.detourSet, { detour })
          : m.toasts.detourCleared
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleBuiltinRule = async (key: keyof BuiltinRulesConfig) => {
    const next: BuiltinRulesConfig = {
      ...effectiveBuiltinRules,
      [key]: !effectiveBuiltinRules[key],
    };
    setBusyAction(`builtin-${key}`);
    try {
      setConfig(await api.saveBuiltinRules(next));
      const meta = m.builtinRules[key];
      if (meta) {
        notify(
          "ok",
          fmt(next[key] ? m.toasts.builtinEnabled : m.toasts.builtinDisabled, {
            title: meta.title,
          })
        );
      }
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRefreshBuiltinRulesets = async () => {
    setBusyAction("refresh-builtin-db");
    try {
      const dbStatus = await api.refreshBuiltinRulesets();
      setStatus((prev) => (prev ? { ...prev, builtin_ruleset: dbStatus } : prev));
      notify(
        "ok",
        fmt(m.toasts.rulesetUpdated, {
          domains: dbStatus.geosite_cn_count.toLocaleString(),
          ips: dbStatus.geoip_cn_count.toLocaleString(),
        })
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRetryRelayEvent = async (evt: RouterEvent) => {
    setBusyAction(`evt-${evt.id}`);
    try {
      const nextEvents = await api.retryRelayEvent(evt.id);
      setEvents(nextEvents);
      setStatus(await api.getStatus());
      notify("ok", fmt(m.toasts.relayRecovered, { node: evt.failed_node }));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDismissEvent = async (eventId: string) => {
    try {
      setEvents(await api.dismissEvent(eventId));
      setStatus(await api.getStatus());
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleRefreshSubscription = async (subId: string) => {
    setBusyAction(`sub-refresh-${subId}`);
    try {
      const summary = await api.refreshSubscription(subId);
      setConfig(summary.config);
      setEvents(await api.getEvents());
      notify(
        "ok",
        fmt(m.toasts.subSynced, {
          name: summary.subscription.name,
          count: summary.imported_nodes,
        })
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteSubscription = async (subId: string, subName: string) => {
    setBusyAction(`sub-del-${subId}`);
    try {
      const cfg = await api.deleteSubscription(subId);
      setConfig(cfg);
      if (openedPeer?.kind === "sub" && openedPeer.id === subId) {
        setOpenedPeer(null);
      }
      notify("ok", fmt(m.toasts.subRemoved, { name: subName }));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleProbeSubscriptionAll = async (subId: string) => {
    setBusyAction(`sub-probe-${subId}`);
    try {
      const res = await api.probeSubscription(subId);
      setConfig(res.config);
      setStatus(await api.getStatus());
      const okCount = Object.values(res.results).filter((v) => v !== null).length;
      notify(
        "ok",
        fmt(m.toasts.probeFinished, {
          ok: okCount,
          total: Object.keys(res.results).length,
          winner: res.winner
            ? fmt(m.toasts.probeWinnerSuffix, { winner: res.winner })
            : "",
        })
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleProbeSingleSubNode = async (subId: string, nodeName: string) => {
    const k = `sub::${subId}::${nodeName}`;
    setTestingKeys((p) => ({ ...p, [k]: true }));
    try {
      const res = await api.probeSubscription(subId, nodeName);
      setConfig(res.config);
      setStatus(await api.getStatus());
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setTestingKeys((p) => ({ ...p, [k]: false }));
    }
  };

  const handleSubDefaultChange = async (
    subId: string,
    mode: SubDefaultMode,
    selectedNode?: string | null
  ) => {
    try {
      setConfig(await api.setSubscriptionDefaultExit(subId, mode, selectedNode));
      setStatus(await api.getStatus());
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddSubInternalRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeSub || !subRulePattern.trim()) return;
    const cleanKind = subRuleKind.trim();
    const cleanPat = subRulePattern.trim();
    const isCaseSensitive = cleanKind === "PROCESS-PATH";
    const normCmp = (s: string) => (isCaseSensitive ? s.trim() : s.trim().toLowerCase());

    const existing = (activeSub.internal_rules ?? []).filter(
      (r) => !(r.kind === cleanKind && normCmp(r.pattern) === normCmp(cleanPat))
    );
    const newRule: SubInternalRule = {
      id: "",
      kind: cleanKind,
      pattern: cleanPat,
      target: subRuleTarget,
      failover: subRuleTarget.startsWith("REGION:") ? "same-region" : subRuleFailover,
      target_offline: false,
    };
    try {
      setConfig(await api.saveSubscriptionRules(activeSub.id, [newRule, ...existing]));
      setSubRulePattern("");
      notify("ok", m.toasts.subRuleAdded);
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleSubRuleFailover = async (ruleId: string) => {
    if (!activeSub) return;
    const updated = (activeSub.internal_rules ?? []).map((r) =>
      r.id === ruleId
        ? {
            ...r,
            failover: (r.failover === "reject" ? "same-region" : "reject") as RuleFailoverPolicy,
          }
        : r
    );
    try {
      setConfig(await api.saveSubscriptionRules(activeSub.id, updated));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteSubInternalRule = async (ruleId: string) => {
    if (!activeSub) return;
    const updated = (activeSub.internal_rules ?? []).filter((r) => r.id !== ruleId);
    try {
      setConfig(await api.saveSubscriptionRules(activeSub.id, updated));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddTopRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!config || !newRuleValue.trim()) return;
    const formatted = `${newRuleKind},${newRuleValue.trim()},${newRuleOutbound}`;
    const rules = [...config.rules];
    // Insert newly added rules right above BUILTIN-GROUP by default so user rules take priority
    // over built-in lists immediately; users can drag them below BUILTIN-GROUP anytime.
    const builtinIdx = rules.findIndex((r) => parseTopRule(r).isBuiltinGroup);
    const finalIdx = rules.findIndex((r) => parseTopRule(r).isFinal);
    const insertIdx = builtinIdx >= 0 ? builtinIdx : finalIdx;
    if (insertIdx >= 0) rules.splice(insertIdx, 0, formatted);
    else rules.push(formatted);

    try {
      setConfig(await api.saveCustomRules(rules));
      setNewRuleValue("");
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  /// Inserts or updates a top-priority rule at index `0` from the Activity Request Inspector,
  /// and optionally synchronizes a Stage-2 rule inside the chosen Subscription (`REGION:XX` or node)!
  const handleUpsertPriorityRuleFromConn = async (
    kind: string,
    pattern: string,
    target: string,
    stage2?: {
      subId: string;
      mode: "follow" | "custom";
      subTarget: string;
      failover: RuleFailoverPolicy;
    } | null
  ) => {
    if (!config || !pattern.trim()) return;
    const cleanKind = kind.trim();
    const cleanPat = pattern.trim();
    const cleanTarget = target.trim();
    const formatted = `${cleanKind},${cleanPat},${cleanTarget}`;

    const isCaseSensitiveKind = cleanKind === "PROCESS-PATH";
    const normCmp = (s: string) => (isCaseSensitiveKind ? s.trim() : s.trim().toLowerCase());

    const remaining = config.rules.filter((r) => {
      const p = parseTopRule(r);
      if (p.isFinal || p.isBuiltinGroup) return true;
      return !(p.kind === cleanKind && normCmp(p.pattern) === normCmp(cleanPat));
    });

    const nextRules = [formatted, ...remaining];
    let latestCfg = await api.saveCustomRules(nextRules);

    let stage2ToastSuffix = "";
    if (stage2) {
      const targetSub = (latestCfg.subscriptions ?? []).find((s) => s.id === stage2.subId);
      if (targetSub) {
        const filteredSubRules = (targetSub.internal_rules ?? []).filter(
          (r) => !(r.kind === cleanKind && normCmp(r.pattern) === normCmp(cleanPat))
        );
        if (stage2.mode === "custom") {
          const newIr: SubInternalRule = {
            id: "",
            kind: cleanKind,
            pattern: cleanPat,
            target: stage2.subTarget,
            failover: stage2.subTarget.startsWith("REGION:")
              ? "same-region"
              : stage2.failover,
            target_offline: false,
          };
          latestCfg = await api.saveSubscriptionRules(stage2.subId, [
            newIr,
            ...filteredSubRules,
          ]);
          stage2ToastSuffix = ` → ${formatSubRuleTargetLabel(newIr, locale)}`;
        } else if (filteredSubRules.length !== (targetSub.internal_rules ?? []).length) {
          latestCfg = await api.saveSubscriptionRules(stage2.subId, filteredSubRules);
        }
      }
    }

    setConfig(latestCfg);
    notify(
      "ok",
      fmt(m.toasts.priorityRulePinned, {
        rule: formatted,
        suffix: stage2ToastSuffix,
      })
    );
  };

  const handleReorderRule = async (fromIdx: number, insertSlot: number) => {
    if (!config) return;
    if (fromIdx < 0 || fromIdx >= config.rules.length) return;
    if (parseTopRule(config.rules[fromIdx] ?? "").isFinal) return;
    const finalIdx = config.rules.findIndex((r) => parseTopRule(r).isFinal);
    const maxSlot = finalIdx >= 0 ? finalIdx : config.rules.length;
    const clampedSlot = Math.max(0, Math.min(insertSlot, maxSlot));
    if (clampedSlot === fromIdx || clampedSlot === fromIdx + 1) return;

    const prevConfig = config;
    const rules = [...config.rules];
    const [moved] = rules.splice(fromIdx, 1);
    const insertAt = fromIdx < clampedSlot ? clampedSlot - 1 : clampedSlot;
    rules.splice(insertAt, 0, moved);

    setEditingRuleIdx(null);
    setConfig({ ...config, rules });
    try {
      setConfig(await api.saveCustomRules(rules));
    } catch (err: unknown) {
      setConfig(prevConfig);
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  /// Pointer-event drag-and-drop for unified routing rules (WKWebView-safe: avoids HTML5 DnD
  /// conflicts with Tauri v2's native file-drop interceptor on macOS).
  const handleStartRuleDrag = (e: React.PointerEvent, fromIdx: number) => {
    if (e.button !== 0 || !config) return;
    const parsed = parseTopRule(config.rules[fromIdx] ?? "");
    if (parsed.isFinal) return;

    e.preventDefault();
    e.stopPropagation();

    if (editingRuleIdx !== null) {
      setEditingRuleIdx(null);
    }
    if (parsed.isBuiltinGroup && builtinGroupExpanded) {
      setBuiltinGroupExpanded(false);
    }

    const finalIdx = config.rules.findIndex((r) => parseTopRule(r).isFinal);
    const maxSlot = finalIdx >= 0 ? finalIdx : config.rules.length;
    let activeSlot = fromIdx;

    setDragRuleIdx(fromIdx);
    setDragOverSlot(fromIdx);

    const prevCursor = document.body.style.cursor;
    const prevUserSelect = document.body.style.userSelect;
    document.body.style.cursor = "grabbing";
    document.body.style.userSelect = "none";

    const computeSlot = (clientY: number): number => {
      for (let i = 0; i < maxSlot; i++) {
        const el = ruleRowRefs.current.get(i);
        if (!el) continue;
        const rect = el.getBoundingClientRect();
        if (clientY < rect.top + rect.height / 2) {
          return i;
        }
      }
      return maxSlot;
    };

    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onCancel);
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevUserSelect;
      setDragRuleIdx(null);
      setDragOverSlot(null);
    };

    const onMove = (ev: PointerEvent) => {
      const nextSlot = computeSlot(ev.clientY);
      if (nextSlot !== activeSlot) {
        activeSlot = nextSlot;
        setDragOverSlot(nextSlot);
      }
    };

    const onUp = () => {
      const finalSlot = activeSlot;
      cleanup();
      void handleReorderRule(fromIdx, finalSlot);
    };

    const onCancel = () => {
      cleanup();
    };

    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        cleanup();
      }
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onCancel);
    window.addEventListener("keydown", onKeyDown);
  };

  const handleMoveRule = async (index: number, delta: -1 | 1) => {
    if (!config) return;
    if (parseTopRule(config.rules[index] ?? "").isFinal) return;
    const targetIdx = index + delta;
    if (targetIdx < 0 || targetIdx >= config.rules.length) return;
    if (parseTopRule(config.rules[targetIdx] ?? "").isFinal) return;
    const rules = [...config.rules];
    const [moved] = rules.splice(index, 1);
    rules.splice(targetIdx, 0, moved);
    try {
      setEditingRuleIdx(null);
      setConfig(await api.saveCustomRules(rules));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleStartEditRule = (index: number) => {
    if (!config) return;
    const raw = config.rules[index];
    if (raw === undefined) return;
    const parsed = parseTopRule(raw);
    if (parsed.isBuiltinGroup) {
      setBuiltinGroupExpanded((v) => !v);
      return;
    }
    setEditingRuleIdx(index);
    setEditRuleIsFinal(parsed.isFinal);
    setEditRuleKind(parsed.kind);
    setEditRulePattern(parsed.pattern);
    setEditRuleTarget(
      topLevelTargets.includes(parsed.target) ? parsed.target : "DIRECT"
    );
    setEditRuleNoResolve(parsed.noResolve);
    setEditRuleOption(parsed.option);
  };

  const handleCancelEditRule = () => {
    setEditingRuleIdx(null);
  };

  const handleSaveEditRule = async (index: number) => {
    if (!config) return;
    if (!editRuleIsFinal && !editRulePattern.trim()) {
      notify("err", m.toasts.rulePatternRequired);
      return;
    }
    const formatted = formatTopRule({
      kind: editRuleKind,
      pattern: editRulePattern,
      target: editRuleTarget,
      option: editRuleOption,
      noResolve: editRuleNoResolve,
      isFinal: editRuleIsFinal,
      isBuiltinGroup: false,
    });
    const rules = [...config.rules];
    rules[index] = formatted;
    try {
      setConfig(await api.saveCustomRules(rules));
      setEditingRuleIdx(null);
      notify(
        "ok",
        editRuleIsFinal
          ? fmt(m.toasts.finalRuleUpdated, { target: editRuleTarget })
          : m.toasts.ruleUpdated
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteRule = async (index: number) => {
    if (!config) return;
    const parsed = parseTopRule(config.rules[index] ?? "");
    if (parsed.isFinal || parsed.isBuiltinGroup) return;
    try {
      setEditingRuleIdx(null);
      setConfig(
        await api.saveCustomRules(config.rules.filter((_, idx) => idx !== index))
      );
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleSimulateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!simTarget.trim()) return;
    try {
      setSimResult(await api.testRule(simTarget.trim(), simProcess.trim() || undefined));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleEventRebind = async (evt: RouterEvent) => {
    const sub = subscriptions.find((s) => s.id === evt.subscription_id);
    const chosen = rebindChoices[evt.id] ?? sub?.nodes[0]?.name ?? "AUTO";
    setBusyAction(`evt-${evt.id}`);
    try {
      const res = await api.resolveEventRebind(evt.id, chosen);
      setConfig(res.config);
      setEvents(res.events);
      notify("ok", fmt(m.toasts.eventRebound, { target: chosen }));
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleEventSameRegion = async (evt: RouterEvent) => {
    setBusyAction(`evt-${evt.id}`);
    try {
      const res = await api.resolveEventSameRegion(evt.id);
      setConfig(res.config);
      setEvents(res.events);
      if (res.chosen_backup) {
        notify("ok", fmt(m.toasts.eventSameRegionOk, { backup: res.chosen_backup }));
      } else {
        notify("err", m.toasts.eventSameRegionNone);
      }
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div
      className="flex h-screen w-screen transition-colors duration-200"
      style={{ backgroundColor: "var(--bg-app)", color: "var(--text-primary)" }}
    >
      {/* ================================================================
          LEFT SIDEBAR (Claude Desktop Paradigm: Minimal Nav + Bottom Settings)
         ================================================================ */}
      <aside
        className="flex w-52 shrink-0 flex-col justify-between px-3 pb-3 pt-0 transition-colors duration-200"
        style={{
          backgroundColor: "var(--bg-sidebar)",
          borderRight: "1px solid var(--border-subtle)",
        }}
      >
        <div>
          <div data-tauri-drag-region className="h-10 w-full shrink-0" />

          {/* Minimal Brand Title (Claude Desktop Paradigm: Pure Editorial Wordmark) */}
          <div data-tauri-drag-region className="mb-6 flex items-center px-2.5">
            <span className="cl-heading pointer-events-none text-[17px] font-semibold">
              Prometheus
            </span>
          </div>

          {/* Core 4-Item Workspace Navigation */}
          <nav className="space-y-0.5">
            {(
              [
                { id: "overview", label: m.nav.overview, icon: Layers },
                { id: "outbounds", label: m.nav.outbounds, icon: Server },
                { id: "rules", label: m.nav.rules, icon: Route },
                { id: "activity", label: m.nav.activity, icon: Activity },
              ] as const
            ).map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setTab(item.id);
                    if (item.id === "outbounds") {
                      setOpenedPeer(null);
                    }
                  }}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] transition-colors"
                  style={{
                    backgroundColor: active ? "var(--bg-hover)" : "transparent",
                    color: active ? "var(--text-primary)" : "var(--text-secondary)",
                    fontWeight: active ? 500 : 400,
                  }}
                >
                  <Icon className="h-4 w-4 opacity-75" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Quiet Status & Settings Entry (Claude Desktop Signature) */}
        <div className="space-y-1.5">
          <div className="space-y-1 px-2.5 py-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span
                className="inline-flex items-center gap-2"
                style={{
                  color: wsConnected ? "var(--text-secondary)" : "#b45309",
                }}
              >
                <span
                  className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                    wsConnected ? "" : "animate-pulse"
                  }`}
                  style={{
                    backgroundColor: wsConnected ? "var(--ok-text)" : "#d97706",
                    boxShadow: wsConnected
                      ? "0 0 0 3px var(--ok-soft)"
                      : "0 0 0 3px rgba(217, 119, 6, 0.16)",
                  }}
                />
                <span>{wsConnected ? m.nav.engineRunning : m.nav.reconnecting}</span>
              </span>

              <span
                className="font-mono text-[10.5px] tabular-nums"
                style={{ color: "var(--text-muted)" }}
              >
                :{status?.mixed_port ?? 7890}
              </span>
            </div>

            <div
              className="flex items-center justify-between font-mono text-[11px] tabular-nums"
              style={{ color: "var(--text-muted)" }}
            >
              <span>↑ {formatBytes(status?.traffic.upload_speed ?? 0)}/s</span>
              <span>↓ {formatBytes(status?.traffic.download_speed ?? 0)}/s</span>
            </div>
          </div>

          <div
            className="flex items-center gap-1 pt-1.5"
            style={{ borderTop: "1px solid var(--border-subtle)" }}
          >
            <button
              onClick={() => setShowSettingsModal(true)}
              className="cl-btn-ghost flex flex-1 items-center justify-between gap-2 px-2.5 py-2 text-xs"
            >
              <span className="flex items-center gap-2">
                <SlidersHorizontal className="h-3.5 w-3.5" />
                <span>{m.nav.preferences}</span>
              </span>
              {updateInfo?.has_update && (
                <span
                  className="rounded-full px-1.5 py-0.5 text-[10px] font-medium leading-none"
                  style={{
                    backgroundColor: "var(--accent-soft)",
                    color: "var(--accent)",
                  }}
                >
                  {m.nav.newVersion}
                </span>
              )}
            </button>

            <button
              onClick={() => setShowEventsDrawer(true)}
              className="cl-btn-ghost relative p-2"
              title={m.nav.eventsTooltip}
            >
              <Bell className="h-4 w-4" />
              {unresolvedEvents.length > 0 && (
                <span
                  className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full"
                  style={{ backgroundColor: "var(--accent)" }}
                />
              )}
            </button>
          </div>
        </div>
      </aside>

      {/* ================================================================
          MAIN WORKSPACE CANVAS
         ================================================================ */}
      <div className="relative flex flex-1 flex-col overflow-hidden">
        <div data-tauri-drag-region className="h-8 w-full shrink-0" />

        <main className="relative flex-1 overflow-y-auto px-8 pb-10 pt-2">
          {/* Quiet Toast */}
          {toast && (
            <div className="cl-card fixed right-7 top-9 z-50 flex items-center gap-2 px-3.5 py-2 text-xs shadow-lg">
              <span
                className="h-2 w-2 shrink-0 rounded-full"
                style={{
                  backgroundColor:
                    toast.type === "ok" ? "var(--ok-text)" : "var(--danger-text)",
                }}
              />
              <span>{toast.msg}</span>
            </div>
          )}

          {/* ==============================================================
              VIEW 1: OVERVIEW (Calm Centered Editorial Axis + Quiet Status Footer)
             ============================================================== */}
          {tab === "overview" && (
            <div className="mx-auto w-full max-w-4xl space-y-6 pt-2">
              <header className="flex items-baseline justify-between gap-4">
                <div>
                  <h2 className="cl-heading text-2xl font-medium">{m.overview.title}</h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                    {m.overview.listeningAt}{" "}
                    <code className="font-mono">
                      {status?.bind_address ?? (effectiveAllowLan ? "0.0.0.0" : "127.0.0.1")}:
                      {status?.mixed_port ?? 7890}
                    </code>
                    {effectiveAllowLan && status?.lan_ip ? (
                      <>
                        {m.overview.lanPrefix}
                        <code className="font-mono">
                          {status.lan_ip}:{status.mixed_port}
                        </code>
                      </>
                    ) : null}
                    {status?.physical_interface
                      ? fmt(m.overview.physicalInterface, { iface: status.physical_interface })
                      : ""}
                  </p>
                </div>
                {status?.is_root && (
                  <span className="cl-pill-ok shrink-0 px-2 py-0.5 text-[11px]">
                    {m.overview.rootAuthorized}
                  </span>
                )}
              </header>

              {/* Contextual Actionable Alert: ONLY surfaces when a relay fallback or internal rule needs attention! */}
              {unresolvedEvents.map((evt) => {
                if (evt.kind === "relay-fallback-direct") {
                  return (
                    <div
                      key={evt.id}
                      className="cl-card p-4 text-xs"
                      style={{ borderColor: "rgba(217, 119, 6, 0.42)" }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-medium">
                          <AlertCircle
                            className="h-4 w-4 shrink-0"
                            style={{ color: "#d97706" }}
                          />
                          <span>
                            {m.overview.relayFallbackTitle}{" "}
                            <code className="font-mono">{evt.rule_expr}</code>
                          </span>
                        </div>
                        {evt.blocked_hits > 0 && (
                          <span
                            className="cl-pill shrink-0 whitespace-nowrap px-2 py-0.5 font-mono text-[10px]"
                            style={{
                              color: "#b45309",
                              backgroundColor: "rgba(217, 119, 6, 0.12)",
                              borderColor: "rgba(217, 119, 6, 0.28)",
                            }}
                          >
                            {fmt(m.overview.fallbackHits, { count: evt.blocked_hits })}
                          </span>
                        )}
                      </div>

                      <p
                        className="mt-1.5 leading-relaxed"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {evt.message}
                      </p>

                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        <button
                          disabled={busyAction === `evt-${evt.id}`}
                          onClick={() => handleRetryRelayEvent(evt)}
                          className="cl-btn-primary whitespace-nowrap px-3 py-1.5"
                        >
                          {busyAction === `evt-${evt.id}`
                            ? m.overview.probingRelay
                            : fmt(m.overview.probeAndRecoverRelay, { node: evt.failed_node })}
                        </button>
                        <button
                          onClick={() => handleDismissEvent(evt.id)}
                          className="cl-btn-secondary whitespace-nowrap px-3 py-1.5"
                        >
                          {m.overview.acknowledge}
                        </button>
                      </div>
                    </div>
                  );
                }

                const sub = subscriptions.find((s) => s.id === evt.subscription_id);
                const evtGroups = sub
                  ? groupSubNodesByRegion(sub, status?.node_telemetry, latencyMode, locale)
                  : [];
                const defaultFallbackNode =
                  evtGroups
                    .flatMap((g) => g.nodes)
                    .find((x) => x.node.name !== evt.failed_node)?.node.name ?? "AUTO";
                const curSelect = rebindChoices[evt.id] ?? defaultFallbackNode;

                return (
                  <div
                    key={evt.id}
                    className="cl-card p-4 text-xs"
                    style={{ borderColor: "rgba(184, 59, 42, 0.35)" }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-medium">
                        <AlertCircle
                          className="h-4 w-4 shrink-0"
                          style={{ color: "var(--danger-text)" }}
                        />
                        <span>
                          {fmt(m.overview.subOfflineTitle, { name: evt.subscription_name })}{" "}
                          <code className="font-mono">{evt.rule_expr}</code>
                        </span>
                      </div>
                      {evt.blocked_hits > 0 && (
                        <span className="cl-pill-danger shrink-0 whitespace-nowrap px-2 py-0.5 font-mono text-[10px]">
                          {fmt(m.overview.blockedHits, { count: evt.blocked_hits })}
                        </span>
                      )}
                    </div>

                    <p
                      className="mt-1.5 leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {evt.message}
                    </p>

                    {sub && (
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        <button
                          disabled={busyAction === `evt-${evt.id}`}
                          onClick={() => handleEventSameRegion(evt)}
                          className="cl-btn-primary whitespace-nowrap px-3 py-1.5"
                        >
                          {m.overview.autoSameCountry}
                          {evt.expected_country ? ` (${evt.expected_country})` : ""}
                        </button>
                        <select
                          value={curSelect}
                          onChange={(e) =>
                            setRebindChoices((p) => ({ ...p, [evt.id]: e.target.value }))
                          }
                          className="cl-select max-w-[240px] px-2.5 py-1.5"
                        >
                          <option value="AUTO">{m.overview.autoFastestOption}</option>
                          {evtGroups.map((rg) => (
                            <optgroup
                              key={rg.code}
                              label={`${rg.label} (${rg.nodes.length})`}
                            >
                              {rg.nodes
                                .filter((it) => it.node.name !== evt.failed_node)
                                .map((it) => (
                                  <option key={it.node.name} value={it.node.name}>
                                    {it.node.name}
                                    {it.latencyMs != null ? ` (${it.latencyMs}ms)` : ""}
                                  </option>
                                ))}
                            </optgroup>
                          ))}
                        </select>
                        <button
                          disabled={busyAction === `evt-${evt.id}`}
                          onClick={() => handleEventRebind(evt)}
                          className="cl-btn-secondary whitespace-nowrap px-3 py-1.5"
                        >
                          {m.overview.rebindNode}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}

              {/* Cohesive Claude Settings Sheet */}
              <section className="cl-card divide-y overflow-hidden">
                {/* Routing Mode */}
                <div className="p-5" style={{ borderColor: "var(--border-subtle)" }}>
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <div className="text-sm font-medium">{m.overview.routingModeTitle}</div>
                      <div
                        className="mt-0.5 text-xs"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {m.overview.routingModeDesc}
                      </div>
                    </div>

                    <div className="cl-segmented flex text-xs">
                      {(
                        [
                          { id: "rule", label: m.overview.modeRule },
                          { id: "global", label: m.overview.modeGlobal },
                          { id: "direct", label: m.overview.modeDirect },
                        ] as const
                      ).map((modeOpt) => (
                        <button
                          key={modeOpt.id}
                          data-active={status?.mode === modeOpt.id}
                          onClick={() => handleModeChange(modeOpt.id)}
                          className="cl-segmented-item whitespace-nowrap px-3.5 py-1.5 font-medium"
                        >
                          {modeOpt.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {status?.mode === "global" && (
                    <div
                      className="mt-4 flex items-center justify-between pt-3.5 text-xs"
                      style={{ borderTop: "1px solid var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--text-secondary)" }}>
                        {m.overview.globalOutboundLabel}
                      </span>
                      <select
                        value={status.selected_global ?? ""}
                        onChange={(e) => handleModeChange("global", e.target.value || null)}
                        className="cl-select px-3 py-1.5 text-xs"
                      >
                        {outbounds.map((o) => (
                          <option key={o.name} value={o.name}>
                            {o.name} ({m.common.selfHosted})
                          </option>
                        ))}
                        {subscriptions.map((s) => (
                          <option key={s.id} value={s.name}>
                            {s.name} ({m.common.subscription})
                          </option>
                        ))}
                        <option value="DIRECT">DIRECT</option>
                      </select>
                    </div>
                  )}
                </div>

                {/* System Proxy */}
                <div
                  className="flex items-center justify-between gap-4 p-5"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div>
                    <div className="text-sm font-medium">{m.overview.systemProxyTitle}</div>
                    <div
                      className="mt-0.5 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {m.overview.systemProxyDesc}
                    </div>
                  </div>
                  <ClaudeSwitch
                    checked={!!status?.system_proxy_enabled}
                    disabled={busyAction === "sysproxy"}
                    onChange={handleToggleSystemProxy}
                  />
                </div>

                {/* TUN Mode */}
                <div
                  className="flex items-center justify-between gap-4 p-5"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                      <span>{m.overview.tunTitle}</span>
                      {status?.tun_interface && (
                        <span className="cl-pill-ok px-1.5 py-0.5 font-mono text-[10px]">
                          {status.tun_interface}
                        </span>
                      )}
                      {status?.service_mode && status?.is_root ? (
                        <span className="cl-pill-ok px-1.5 py-0.5 text-[10px]">
                          {m.overview.passwordlessService}
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setShowSettingsModal(true)}
                          className="rounded-md px-1.5 py-0.5 text-[10.5px] font-normal transition hover:opacity-80"
                          style={{
                            backgroundColor: "var(--bg-subtle)",
                            color: "var(--text-secondary)",
                          }}
                          title={m.overview.setupPasswordlessTooltip}
                        >
                          {m.overview.setupPasswordless}
                        </button>
                      )}
                    </div>
                    <div
                      className="mt-0.5 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {m.overview.tunDesc}
                    </div>
                  </div>
                  <ClaudeSwitch
                    checked={!!status?.tun_enabled}
                    disabled={busyAction === "tun"}
                    onChange={handleToggleTun}
                  />
                </div>

                {/* Allow LAN Connections */}
                <div
                  className="flex items-center justify-between gap-4 p-5"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                      <span>{m.overview.allowLanTitle}</span>
                      {effectiveAllowLan && status?.lan_ip && (
                        <button
                          type="button"
                          onClick={() => {
                            const endpoint = `${status.lan_ip}:${status.mixed_port}`;
                            navigator.clipboard?.writeText(endpoint).catch(() => {});
                            notify("ok", fmt(m.toasts.lanEndpointCopied, { endpoint }));
                          }}
                          className="cl-pill-ok inline-flex items-center gap-1 px-2 py-0.5 font-mono text-[10.5px] transition hover:opacity-80"
                          title={m.overview.copyLanTooltip}
                        >
                          <span>
                            {status.lan_ip}:{status.mixed_port}
                          </span>
                          <Copy className="h-2.5 w-2.5" />
                        </button>
                      )}
                    </div>
                    <div
                      className="mt-0.5 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {effectiveAllowLan
                        ? fmt(m.overview.allowLanOnDesc, { port: status?.mixed_port ?? 7890 })
                        : m.overview.allowLanOffDesc}
                    </div>
                  </div>
                  <ClaudeSwitch
                    checked={effectiveAllowLan}
                    disabled={busyAction === "allow-lan"}
                    onChange={handleToggleAllowLan}
                  />
                </div>

                {/* Calm Inline Telemetry Strip (Replaces Dashboard KPI Stat Boxes) */}
                <div
                  className="flex flex-wrap items-center justify-between gap-4 px-5 py-3 text-xs"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    borderColor: "var(--border-subtle)",
                    color: "var(--text-secondary)",
                  }}
                >
                  <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
                    <span>
                      {m.overview.activeConnections}{" "}
                      <strong
                        className="ml-1 font-mono font-semibold tabular-nums"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {status?.traffic.active_connections ?? 0}
                      </strong>
                    </span>
                    <span>
                      {m.overview.totalUpload}{" "}
                      <strong
                        className="ml-1 font-mono font-semibold tabular-nums"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {formatBytes(status?.traffic.upload_total ?? 0)}
                      </strong>
                    </span>
                    <span>
                      {m.overview.totalDownload}{" "}
                      <strong
                        className="ml-1 font-mono font-semibold tabular-nums"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {formatBytes(status?.traffic.download_total ?? 0)}
                      </strong>
                    </span>
                  </div>

                  <button
                    type="button"
                    onClick={() => setTab("activity")}
                    className="inline-flex items-center gap-1 text-[11px] font-medium transition hover:opacity-80"
                    style={{ color: "var(--accent-text)" }}
                  >
                    <span>{m.overview.viewLiveConnections}</span>
                    <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </section>
            </div>
          )}

          {/* ==============================================================
              VIEW 2: OUTBOUNDS & SUBSCRIPTIONS (Claude Projects Two-Level Drill-In)
             ============================================================== */}
          {tab === "outbounds" && (
            <div className="mx-auto flex h-full w-full max-w-4xl flex-col pt-2">
              {activeStandaloneNode ? (
                /* LEVEL 2B: FULL-WIDTH STANDALONE NODE WORKSPACE */
                <StandaloneNodeDetailPane
                  node={activeStandaloneNode}
                  detourOptions={computeValidDetourTargets(
                    activeStandaloneNode.name,
                    outbounds,
                    subscriptions
                  )}
                  telemetry={status?.node_telemetry?.[`top::${activeStandaloneNode.name}`]}
                  latencyMode={latencyMode}
                  isTesting={!!testingKeys[`top::${activeStandaloneNode.name}`]}
                  onBack={() => setOpenedPeer(null)}
                  onPing={() => handlePingTopPeer(activeStandaloneNode.name)}
                  onSave={(updated) =>
                    handleUpdateStandaloneNode(activeStandaloneNode.name, updated)
                  }
                  onDelete={() => handleDeleteStandaloneNode(activeStandaloneNode.name)}
                  onCopy={(text, label) => {
                    navigator.clipboard?.writeText(text).catch(() => {});
                    notify("ok", fmt(m.common.copiedLabel, { label }));
                  }}
                  onError={(errMsg) => notify("err", errMsg)}
                />
              ) : activeSub ? (
                /* LEVEL 2A: FULL-WIDTH SUBSCRIPTION PROJECT WORKSPACE */
                (() => {
                  const regionGroups = groupSubNodesByRegion(
                    activeSub,
                    status?.node_telemetry,
                    latencyMode,
                    locale
                  );
                  const effectiveRegionFilter = regionGroups.some(
                    (g) => g.code === subRegionFilter
                  )
                    ? subRegionFilter
                    : "ALL";
                  const flattenedSortedNodes =
                    effectiveRegionFilter === "ALL"
                      ? regionGroups.flatMap((g) => g.nodes)
                      : regionGroups.find((g) => g.code === effectiveRegionFilter)?.nodes ??
                        [];
                  const filteredSubNodes = flattenedSortedNodes.filter((item) => {
                    const q = subNodeSearch.trim().toLowerCase();
                    if (!q) return true;
                    return (
                      item.node.name.toLowerCase().includes(q) ||
                      item.countryCode.toLowerCase().includes(q) ||
                      countryNameShort(item.countryCode, locale).toLowerCase().includes(q) ||
                      (item.exitIp ?? "").toLowerCase().includes(q) ||
                      item.node.type.toLowerCase().includes(q)
                    );
                  });

                  const visibleRegions = showAllRegions
                    ? regionGroups
                    : regionGroups.filter(
                        (rg, idx) => idx < 7 || rg.code === effectiveRegionFilter
                      );
                  const hiddenRegionCount = regionGroups.length - visibleRegions.length;

                  const usedBytes =
                    (activeSub.user_info?.upload_bytes ?? 0) +
                    (activeSub.user_info?.download_bytes ?? 0);
                  const totalBytes = activeSub.user_info?.total_bytes ?? 0;
                  const validSubDetours = computeValidDetourTargets(
                    activeSub.name,
                    outbounds,
                    subscriptions
                  );

                  return (
                    <div className="flex min-h-0 flex-1 flex-col space-y-4">
                      {/* Top Breadcrumb & Quiet Project Actions */}
                      <div className="flex shrink-0 items-center justify-between gap-3">
                        <button
                          type="button"
                          onClick={() => setOpenedPeer(null)}
                          className="cl-btn-ghost -ml-2 inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium"
                        >
                          <ArrowLeft className="h-3.5 w-3.5" />
                          <span>{m.outbounds.backToList}</span>
                        </button>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={busyAction === `sub-refresh-${activeSub.id}`}
                            onClick={() => handleRefreshSubscription(activeSub.id)}
                            className="cl-btn-secondary flex items-center gap-1.5 whitespace-nowrap px-3 py-1.5 text-xs disabled:opacity-50"
                          >
                            <RefreshCw
                              className={`h-3 w-3 ${
                                busyAction === `sub-refresh-${activeSub.id}`
                                  ? "animate-spin"
                                  : ""
                              }`}
                            />
                            <span>{m.outbounds.syncSubButton}</span>
                          </button>

                          <button
                            type="button"
                            disabled={busyAction === `sub-probe-${activeSub.id}`}
                            onClick={() => handleProbeSubscriptionAll(activeSub.id)}
                            className="cl-btn-secondary flex items-center gap-1.5 whitespace-nowrap px-3 py-1.5 text-xs disabled:opacity-50"
                          >
                            <RefreshCw
                              className={`h-3 w-3 ${
                                busyAction === `sub-probe-${activeSub.id}`
                                  ? "animate-spin"
                                  : ""
                              }`}
                            />
                            <span>
                              {busyAction === `sub-probe-${activeSub.id}`
                                ? m.common.probing
                                : m.outbounds.probeAllButton}
                            </span>
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              handleDeleteSubscription(activeSub.id, activeSub.name)
                            }
                            className="cl-btn-secondary px-2.5 py-1.5 text-xs"
                            style={{ color: "var(--danger-text)" }}
                            title={m.outbounds.deleteSubThisTooltip}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      {/* Editorial Project Header + Default Exit Selector */}
                      <header className="flex shrink-0 flex-wrap items-end justify-between gap-4">
                        <div className="min-w-0">
                          <h2 className="cl-heading truncate text-2xl font-medium">
                            {activeSub.name}
                          </h2>
                          <p
                            className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            <span>
                              {fmt(m.common.internalNodesCount, {
                                count: activeSub.nodes.length,
                              })}
                            </span>
                            <span>·</span>
                            <span>
                              {m.outbounds.coveragePrefix}{" "}
                              {regionGroups.filter((g) => g.code !== "OTHER").length}{" "}
                              {m.outbounds.coverageRegionsUnit}
                            </span>
                            {totalBytes > 0 && (
                              <>
                                <span>·</span>
                                <span className="font-mono tabular-nums">
                                  {fmt(m.outbounds.usedQuota, {
                                    used: formatBytes(usedBytes),
                                    total: formatBytes(totalBytes),
                                  })}
                                </span>
                              </>
                            )}
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-3 text-xs">
                          <div className="flex items-center gap-2">
                            <span
                              className="shrink-0 whitespace-nowrap"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {m.outbounds.detourLabel}
                            </span>
                            <select
                              value={activeSub.detour ?? ""}
                              onChange={(e) =>
                                handleSubDetourChange(
                                  activeSub.id,
                                  e.target.value || null
                                )
                              }
                              title={m.outbounds.detourTooltip}
                              className="cl-select max-w-[200px] truncate px-2.5 py-1.5 text-xs font-medium"
                            >
                              <option value="">{m.outbounds.detourNone}</option>
                              {validSubDetours.map((cand) => (
                                <option key={cand.name} value={cand.name}>
                                  {cand.name} (
                                  {cand.kind === "sub"
                                    ? m.common.subscription
                                    : m.common.node}
                                  )
                                </option>
                              ))}
                            </select>
                          </div>

                          <div className="flex items-center gap-2">
                            <span
                              className="shrink-0 whitespace-nowrap"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {m.outbounds.defaultExitLabel}
                            </span>
                            <select
                              value={
                                activeSub.default_mode === "auto-fastest"
                                  ? "__AUTO__"
                                  : activeSub.selected_node ??
                                    activeSub.nodes[0]?.name ??
                                    "__AUTO__"
                              }
                              onChange={(e) => {
                                if (e.target.value === "__AUTO__") {
                                  handleSubDefaultChange(
                                    activeSub.id,
                                    "auto-fastest",
                                    null
                                  );
                                } else {
                                  handleSubDefaultChange(
                                    activeSub.id,
                                    "manual",
                                    e.target.value
                                  );
                                }
                              }}
                              className="cl-select max-w-[240px] truncate px-3 py-1.5 text-xs font-medium"
                            >
                              <option value="__AUTO__">
                                {fmt(m.outbounds.autoFastestParen, {
                                  name:
                                    status?.sub_active_defaults?.[activeSub.id] ??
                                    "URL-Test",
                                })}
                              </option>
                              {regionGroups.map((rg) => (
                                <optgroup
                                  key={rg.code}
                                  label={`${rg.label} (${rg.nodes.length})`}
                                >
                                  {rg.nodes.map((it) => (
                                    <option key={it.node.name} value={it.node.name}>
                                      {it.node.name}
                                      {it.latencyMs != null ? ` (${it.latencyMs}ms)` : ""}
                                    </option>
                                  ))}
                                </optgroup>
                              ))}
                            </select>
                          </div>
                        </div>
                      </header>

                      {/* Full-Width Autonomous Project Card */}
                      <div className="cl-card flex min-h-0 flex-1 flex-col overflow-hidden">
                        {/* Segmented Tabs + Inline Search */}
                        <div
                          className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5"
                          style={{ borderBottom: "1px solid var(--border-subtle)" }}
                        >
                          <div className="cl-segmented inline-flex text-xs">
                            <button
                              type="button"
                              data-active={subDetailTab === "nodes"}
                              onClick={() => setSubDetailTab("nodes")}
                              className="cl-segmented-item whitespace-nowrap px-4 py-1.5 font-medium"
                            >
                              {fmt(m.outbounds.tabInternalNodes, {
                                count: activeSub.nodes.length,
                              })}
                            </button>
                            <button
                              type="button"
                              data-active={subDetailTab === "rules"}
                              onClick={() => setSubDetailTab("rules")}
                              className="cl-segmented-item whitespace-nowrap px-4 py-1.5 font-medium"
                            >
                              {fmt(m.outbounds.tabInternalRules, {
                                count: activeSub.internal_rules?.length ?? 0,
                              })}
                            </button>
                          </div>

                          {subDetailTab === "nodes" && (
                            <div className="relative w-64">
                              <Search
                                className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5"
                                style={{ color: "var(--text-muted)" }}
                              />
                              <input
                                value={subNodeSearch}
                                onChange={(e) => setSubNodeSearch(e.target.value)}
                                placeholder={m.outbounds.searchNodesPlaceholder}
                                className="cl-well w-full py-1.5 pl-8 pr-3 text-xs outline-none"
                              />
                            </div>
                          )}
                        </div>

                        {subDetailTab === "nodes" ? (
                          <div className="flex min-h-0 flex-1 flex-col">
                            {/* Collapsible 1-Line Region Filter Bar */}
                            <div
                              className="flex flex-wrap items-center gap-1.5 px-5 py-3"
                              style={{ borderBottom: "1px solid var(--border-subtle)" }}
                            >
                              <button
                                type="button"
                                onClick={() => setSubRegionFilter("ALL")}
                                className={`whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                                  effectiveRegionFilter === "ALL"
                                    ? "cl-pill-accent"
                                    : "cl-pill hover:opacity-85"
                                }`}
                              >
                                {fmt(m.outbounds.allNodesCount, {
                                  count: activeSub.nodes.length,
                                })}
                              </button>

                              {visibleRegions.map((rg) => {
                                const active = effectiveRegionFilter === rg.code;
                                return (
                                  <button
                                    key={rg.code}
                                    type="button"
                                    onClick={() => setSubRegionFilter(rg.code)}
                                    className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                                      active
                                        ? "cl-pill-accent"
                                        : "cl-pill hover:opacity-85"
                                    }`}
                                  >
                                    <span>{rg.label}</span>
                                    <span className="font-mono text-[10px] opacity-75">
                                      {rg.nodes.length}
                                    </span>
                                  </button>
                                );
                              })}

                              {(hiddenRegionCount > 0 || showAllRegions) &&
                                regionGroups.length > 7 && (
                                  <button
                                    type="button"
                                    onClick={() => setShowAllRegions((v) => !v)}
                                    className="whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition hover:opacity-100"
                                    style={{
                                      color: "var(--text-secondary)",
                                      border: "1px dashed var(--border-strong)",
                                    }}
                                  >
                                    {showAllRegions
                                      ? m.outbounds.collapseRegions
                                      : fmt(m.outbounds.moreRegionsExpand, {
                                          count: hiddenRegionCount,
                                        })}
                                  </button>
                                )}
                            </div>

                            {/* Spacious Full-Width Node Rows */}
                            <div className="flex-1 divide-y overflow-y-auto">
                              {filteredSubNodes.map((item) => {
                                const { node, countryCode, exitIp, latencyMs, isFailed } =
                                  item;
                                const sKey = `sub::${activeSub.id}::${node.name}`;
                                const isTesting = !!testingKeys[sKey];
                                const isManualDefault =
                                  activeSub.default_mode === "manual" &&
                                  activeSub.selected_node === node.name;

                                return (
                                  <div
                                    key={node.name}
                                    className="group flex items-center justify-between gap-4 px-5 py-2.5 text-xs transition-colors"
                                    style={{ borderColor: "var(--border-subtle)" }}
                                  >
                                    <div className="flex min-w-0 items-center gap-2">
                                      {countryCode !== "OTHER" && (
                                        <span className="cl-pill shrink-0 whitespace-nowrap px-1.5 py-0.5 text-[10px] font-medium">
                                          {countryNameShort(countryCode, locale)}
                                        </span>
                                      )}
                                      <span className="truncate font-medium">
                                        {node.name}
                                      </span>
                                      <span className="cl-pill shrink-0 whitespace-nowrap px-1.5 py-0.5 font-mono text-[10px] uppercase opacity-75">
                                        {node.type}
                                      </span>
                                      {isManualDefault && (
                                        <span className="cl-pill-accent shrink-0 whitespace-nowrap px-1.5 py-0.5 text-[10px]">
                                          {m.outbounds.currentDefault}
                                        </span>
                                      )}
                                    </div>

                                    <div className="flex shrink-0 items-center gap-3 whitespace-nowrap">
                                      {exitIp && (
                                        <span
                                          className="font-mono text-[11px] tabular-nums"
                                          style={{ color: "var(--text-muted)" }}
                                        >
                                          {fmt(m.outbounds.exitIpTag, { ip: exitIp })}
                                        </span>
                                      )}

                                      {!isManualDefault && (
                                        <button
                                          type="button"
                                          onClick={() =>
                                            handleSubDefaultChange(
                                              activeSub.id,
                                              "manual",
                                              node.name
                                            )
                                          }
                                          className="cl-btn-secondary hidden whitespace-nowrap px-2 py-0.5 text-[10.5px] group-hover:inline-flex"
                                        >
                                          {m.outbounds.setAsDefault}
                                        </button>
                                      )}

                                      <button
                                        type="button"
                                        onClick={() =>
                                          handleProbeSingleSubNode(
                                            activeSub.id,
                                            node.name
                                          )
                                        }
                                        title={formatLatencyTooltip(item.telemetry, locale)}
                                        className={`min-w-[68px] shrink-0 whitespace-nowrap px-2 py-1 text-center font-mono text-[11px] tabular-nums ${
                                          isTesting
                                            ? "cl-pill"
                                            : isFailed
                                            ? "cl-pill-danger"
                                            : latencyMs != null
                                            ? "cl-pill-ok"
                                            : "cl-pill hover:opacity-80"
                                        }`}
                                      >
                                        {isTesting
                                          ? "..."
                                          : latencyMs != null
                                          ? `${latencyMs} ms`
                                          : isFailed
                                          ? m.common.unreachable
                                          : m.common.testSpeed}
                                      </button>
                                    </div>
                                  </div>
                                );
                              })}

                              {filteredSubNodes.length === 0 && (
                                <div
                                  className="py-12 text-center text-xs"
                                  style={{ color: "var(--text-muted)" }}
                                >
                                  {m.outbounds.noMatchingNodes}
                                </div>
                              )}
                            </div>
                          </div>
                        ) : (
                          /* Tab 2: Region-First Stage-2 Rules Composer & Aligned Rule Sheet */
                          <div className="flex min-h-0 flex-1 flex-col space-y-4 p-5">
                            <form
                              onSubmit={handleAddSubInternalRule}
                              className="cl-composer space-y-3 p-3.5 text-xs"
                            >
                              <div className="grid grid-cols-[148px_minmax(0,1fr)_84px] items-center gap-2">
                                <select
                                  value={subRuleKind}
                                  onChange={(e) => setSubRuleKind(e.target.value)}
                                  className="cl-select-ghost w-full px-2.5 py-1.5 font-mono text-[11px]"
                                >
                                  <option value="DOMAIN-SUFFIX">DOMAIN-SUFFIX</option>
                                  <option value="DOMAIN">DOMAIN</option>
                                  <option value="DOMAIN-KEYWORD">DOMAIN-KEYWORD</option>
                                  <option value="IP-CIDR">IP-CIDR</option>
                                  <option value="PROCESS-NAME">PROCESS-NAME</option>
                                  <option value="PROCESS-PATH">PROCESS-PATH</option>
                                </select>

                                <input
                                  value={subRulePattern}
                                  onChange={(e) => setSubRulePattern(e.target.value)}
                                  placeholder={m.outbounds.subRulePatternPlaceholder}
                                  className="min-w-0 bg-transparent px-2 py-1.5 font-mono outline-none"
                                />

                                <button
                                  type="submit"
                                  className="cl-btn-primary whitespace-nowrap py-1.5 text-center"
                                >
                                  {m.outbounds.addRuleButton}
                                </button>
                              </div>

                              <div
                                className="pt-2.5"
                                style={{ borderTop: "1px solid var(--border-subtle)" }}
                              >
                                <SubStage2TargetPicker
                                  sub={activeSub}
                                  nodeTelemetry={status?.node_telemetry}
                                  latencyMode={latencyMode}
                                  allowFollowDefault={false}
                                  value={subRuleTarget}
                                  onChange={setSubRuleTarget}
                                  failover={subRuleFailover}
                                  onChangeFailover={setSubRuleFailover}
                                />
                              </div>
                            </form>

                            <div className="cl-well flex-1 overflow-y-auto">
                              {(activeSub.internal_rules?.length ?? 0) === 0 ? (
                                <div
                                  className="py-12 text-center text-xs"
                                  style={{ color: "var(--text-muted)" }}
                                >
                                  {fmt(m.outbounds.emptySubRules, { name: activeSub.name })}
                                </div>
                              ) : (
                                <div className="divide-y">
                                  {activeSub.internal_rules?.map((ir, rIdx) => {
                                    const isRegionRule =
                                      ir.target.startsWith("REGION:") ||
                                      ir.target === "AUTO";
                                    const targetLabel = formatSubRuleTargetLabel(ir, locale);
                                    return (
                                      <div
                                        key={ir.id}
                                        className="group grid grid-cols-[28px_132px_minmax(0,1fr)_180px_104px] items-center gap-3 px-4 py-2.5 text-xs"
                                        style={{ borderColor: "var(--border-subtle)" }}
                                      >
                                        <span
                                          className="text-right font-mono tabular-nums"
                                          style={{ color: "var(--text-muted)" }}
                                        >
                                          {rIdx + 1}
                                        </span>

                                        <span className="cl-pill inline-flex w-[124px] items-center justify-center py-0.5 font-mono text-[10px]">
                                          {ir.kind}
                                        </span>

                                        <span
                                          className="truncate font-mono"
                                          title={ir.pattern}
                                        >
                                          {ir.pattern}
                                        </span>

                                        <span
                                          className={`inline-block max-w-full truncate whitespace-nowrap px-2 py-0.5 font-mono text-[11px] font-medium ${
                                            ir.target_offline
                                              ? "cl-pill-danger"
                                              : "cl-pill-accent"
                                          }`}
                                          title={targetLabel}
                                        >
                                          {targetLabel}
                                        </span>

                                        <div className="flex items-center justify-end gap-1 whitespace-nowrap">
                                          {isRegionRule ? (
                                            <span className="cl-pill-ok whitespace-nowrap px-1.5 py-0.5 text-[10px]">
                                              {m.outbounds.autoSwitch}
                                            </span>
                                          ) : (
                                            <button
                                              type="button"
                                              onClick={() =>
                                                handleToggleSubRuleFailover(ir.id)
                                              }
                                              className={`whitespace-nowrap px-1.5 py-0.5 text-[10px] ${
                                                ir.failover === "same-region"
                                                  ? "cl-pill-ok"
                                                  : "cl-pill"
                                              }`}
                                            >
                                              {ir.failover === "same-region"
                                                ? m.outbounds.sameCountryFailover
                                                : m.outbounds.offlineBlock}
                                            </button>
                                          )}
                                          <button
                                            type="button"
                                            onClick={() =>
                                              handleDeleteSubInternalRule(ir.id)
                                            }
                                            className="rounded p-1 opacity-0 transition group-hover:opacity-65 hover:!opacity-100"
                                            style={{ color: "var(--danger-text)" }}
                                            title={m.outbounds.deleteRuleTooltip}
                                          >
                                            <Trash2 className="h-3.5 w-3.5" />
                                          </button>
                                        </div>
                                      </div>
                                    );
                                  })}
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })()
              ) : (
                /* LEVEL 1: CLAUDE PROJECTS FULL-WIDTH INDEX (Subscriptions + Standalone Nodes) */
                <div className="space-y-6 pb-6">
                  <header className="flex items-center justify-between gap-4">
                    <div>
                      <h2 className="cl-heading text-2xl font-medium">{m.outbounds.title}</h2>
                      <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                        {m.outbounds.subtitle}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setShowAddModal(true)}
                      className="cl-btn-primary flex shrink-0 items-center gap-1.5 whitespace-nowrap px-3.5 py-2 text-xs"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{m.outbounds.addPeerButton}</span>
                    </button>
                  </header>

                  {subscriptions.length === 0 && outbounds.length === 0 ? (
                    <div className="cl-card py-16 text-center">
                      <p className="text-sm font-medium">{m.outbounds.emptyTitle}</p>
                      <p
                        className="mt-1 text-xs"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {m.outbounds.emptyDesc}
                      </p>
                    </div>
                  ) : (
                    <>
                      {/* Section A: Subscription Projects */}
                      {subscriptions.length > 0 && (
                        <section className="space-y-2.5">
                          <div className="flex items-center justify-between px-0.5 text-xs font-medium">
                            <span style={{ color: "var(--text-secondary)" }}>
                              {fmt(m.outbounds.subscriptionsHeading, {
                                count: subscriptions.length,
                              })}
                            </span>
                          </div>

                          <div
                            className={`grid grid-cols-1 gap-4 ${
                              subscriptions.length > 1 ? "md:grid-cols-2" : ""
                            }`}
                          >
                            {subscriptions.map((sub) => {
                              const used =
                                (sub.user_info?.upload_bytes ?? 0) +
                                (sub.user_info?.download_bytes ?? 0);
                              const total = sub.user_info?.total_bytes ?? 0;
                              const pct =
                                total > 0
                                  ? Math.min(100, Math.round((used / total) * 100))
                                  : 0;
                              const activeDef =
                                status?.sub_active_defaults?.[sub.id] ??
                                sub.nodes[0]?.name;
                              const subRegions = groupSubNodesByRegion(
                                sub,
                                status?.node_telemetry,
                                latencyMode,
                                locale
                              ).filter((g) => g.code !== "OTHER");
                              const ruleCount = sub.internal_rules?.length ?? 0;

                              return (
                                <div
                                  key={sub.id}
                                  onClick={() => {
                                    setOpenedPeer({ kind: "sub", id: sub.id });
                                    setSubRegionFilter("ALL");
                                  }}
                                  className="cl-card group cursor-pointer p-5 text-xs transition-colors hover:border-[var(--border-strong)]"
                                >
                                  <div className="flex items-start justify-between gap-3">
                                    <div className="min-w-0">
                                      <div className="flex flex-wrap items-center gap-2">
                                        <h3 className="text-[15px] font-semibold">
                                          {sub.name}
                                        </h3>
                                        <span className="cl-pill whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                          {fmt(m.common.nodesUnit, {
                                            count: sub.nodes.length,
                                          })}
                                        </span>
                                        {ruleCount > 0 && (
                                          <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                            {fmt(m.outbounds.stage2RulesCount, {
                                              count: ruleCount,
                                            })}
                                          </span>
                                        )}
                                        {sub.detour && (
                                          <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                            {fmt(m.outbounds.detourTag, {
                                              name: sub.detour,
                                            })}
                                          </span>
                                        )}
                                      </div>

                                      <div
                                        className="mt-1.5 font-mono text-[11.5px]"
                                        style={{ color: "var(--text-secondary)" }}
                                      >
                                        {m.outbounds.defaultExitPrefix}
                                        {sub.default_mode === "auto-fastest"
                                          ? fmt(m.outbounds.autoFastestNamed, {
                                              name: activeDef ?? "-",
                                            })
                                          : activeDef ?? "-"}
                                      </div>
                                    </div>

                                    <div
                                      className="flex shrink-0 items-center gap-1"
                                      onClick={(e) => e.stopPropagation()}
                                    >
                                      <button
                                        type="button"
                                        disabled={busyAction === `sub-refresh-${sub.id}`}
                                        onClick={() => handleRefreshSubscription(sub.id)}
                                        className="cl-btn-ghost p-1.5"
                                        title={m.outbounds.syncSubTooltip}
                                      >
                                        <RefreshCw
                                          className={`h-3.5 w-3.5 ${
                                            busyAction === `sub-refresh-${sub.id}`
                                              ? "animate-spin"
                                              : ""
                                          }`}
                                        />
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          handleDeleteSubscription(sub.id, sub.name)
                                        }
                                        className="cl-btn-ghost p-1.5 opacity-0 group-hover:opacity-100"
                                        style={{ color: "var(--danger-text)" }}
                                        title={m.outbounds.deleteSubTooltip}
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                      </button>
                                      <ChevronRight
                                        className="ml-0.5 h-4 w-4 transition-transform group-hover:translate-x-0.5"
                                        style={{ color: "var(--text-muted)" }}
                                      />
                                    </div>
                                  </div>

                                  {subRegions.length > 0 && (
                                    <div className="mt-3.5 flex flex-wrap gap-1.5">
                                      {subRegions.slice(0, 6).map((rg) => (
                                        <span
                                          key={rg.code}
                                          className="cl-pill whitespace-nowrap px-2 py-0.5 text-[11px]"
                                          style={{ color: "var(--text-secondary)" }}
                                        >
                                          {rg.label} {rg.nodes.length}
                                        </span>
                                      ))}
                                      {subRegions.length > 6 && (
                                        <span
                                          className="cl-pill whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]"
                                          style={{ color: "var(--text-muted)" }}
                                        >
                                          {fmt(m.outbounds.moreRegionsCount, {
                                            count: subRegions.length - 6,
                                          })}
                                        </span>
                                      )}
                                    </div>
                                  )}

                                  {total > 0 && (
                                    <div className="mt-4 space-y-1.5">
                                      <div
                                        className="flex justify-between font-mono text-[11px] tabular-nums"
                                        style={{ color: "var(--text-muted)" }}
                                      >
                                        <span>
                                          {fmt(m.outbounds.trafficUsedPrefix, {
                                            used: formatBytes(used),
                                          })}
                                          {formatBytes(total)}
                                        </span>
                                        <span>{pct}%</span>
                                      </div>
                                      <div
                                        className="h-1.5 w-full overflow-hidden rounded-full"
                                        style={{ backgroundColor: "var(--bg-subtle)" }}
                                      >
                                        <div
                                          className="h-full rounded-full transition-all"
                                          style={{
                                            width: `${pct}%`,
                                            backgroundColor: "var(--accent)",
                                          }}
                                        />
                                      </div>
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </section>
                      )}

                      {/* Section B: Self-Built Standalone Nodes */}
                      {outbounds.length > 0 && (
                        <section className="space-y-2.5">
                          <div className="flex items-center justify-between px-0.5 text-xs font-medium">
                            <span style={{ color: "var(--text-secondary)" }}>
                              {fmt(m.outbounds.standaloneHeading, {
                                count: outbounds.length,
                              })}
                            </span>
                          </div>

                          <div className="cl-card divide-y overflow-hidden">
                            {outbounds.map((node) => {
                              const tKey = `top::${node.name}`;
                              const tel = status?.node_telemetry?.[tKey];
                              const cc = tel?.country_code ?? node.country_code;
                              const exitIp = tel?.exit_ip ?? node.exit_ip;
                              const ms = pickLatencyMs(tel, latencyMode);
                              const isTesting = !!testingKeys[tKey];
                              const protoLabel =
                                node.type === "vless" && node.transport === "reality"
                                  ? "VLESS · REALITY"
                                  : node.type.toUpperCase();

                              return (
                                <div
                                  key={node.name}
                                  onClick={() =>
                                    setOpenedPeer({ kind: "node", name: node.name })
                                  }
                                  className="group flex cursor-pointer items-center justify-between gap-4 px-5 py-4 text-xs transition-colors hover:bg-[var(--bg-subtle)]"
                                  style={{ borderColor: "var(--border-subtle)" }}
                                >
                                  <div className="min-w-0 flex-1">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="text-[14px] font-semibold">
                                        {node.name}
                                      </span>
                                      <span className="cl-pill whitespace-nowrap px-2 py-0.5 font-mono text-[10px]">
                                        {protoLabel}
                                      </span>
                                      {cc && (
                                        <span className="cl-pill-ok whitespace-nowrap px-2 py-0.5 text-[10.5px]">
                                          {formatCountry(cc, locale)}
                                        </span>
                                      )}
                                      {node.detour && (
                                        <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                          {fmt(m.outbounds.detourTag, {
                                            name: node.detour,
                                          })}
                                        </span>
                                      )}
                                    </div>

                                    <div
                                      className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]"
                                      style={{ color: "var(--text-muted)" }}
                                    >
                                      <span>
                                        {fmt(m.outbounds.entryAddress, {
                                          server: node.server,
                                          port: node.port,
                                        })}
                                      </span>
                                      {exitIp && (
                                        <span>
                                          {fmt(m.outbounds.exitIpDot, { ip: exitIp })}
                                        </span>
                                      )}
                                      {(node.type === "vless" || node.type === "trojan") &&
                                        node.sni && <span>· SNI {node.sni}</span>}
                                    </div>
                                  </div>

                                  <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        handlePingTopPeer(node.name);
                                      }}
                                      title={formatLatencyTooltip(tel, locale)}
                                      className={`whitespace-nowrap px-2.5 py-1 font-mono text-[11px] tabular-nums ${
                                        ms != null ? "cl-pill-ok" : "cl-pill hover:opacity-80"
                                      }`}
                                    >
                                      {isTesting
                                        ? m.common.testing
                                        : ms != null
                                        ? `${ms} ms`
                                        : m.common.testSpeed}
                                    </button>

                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        handleDeleteStandaloneNode(node.name);
                                      }}
                                      className="cl-btn-ghost p-1.5 opacity-0 group-hover:opacity-100"
                                      style={{ color: "var(--danger-text)" }}
                                      title={m.outbounds.deleteNodeTooltip}
                                    >
                                      <Trash2 className="h-3.5 w-3.5" />
                                    </button>

                                    <ChevronRight
                                      className="h-4 w-4 transition-transform group-hover:translate-x-0.5"
                                      style={{ color: "var(--text-muted)" }}
                                    />
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </section>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {/* ==============================================================
              VIEW 3: UNIFIED ROUTING RULES PIPELINE (Custom Rules + Built-in Group + Drag-and-Drop)
             ============================================================== */}
          {tab === "rules" && (
            <div className="mx-auto w-full max-w-4xl space-y-4 pt-2">
              <header className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="cl-heading text-2xl font-medium">{m.rules.title}</h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                    {m.rules.subtitle}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowRuleTester((v) => !v)}
                    className="cl-btn-secondary flex items-center gap-1.5 whitespace-nowrap px-3 py-1.5 text-xs"
                  >
                    <FlaskConical className="h-3.5 w-3.5" />
                    <span>{showRuleTester ? m.rules.hideSimulator : m.rules.simulator}</span>
                  </button>
                </div>
              </header>

              {showRuleTester && (
                <form onSubmit={handleSimulateRule} className="cl-well space-y-2.5 p-3.5">
                  <div className="flex flex-wrap gap-2 text-xs">
                    <input
                      value={simTarget}
                      onChange={(e) => setSimTarget(e.target.value)}
                      placeholder={m.rules.simTargetPlaceholder}
                      className="cl-input min-w-[220px] flex-1 px-3 py-1.5 font-mono"
                    />
                    <input
                      value={simProcess}
                      onChange={(e) => setSimProcess(e.target.value)}
                      placeholder={m.rules.simProcessPlaceholder}
                      className="cl-input w-36 px-3 py-1.5 font-mono"
                    />
                    <button type="submit" className="cl-btn-primary px-3.5 py-1.5">
                      {m.rules.runTest}
                    </button>
                  </div>
                  {simResult && (
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span style={{ color: "var(--text-secondary)" }}>
                        {fmt(m.rules.matchedPrefix, {
                          rule: formatMatchedRuleShort(simResult.matched_rule, locale),
                        })}
                      </span>
                      <span
                        className={`px-2 py-0.5 font-medium ${
                          simResult.target === "REJECT"
                            ? "cl-pill-danger"
                            : simResult.target === "DIRECT"
                            ? "cl-pill-ok"
                            : "cl-pill-accent"
                        }`}
                      >
                        {simResult.target}
                      </span>
                    </div>
                  )}
                </form>
              )}

              {/* Claude Composer-Style Single Rule Bar */}
              <form
                onSubmit={handleAddTopRule}
                className="cl-composer grid grid-cols-[152px_minmax(0,1fr)_172px_72px] items-center gap-2 p-2 text-xs"
              >
                <select
                  value={newRuleKind}
                  onChange={(e) => setNewRuleKind(e.target.value)}
                  className="cl-select-ghost w-full px-2.5 py-1.5 font-mono text-[11px]"
                >
                  <option value="DOMAIN-SUFFIX">DOMAIN-SUFFIX</option>
                  <option value="DOMAIN">DOMAIN</option>
                  <option value="DOMAIN-KEYWORD">DOMAIN-KEYWORD</option>
                  <option value="IP-CIDR">IP-CIDR</option>
                  <option value="PROCESS-NAME">PROCESS-NAME</option>
                  <option value="PROCESS-PATH">PROCESS-PATH</option>
                </select>

                <input
                  value={newRuleValue}
                  onChange={(e) => setNewRuleValue(e.target.value)}
                  placeholder={m.rules.addRulePlaceholder}
                  className="min-w-0 bg-transparent px-2 py-1.5 font-mono outline-none"
                />

                <select
                  value={newRuleOutbound}
                  onChange={(e) => setNewRuleOutbound(e.target.value)}
                  className="cl-select-ghost w-full truncate px-2.5 py-1.5 font-medium"
                >
                  {topLevelTargets.map((t) => (
                    <option key={t} value={t}>
                      → {t}
                    </option>
                  ))}
                </select>

                <button type="submit" className="cl-btn-primary py-1.5 text-center">
                  {m.common.add}
                </button>
              </form>

              {/* Unified Tabular Pipeline Sheet (Custom Rules + Built-in Rules Group + FINAL) */}
              <div className="cl-card overflow-hidden">
                <div
                  className="grid grid-cols-[20px_28px_132px_minmax(0,1fr)_172px_92px] items-center gap-2.5 px-3.5 py-2 text-[11px] font-medium"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    color: "var(--text-secondary)",
                    borderBottom: "1px solid var(--border-subtle)",
                  }}
                >
                  <span />
                  <span className="text-right">#</span>
                  <span>{m.rules.colType}</span>
                  <span>{m.rules.colPattern}</span>
                  <span>{m.rules.colTarget}</span>
                  <span className="text-right">{m.rules.colActions}</span>
                </div>

                <div className="divide-y">
                  {(() => {
                    const rulesList = config?.rules ?? [];
                    const finalIdx = rulesList.findIndex((r) => parseTopRule(r).isFinal);
                    const maxSlot = finalIdx >= 0 ? finalIdx : rulesList.length;
                    const showDropIndicator =
                      dragRuleIdx !== null &&
                      dragOverSlot !== null &&
                      dragOverSlot !== dragRuleIdx &&
                      dragOverSlot !== dragRuleIdx + 1;

                    return rulesList.map((rule, idx) => {
                      const parsed = parseTopRule(rule);
                      const isEditing = editingRuleIdx === idx && !parsed.isBuiltinGroup;
                      const isDraggingThis = dragRuleIdx === idx;
                      const showTopIndicator = showDropIndicator && dragOverSlot === idx;
                      const showBottomIndicator =
                        showDropIndicator &&
                        ((finalIdx === -1 &&
                          idx === rulesList.length - 1 &&
                          dragOverSlot === maxSlot) ||
                          (finalIdx >= 0 &&
                            idx === finalIdx - 1 &&
                            dragOverSlot === maxSlot));

                      const nextIsFinal =
                        idx + 1 < rulesList.length &&
                        parseTopRule(rulesList[idx + 1]).isFinal;
                      const canMoveUp = !parsed.isFinal && idx > 0;
                      const canMoveDown =
                        !parsed.isFinal &&
                        idx < rulesList.length - 1 &&
                        !nextIsFinal;

                      const dropIndicatorTop = showTopIndicator && (
                        <div
                          className="pointer-events-none absolute inset-x-0 top-0 z-20 flex items-center"
                          style={{ transform: "translateY(-1px)" }}
                        >
                          <span
                            className="ml-2 h-2 w-2 rounded-full"
                            style={{ backgroundColor: "var(--accent)" }}
                          />
                          <div
                            className="h-[2px] flex-1"
                            style={{ backgroundColor: "var(--accent)" }}
                          />
                        </div>
                      );

                      const dropIndicatorBottom = showBottomIndicator && (
                        <div
                          className="pointer-events-none absolute inset-x-0 bottom-0 z-20 flex items-center"
                          style={{ transform: "translateY(1px)" }}
                        >
                          <span
                            className="ml-2 h-2 w-2 rounded-full"
                            style={{ backgroundColor: "var(--accent)" }}
                          />
                          <div
                            className="h-[2px] flex-1"
                            style={{ backgroundColor: "var(--accent)" }}
                          />
                        </div>
                      );

                      if (parsed.isBuiltinGroup) {
                        return (
                          <div
                            key="builtin-group-row"
                            ref={(el) => {
                              if (el) ruleRowRefs.current.set(idx, el);
                              else ruleRowRefs.current.delete(idx);
                            }}
                            className="relative transition-opacity"
                            style={{
                              borderColor: "var(--border-subtle)",
                              opacity: isDraggingThis ? 0.45 : 1,
                              backgroundColor: isDraggingThis
                                ? "var(--accent-soft)"
                                : builtinGroupExpanded
                                ? "var(--bg-subtle)"
                                : "transparent",
                            }}
                          >
                            {dropIndicatorTop}

                            {/* Built-in Group Summary Row (aligned with pipeline columns) */}
                            <div
                              onClick={() => setBuiltinGroupExpanded((v) => !v)}
                              className="group grid cursor-pointer grid-cols-[20px_28px_132px_minmax(0,1fr)_172px_92px] items-center gap-2.5 px-3.5 py-2.5 text-xs transition-colors"
                            >
                              <button
                                type="button"
                                onPointerDown={(e) => handleStartRuleDrag(e, idx)}
                                onClick={(e) => e.stopPropagation()}
                                title={m.rules.dragToReorderTooltip}
                                className="flex h-6 w-5 touch-none select-none items-center justify-center rounded opacity-45 transition hover:opacity-100 group-hover:opacity-80 cursor-grab active:cursor-grabbing"
                                style={{
                                  color: isDraggingThis
                                    ? "var(--accent)"
                                    : "var(--text-muted)",
                                }}
                              >
                                <GripVertical className="h-3.5 w-3.5" />
                              </button>

                              <span
                                className="text-right font-mono tabular-nums"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {idx + 1}
                              </span>

                              <div>
                                <span className="cl-pill-accent inline-flex w-[124px] items-center justify-center gap-1 py-0.5 font-mono text-[10px] font-medium">
                                  <Shield className="h-3 w-3 shrink-0" />
                                  <span className="truncate">{m.rules.builtinGroupBadge}</span>
                                </span>
                              </div>

                              <div className="flex min-w-0 items-center gap-2">
                                <span
                                  className="truncate font-medium"
                                  style={{ color: "var(--text-primary)" }}
                                >
                                  {m.rules.builtinGroupTitle}
                                </span>
                                <span
                                  className="shrink-0 font-mono text-[11px] tabular-nums"
                                  style={{ color: "var(--text-muted)" }}
                                >
                                  {fmt(m.rules.builtinGroupSummary, {
                                    enabled: enabledBuiltinCount,
                                    total: BUILTIN_RULE_ITEMS.length,
                                  })}
                                </span>
                              </div>

                              <div className="min-w-0">
                                <span
                                  className="cl-pill inline-flex max-w-full items-center gap-1 px-2.5 py-0.5 text-[11px] font-medium transition"
                                  style={{ color: "var(--text-secondary)" }}
                                >
                                  {builtinGroupExpanded ? (
                                    <ChevronDown className="h-3 w-3 shrink-0" />
                                  ) : (
                                    <ChevronRight className="h-3 w-3 shrink-0" />
                                  )}
                                  <span className="truncate">
                                    {builtinGroupExpanded
                                      ? m.rules.builtinGroupCollapse
                                      : m.rules.builtinGroupExpand}
                                  </span>
                                </span>
                              </div>

                              <div
                                className="flex items-center justify-end gap-0.5"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <button
                                  type="button"
                                  disabled={!canMoveUp}
                                  onClick={() => handleMoveRule(idx, -1)}
                                  className="rounded px-1 py-0.5 font-mono opacity-0 transition hover:opacity-100 disabled:pointer-events-none disabled:!opacity-20 group-hover:opacity-65"
                                  style={{ color: "var(--text-secondary)" }}
                                  title={m.common.moveUp}
                                >
                                  ↑
                                </button>
                                <button
                                  type="button"
                                  disabled={!canMoveDown}
                                  onClick={() => handleMoveRule(idx, 1)}
                                  className="rounded px-1 py-0.5 font-mono opacity-0 transition hover:opacity-100 disabled:pointer-events-none disabled:!opacity-20 group-hover:opacity-65"
                                  style={{ color: "var(--text-secondary)" }}
                                  title={m.common.moveDown}
                                >
                                  ↓
                                </button>
                              </div>
                            </div>

                            {/* Expanded Inline Built-in Rules Sheet */}
                            {builtinGroupExpanded && (
                              <div
                                className="border-t"
                                style={{
                                  borderColor: "var(--border-subtle)",
                                  backgroundColor: "var(--bg-card)",
                                }}
                              >
                                <div
                                  className="flex items-start gap-2.5 px-5 py-2.5 text-[11.5px] leading-relaxed"
                                  style={{
                                    backgroundColor: "var(--bg-subtle)",
                                    borderBottom: "1px solid var(--border-subtle)",
                                    color: "var(--text-secondary)",
                                  }}
                                >
                                  <Shield
                                    className="mt-0.5 h-3.5 w-3.5 shrink-0"
                                    style={{ color: "var(--accent)" }}
                                  />
                                  <div className="min-w-0 flex-1 space-y-0.5">
                                    <div className="flex flex-wrap items-center gap-x-1.5">
                                      <span
                                        className="font-medium"
                                        style={{ color: "var(--text-primary)" }}
                                      >
                                        {m.rules.builtinPriorityTitle}
                                      </span>
                                      <span>·</span>
                                      <span>
                                        {m.rules.builtinImmutablePrefix}{" "}
                                        <code className="font-mono text-[11px]">DIRECT</code>{" "}
                                        {m.rules.builtinOr}{" "}
                                        <code className="font-mono text-[11px]">REJECT</code>
                                      </span>
                                    </div>
                                    <div>
                                      {m.rules.builtinZeroDnsLeakPrefix}
                                      <code className="font-mono text-[11px]">no-resolve</code>
                                      {m.rules.builtinZeroDnsLeakSuffix}
                                    </div>
                                  </div>
                                </div>

                                <div className="divide-y">
                                  {BUILTIN_RULE_ITEMS.map((item) => {
                                    const enabled = effectiveBuiltinRules[item.key];
                                    const busy = busyAction === `builtin-${item.key}`;
                                    const copy = m.builtinRules[item.key];
                                    return (
                                      <div
                                        key={item.key}
                                        className="flex items-center justify-between gap-4 px-5 py-3 transition-colors"
                                        style={{ borderColor: "var(--border-subtle)" }}
                                      >
                                        <div className="min-w-0 flex-1">
                                          <div className="flex items-center gap-2">
                                            <span
                                              className="w-5 shrink-0 font-mono text-[11px] tabular-nums"
                                              style={{ color: "var(--text-muted)" }}
                                            >
                                              0{item.priority}
                                            </span>
                                            <span
                                              className="text-[13px] font-medium"
                                              style={{
                                                color: enabled
                                                  ? "var(--text-primary)"
                                                  : "var(--text-secondary)",
                                              }}
                                            >
                                              {copy.title}
                                            </span>
                                            <span
                                              className="truncate font-mono text-[11px]"
                                              style={{ color: "var(--text-muted)" }}
                                            >
                                              {item.expr}
                                            </span>
                                          </div>
                                          <div
                                            className="mt-0.5 truncate pl-7 text-xs"
                                            style={{ color: "var(--text-secondary)" }}
                                            title={copy.description}
                                          >
                                            {copy.description}
                                          </div>
                                        </div>

                                        <div className="flex shrink-0 items-center gap-3">
                                          <span
                                            className={`w-[58px] py-0.5 text-center font-mono text-[10.5px] font-medium ${
                                              item.target === "DIRECT"
                                                ? "cl-pill-ok"
                                                : "cl-pill-danger"
                                            }`}
                                            style={{ opacity: enabled ? 1 : 0.55 }}
                                          >
                                            {item.target}
                                          </span>

                                          <ClaudeSwitch
                                            checked={enabled}
                                            disabled={busy}
                                            onChange={() => handleToggleBuiltinRule(item.key)}
                                          />
                                        </div>
                                      </div>
                                    );
                                  })}
                                </div>

                                <div
                                  className="flex flex-wrap items-center justify-between gap-3 border-t px-5 py-2.5 text-[11.5px]"
                                  style={{
                                    backgroundColor: "var(--bg-subtle)",
                                    borderColor: "var(--border-subtle)",
                                    color: "var(--text-secondary)",
                                  }}
                                >
                                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                                    <span
                                      className="font-medium"
                                      style={{ color: "var(--text-primary)" }}
                                    >
                                      {status?.builtin_ruleset?.source_label
                                        ? localizeDaemonText(
                                            status.builtin_ruleset.source_label,
                                            locale
                                          )
                                        : m.rules.defaultRulesetSource}
                                    </span>
                                    {status?.builtin_ruleset && (
                                      <span
                                        className="font-mono text-[11px] tabular-nums"
                                        style={{ color: "var(--text-muted)" }}
                                      >
                                        {fmt(m.rules.rulesetStats, {
                                          cnDomains:
                                            status.builtin_ruleset.geosite_cn_count.toLocaleString(),
                                          cnIps:
                                            status.builtin_ruleset.geoip_cn_count.toLocaleString(),
                                          apple:
                                            status.builtin_ruleset.apple_cn_count.toLocaleString(),
                                          ads: status.builtin_ruleset.ads_count.toLocaleString(),
                                        })}
                                      </span>
                                    )}
                                    {status?.builtin_ruleset?.updated_at_ms && (
                                      <span
                                        className="font-mono text-[11px]"
                                        style={{ color: "var(--text-muted)" }}
                                      >
                                        · {formatTime24h(status.builtin_ruleset.updated_at_ms)}
                                      </span>
                                    )}
                                  </div>

                                  <button
                                    type="button"
                                    disabled={busyAction === "refresh-builtin-db"}
                                    onClick={handleRefreshBuiltinRulesets}
                                    className="cl-btn-secondary inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap px-2.5 py-1 text-[11px] disabled:opacity-50"
                                  >
                                    <RefreshCw
                                      className={`h-3 w-3 ${
                                        busyAction === "refresh-builtin-db" ? "animate-spin" : ""
                                      }`}
                                    />
                                    <span>
                                      {busyAction === "refresh-builtin-db"
                                        ? m.rules.updatingRuleset
                                        : m.rules.updateRuleset}
                                    </span>
                                  </button>
                                </div>
                              </div>
                            )}

                            {dropIndicatorBottom}
                          </div>
                        );
                      }

                      if (isEditing) {
                        return (
                          <div
                            key={`edit-${idx}`}
                            ref={(el) => {
                              if (el) ruleRowRefs.current.set(idx, el);
                              else ruleRowRefs.current.delete(idx);
                            }}
                            className="relative"
                            style={{ borderColor: "var(--border-subtle)" }}
                          >
                            {dropIndicatorTop}
                            <form
                              onSubmit={(e) => {
                                e.preventDefault();
                                handleSaveEditRule(idx);
                              }}
                              onKeyDown={(e) => {
                                if (e.key === "Escape") {
                                  e.preventDefault();
                                  handleCancelEditRule();
                                }
                              }}
                              className="grid grid-cols-[20px_28px_132px_minmax(0,1fr)_172px_92px] items-center gap-2.5 px-3.5 py-2.5 text-xs"
                              style={{ backgroundColor: "var(--bg-subtle)" }}
                            >
                              <span />
                              <span
                                className="text-right font-mono tabular-nums"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {idx + 1}
                              </span>

                              {editRuleIsFinal ? (
                                <span className="cl-pill inline-flex w-[124px] items-center justify-center py-1 font-mono text-[10px]">
                                  FINAL
                                </span>
                              ) : (
                                <select
                                  value={editRuleKind}
                                  onChange={(e) => setEditRuleKind(e.target.value)}
                                  className="cl-select w-full px-2 py-1 font-mono text-[10px]"
                                >
                                  <option value="DOMAIN-SUFFIX">DOMAIN-SUFFIX</option>
                                  <option value="DOMAIN">DOMAIN</option>
                                  <option value="DOMAIN-KEYWORD">DOMAIN-KEYWORD</option>
                                  <option value="IP-CIDR">IP-CIDR</option>
                                  <option value="IP-CIDR6">IP-CIDR6</option>
                                  <option value="PROCESS-NAME">PROCESS-NAME</option>
                                  <option value="PROCESS-PATH">PROCESS-PATH</option>
                                </select>
                              )}

                              {editRuleIsFinal ? (
                                <span
                                  className="truncate text-xs"
                                  style={{ color: "var(--text-secondary)" }}
                                >
                                  {m.rules.finalRuleEditDesc}
                                </span>
                              ) : (
                                <input
                                  autoFocus
                                  value={editRulePattern}
                                  onChange={(e) => setEditRulePattern(e.target.value)}
                                  placeholder={m.rules.patternInputPlaceholder}
                                  className="cl-input w-full px-2.5 py-1 font-mono text-xs"
                                />
                              )}

                              <select
                                autoFocus={editRuleIsFinal}
                                value={editRuleTarget}
                                onChange={(e) => setEditRuleTarget(e.target.value)}
                                className="cl-select w-full truncate px-2.5 py-1 font-mono text-xs font-medium"
                              >
                                {topLevelTargets.map((t) => (
                                  <option key={t} value={t}>
                                    {t}
                                  </option>
                                ))}
                              </select>

                              <div className="flex items-center justify-end gap-1">
                                <button
                                  type="submit"
                                  className="cl-btn-primary rounded-md p-1.5"
                                  title={m.rules.saveEnterTooltip}
                                >
                                  <Check className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  onClick={handleCancelEditRule}
                                  className="cl-btn-secondary rounded-md p-1.5"
                                  title={m.rules.cancelEscTooltip}
                                >
                                  <X className="h-3.5 w-3.5" />
                                </button>
                              </div>
                            </form>
                            {dropIndicatorBottom}
                          </div>
                        );
                      }

                      return (
                        <div
                          key={`${idx}-${rule}`}
                          ref={(el) => {
                            if (el) ruleRowRefs.current.set(idx, el);
                            else ruleRowRefs.current.delete(idx);
                          }}
                          onDoubleClick={() => handleStartEditRule(idx)}
                          className="group relative grid grid-cols-[20px_28px_132px_minmax(0,1fr)_172px_92px] items-center gap-2.5 px-3.5 py-2.5 text-xs transition-all"
                          style={{
                            borderColor: "var(--border-subtle)",
                            opacity: isDraggingThis ? 0.45 : 1,
                            backgroundColor: isDraggingThis
                              ? "var(--accent-soft)"
                              : "transparent",
                          }}
                        >
                          {dropIndicatorTop}

                          {parsed.isFinal ? (
                            <span />
                          ) : (
                            <button
                              type="button"
                              onPointerDown={(e) => handleStartRuleDrag(e, idx)}
                              title={m.rules.dragToReorderTooltip}
                              className="flex h-6 w-5 touch-none select-none items-center justify-center rounded opacity-35 transition hover:opacity-100 group-hover:opacity-80 cursor-grab active:cursor-grabbing"
                              style={{
                                color: isDraggingThis
                                  ? "var(--accent)"
                                  : "var(--text-muted)",
                              }}
                            >
                              <GripVertical className="h-3.5 w-3.5" />
                            </button>
                          )}

                          <span
                            className="text-right font-mono tabular-nums"
                            style={{ color: "var(--text-muted)" }}
                          >
                            {idx + 1}
                          </span>

                          <div>
                            <span className="cl-pill inline-flex w-[124px] items-center justify-center py-0.5 font-mono text-[10px]">
                              {parsed.kind}
                            </span>
                          </div>

                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={`truncate ${
                                parsed.isFinal ? "font-sans" : "font-mono"
                              }`}
                              style={{
                                color: parsed.isFinal
                                  ? "var(--text-secondary)"
                                  : "var(--text-primary)",
                              }}
                            >
                              {parsed.isFinal
                                ? m.rules.finalRuleLabel
                                : parsed.pattern}
                            </span>
                            {parsed.noResolve && (
                              <span
                                className="cl-pill shrink-0 px-1.5 py-0.5 font-mono text-[10px]"
                                style={{ color: "var(--text-muted)" }}
                              >
                                no-resolve
                              </span>
                            )}
                          </div>

                          <div className="min-w-0">
                            <button
                              type="button"
                              onClick={() => handleStartEditRule(idx)}
                              title={m.rules.clickToEditTooltip}
                              className={`inline-flex max-w-full items-center truncate px-2.5 py-0.5 font-mono text-[11px] font-medium transition hover:opacity-80 ${
                                parsed.target === "DIRECT"
                                  ? "cl-pill-ok"
                                  : parsed.target === "REJECT"
                                  ? "cl-pill-danger"
                                  : "cl-pill-accent"
                              }`}
                            >
                              <span className="truncate">{parsed.target}</span>
                            </button>
                          </div>

                          <div className="flex items-center justify-end gap-0.5">
                            <button
                              type="button"
                              onClick={() => handleStartEditRule(idx)}
                              className={`rounded p-1 transition hover:opacity-100 ${
                                parsed.isFinal
                                  ? "opacity-65"
                                  : "opacity-0 group-hover:opacity-65"
                              }`}
                              style={{ color: "var(--text-secondary)" }}
                              title={
                                parsed.isFinal
                                  ? m.rules.editFinalTooltip
                                  : m.rules.editRuleTooltip
                              }
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </button>

                            {!parsed.isFinal && (
                              <>
                                <button
                                  type="button"
                                  disabled={!canMoveUp}
                                  onClick={() => handleMoveRule(idx, -1)}
                                  className="rounded px-1 py-0.5 font-mono opacity-0 transition hover:opacity-100 disabled:pointer-events-none disabled:!opacity-20 group-hover:opacity-65"
                                  style={{ color: "var(--text-secondary)" }}
                                  title={m.common.moveUp}
                                >
                                  ↑
                                </button>
                                <button
                                  type="button"
                                  disabled={!canMoveDown}
                                  onClick={() => handleMoveRule(idx, 1)}
                                  className="rounded px-1 py-0.5 font-mono opacity-0 transition hover:opacity-100 disabled:pointer-events-none disabled:!opacity-20 group-hover:opacity-65"
                                  style={{ color: "var(--text-secondary)" }}
                                  title={m.common.moveDown}
                                >
                                  ↓
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleDeleteRule(idx)}
                                  className="rounded p-1 opacity-0 transition hover:!opacity-100 group-hover:opacity-65"
                                  style={{ color: "var(--danger-text)" }}
                                  title={m.common.delete}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              </>
                            )}
                          </div>

                          {dropIndicatorBottom}
                        </div>
                      );
                    });
                  })()}
                </div>
              </div>

              {(() => {
                const finalRule = config?.rules
                  .map(parseTopRule)
                  .find((r) => r.isFinal);
                if (
                  !finalRule ||
                  finalRule.target === "DIRECT" ||
                  finalRule.target === "REJECT"
                ) {
                  return null;
                }
                return (
                  <p
                    className="px-1 text-[11px] leading-relaxed"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {fmt(m.rules.finalProtectionBanner, { target: finalRule.target })}
                  </p>
                );
              })()}
            </div>
          )}

          {/* ==============================================================
              VIEW 4: ACTIVITY (Claude Editorial Connection Stream + Status Filter)
             ============================================================== */}
          {tab === "activity" && (() => {
            const nowMs = Date.now();
            return (
              <div className="mx-auto flex h-full w-full max-w-4xl flex-col space-y-3.5 pt-2">
                <header className="flex flex-wrap items-end justify-between gap-3">
                  <div>
                    <h2 className="cl-heading text-2xl font-medium">{m.activity.title}</h2>
                    <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                      {m.activity.subtitle}
                    </p>
                  </div>

                  {totalLiveConnCount > 0 && (
                    <button
                      type="button"
                      disabled={closingAllConns}
                      onClick={handleCloseAllConnections}
                      className="cl-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs transition hover:border-[var(--danger-text)] hover:text-[var(--danger-text)] disabled:opacity-50"
                      title={m.activity.disconnectAllTooltip}
                    >
                      <Unplug className="h-3.5 w-3.5" />
                      <span>
                        {closingAllConns
                          ? m.activity.disconnectingAll
                          : m.activity.disconnectAll}
                      </span>
                      <span
                        className="font-mono text-[11px] tabular-nums opacity-70"
                      >
                        {totalLiveConnCount}
                      </span>
                    </button>
                  )}
                </header>

                {/* Unified Editorial Filter Bar: Claude Segmented Status Filter + Process Picker + Search */}
                <div className="flex flex-wrap items-center justify-between gap-2.5">
                  <div className="cl-segmented inline-flex text-xs">
                    {(
                      [
                        { id: "all", label: m.activity.filterAll, count: connCounts.all },
                        { id: "active", label: m.activity.filterActive, count: connCounts.active },
                        { id: "closed", label: m.activity.filterClosed, count: connCounts.closed },
                        {
                          id: "rejected",
                          label: m.activity.filterRejected,
                          count: connCounts.rejected,
                        },
                        { id: "failed", label: m.activity.filterFailed, count: connCounts.failed },
                      ] as const
                    ).map((opt) => {
                      const isSelected = connStatusFilter === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          data-active={isSelected}
                          onClick={() => setConnStatusFilter(opt.id)}
                          className="cl-segmented-item inline-flex items-center gap-1.5 px-3 py-1 font-medium"
                        >
                          {opt.id === "active" && opt.count > 0 && (
                            <span
                              className="h-1.5 w-1.5 rounded-full animate-pulse"
                              style={{ backgroundColor: "var(--ok-text)" }}
                            />
                          )}
                          <span>{opt.label}</span>
                          {(opt.id === "active" || opt.count > 0) && (
                            <span
                              className="font-mono text-[10.5px] tabular-nums"
                              style={{
                                color:
                                  opt.id === "active" && opt.count > 0
                                    ? "var(--ok-text)"
                                    : opt.id === "rejected" && opt.count > 0
                                    ? "#b45309"
                                    : opt.id === "failed" && opt.count > 0
                                    ? "var(--danger-text)"
                                    : "var(--text-muted)",
                              }}
                            >
                              {opt.count}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {/* Claude Editorial Process Picker Popover */}
                    <div className="relative" ref={processMenuRef}>
                      <div
                        className="inline-flex items-center rounded-[10px] text-xs transition"
                        style={
                          selectedProcessSummary
                            ? {
                                backgroundColor: "var(--accent-soft)",
                                border: "1px solid color-mix(in srgb, var(--accent-text) 24%, transparent)",
                                color: "var(--accent-text)",
                              }
                            : {
                                backgroundColor: "var(--bg-card)",
                                border: "1px solid var(--border-strong)",
                                color: "var(--text-primary)",
                              }
                        }
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setProcessMenuOpen((prev) => !prev);
                            setProcessMenuQuery("");
                          }}
                          className="inline-flex items-center gap-1.5 py-1.5 pl-2.5 pr-2 font-medium"
                          title={m.activity.processFilterTooltip}
                        >
                          {selectedProcessSummary ? (
                            <ProcessIcon
                              processPath={selectedProcessSummary.samplePath}
                              processName={
                                selectedProcessSummary.key === UNKNOWN_PROCESS_KEY
                                  ? null
                                  : selectedProcessSummary.label
                              }
                              size={16}
                            />
                          ) : (
                            <Cpu
                              className="h-3.5 w-3.5 shrink-0"
                              style={{ color: "var(--text-muted)" }}
                            />
                          )}
                          <span className="max-w-[132px] truncate">
                            {selectedProcessSummary
                              ? selectedProcessSummary.label
                              : m.activity.allProcesses}
                          </span>
                          {!selectedProcessSummary && processSummaries.length > 0 && (
                            <span
                              className="font-mono text-[10.5px] tabular-nums"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {processSummaries.length}
                            </span>
                          )}
                          <ChevronDown
                            className={`h-3.5 w-3.5 shrink-0 opacity-60 transition-transform ${
                              processMenuOpen ? "rotate-180" : ""
                            }`}
                          />
                        </button>

                        {selectedProcessSummary && (
                          <button
                            type="button"
                            onClick={() => {
                              setConnProcessFilter("all");
                              setProcessMenuOpen(false);
                            }}
                            className="mr-1 inline-flex h-5 w-5 items-center justify-center rounded-md opacity-70 transition hover:opacity-100"
                            title={m.activity.clearProcessFilterTooltip}
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </div>

                      {processMenuOpen && (() => {
                        const pq = processMenuQuery.trim().toLowerCase();
                        const visibleProcesses = pq
                          ? processSummaries.filter(
                              (p) =>
                                p.label.toLowerCase().includes(pq) ||
                                (p.samplePath ?? "").toLowerCase().includes(pq)
                            )
                          : processSummaries;
                        return (
                          <div
                            className="cl-card absolute right-0 z-30 mt-1.5 w-80 overflow-hidden"
                            style={{
                              boxShadow: "0 12px 32px rgba(0, 0, 0, 0.14)",
                            }}
                          >
                            {processSummaries.length > 5 && (
                              <div
                                className="p-2"
                                style={{ borderBottom: "1px solid var(--border-subtle)" }}
                              >
                                <div className="relative">
                                  <Search
                                    className="pointer-events-none absolute left-2.5 top-2 h-3 w-3"
                                    style={{ color: "var(--text-muted)" }}
                                  />
                                  <input
                                    autoFocus
                                    value={processMenuQuery}
                                    onChange={(e) => setProcessMenuQuery(e.target.value)}
                                    placeholder={m.activity.searchProcessPlaceholder}
                                    className="cl-input w-full py-1 pl-7 pr-2.5 text-[11.5px]"
                                  />
                                </div>
                              </div>
                            )}

                            <div className="max-h-72 overflow-y-auto divide-y">
                              {!pq && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setConnProcessFilter("all");
                                    setProcessMenuOpen(false);
                                  }}
                                  className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-xs transition-colors hover:bg-[var(--bg-subtle)]"
                                  style={{
                                    borderColor: "var(--border-subtle)",
                                    backgroundColor:
                                      connProcessFilter === "all" ? "var(--bg-subtle)" : undefined,
                                  }}
                                >
                                  <div className="flex min-w-0 items-center gap-2">
                                    <Check
                                      className="h-3.5 w-3.5 shrink-0"
                                      style={{
                                        color: "var(--accent-text)",
                                        opacity: connProcessFilter === "all" ? 1 : 0,
                                      }}
                                    />
                                    <div className="min-w-0">
                                      <div className="font-medium">{m.activity.allProcesses}</div>
                                      <div
                                        className="font-mono text-[10.5px] tabular-nums"
                                        style={{ color: "var(--text-muted)" }}
                                      >
                                        {fmt(m.activity.processSummaryStats, {
                                          processes: processSummaries.length,
                                          connections: connections.length,
                                        })}
                                      </div>
                                    </div>
                                  </div>
                                  <div
                                    className="shrink-0 text-right font-mono text-[10.5px] tabular-nums"
                                    style={{ color: "var(--text-secondary)" }}
                                  >
                                    {formatBytes(totalTrafficSummary.totalBytes)}
                                  </div>
                                </button>
                              )}

                              {visibleProcesses.map((p) => {
                                const isSel = connProcessFilter === p.key;
                                const hasLiveRate = p.upBps + p.downBps >= 1;
                                return (
                                  <button
                                    key={p.key}
                                    type="button"
                                    onClick={() => {
                                      setConnProcessFilter(p.key);
                                      setProcessMenuOpen(false);
                                    }}
                                    className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-xs transition-colors hover:bg-[var(--bg-subtle)]"
                                    style={{
                                      borderColor: "var(--border-subtle)",
                                      backgroundColor: isSel ? "var(--bg-subtle)" : undefined,
                                    }}
                                    title={p.samplePath ?? p.label}
                                  >
                                    <div className="flex min-w-0 items-center gap-2">
                                      <ProcessIcon
                                        processPath={p.samplePath}
                                        processName={
                                          p.key === UNKNOWN_PROCESS_KEY ? null : p.label
                                        }
                                        size={20}
                                      />
                                      <div className="min-w-0">
                                        <div className="flex items-center gap-1.5">
                                          <span
                                            className="truncate font-medium"
                                            style={{
                                              color: isSel
                                                ? "var(--accent-text)"
                                                : "var(--text-primary)",
                                            }}
                                          >
                                            {p.label}
                                          </span>
                                          {p.activeCount > 0 && (
                                            <span
                                              className="h-1.5 w-1.5 shrink-0 rounded-full animate-pulse"
                                              style={{ backgroundColor: "var(--ok-text)" }}
                                            />
                                          )}
                                        </div>
                                        <div
                                          className="mt-0.5 font-mono text-[10.5px] tabular-nums"
                                          style={{ color: "var(--text-muted)" }}
                                        >
                                          {p.activeCount > 0
                                            ? fmt(m.activity.processActiveTotal, {
                                                active: p.activeCount,
                                                total: p.totalCount,
                                              })
                                            : fmt(m.activity.processTotalOnly, {
                                                total: p.totalCount,
                                              })}
                                        </div>
                                      </div>
                                    </div>

                                    <div className="shrink-0 text-right font-mono tabular-nums">
                                      <div
                                        className="text-[10.5px]"
                                        style={{ color: "var(--text-secondary)" }}
                                      >
                                        ↑ {formatBytes(p.uploadBytes)} · ↓ {formatBytes(p.downloadBytes)}
                                      </div>
                                      {hasLiveRate && (
                                        <div
                                          className="mt-0.5 text-[10px]"
                                          style={{ color: "var(--ok-text)" }}
                                        >
                                          {formatRate(p.upBps)} / {formatRate(p.downBps)}
                                        </div>
                                      )}
                                    </div>
                                  </button>
                                );
                              })}

                              {visibleProcesses.length === 0 && (
                                <div
                                  className="px-3 py-6 text-center text-[11.5px]"
                                  style={{ color: "var(--text-muted)" }}
                                >
                                  {m.activity.noMatchingProcess}
                                </div>
                              )}
                            </div>
                          </div>
                        );
                      })()}
                    </div>

                    <div className="relative">
                      <Search
                        className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5"
                        style={{ color: "var(--text-muted)" }}
                      />
                      <input
                        value={connFilter}
                        onChange={(e) => setConnFilter(e.target.value)}
                        placeholder={m.activity.searchConnPlaceholder}
                        className="cl-input w-52 py-1.5 pl-8 pr-7 text-xs"
                      />
                      {connFilter && (
                        <button
                          type="button"
                          onClick={() => setConnFilter("")}
                          className="absolute right-2 top-1.5 inline-flex h-4 w-4 items-center justify-center rounded opacity-55 transition hover:opacity-100"
                          style={{ color: "var(--text-secondary)" }}
                          title={m.activity.clearSearchTooltip}
                        >
                          <X className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                <div className="cl-card flex min-h-0 flex-1 flex-col overflow-hidden">
                  {/* Quiet Focused Process Real-Time Traffic Strip (only shown when a process is selected) */}
                  {selectedProcessSummary && (
                    <div
                      className="flex shrink-0 flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs"
                      style={{
                        backgroundColor: "var(--bg-card)",
                        borderBottom: "1px solid var(--border-subtle)",
                      }}
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <ProcessIcon
                          processPath={selectedProcessSummary.samplePath}
                          processName={
                            selectedProcessSummary.key === UNKNOWN_PROCESS_KEY
                              ? null
                              : selectedProcessSummary.label
                          }
                          size={24}
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="truncate text-[13px] font-medium">
                              {selectedProcessSummary.label}
                            </span>
                            <span
                              className="cl-pill px-1.5 py-0.5 font-mono text-[10.5px] tabular-nums"
                              style={{
                                color:
                                  selectedProcessSummary.activeCount > 0
                                    ? "var(--ok-text)"
                                    : "var(--text-secondary)",
                              }}
                            >
                              {fmt(m.activity.focusActiveTotal, {
                                active: selectedProcessSummary.activeCount,
                                total: selectedProcessSummary.totalCount,
                              })}
                            </span>
                          </div>
                          {selectedProcessSummary.samplePath && (
                            <div
                              className="mt-0.5 truncate font-mono text-[10.5px]"
                              style={{ color: "var(--text-muted)" }}
                              title={selectedProcessSummary.samplePath}
                            >
                              {formatCompactProcessPath(selectedProcessSummary.samplePath)}
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-4">
                        <div className="text-right font-mono tabular-nums">
                          <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                            {m.activity.liveRate}
                          </div>
                          <div
                            className="mt-0.5 text-[11.5px] font-medium"
                            style={{
                              color:
                                selectedProcessSummary.upBps + selectedProcessSummary.downBps >= 1
                                  ? "var(--ok-text)"
                                  : "var(--text-secondary)",
                            }}
                          >
                            ↑ {formatRate(selectedProcessSummary.upBps)} · ↓{" "}
                            {formatRate(selectedProcessSummary.downBps)}
                          </div>
                        </div>

                        <div className="text-right font-mono tabular-nums">
                          <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                            {m.activity.processTrafficInList}
                          </div>
                          <div
                            className="mt-0.5 text-[11.5px] font-medium"
                            style={{ color: "var(--text-primary)" }}
                          >
                            ↑ {formatBytes(selectedProcessSummary.uploadBytes)} · ↓{" "}
                            {formatBytes(selectedProcessSummary.downloadBytes)}
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5">
                          {selectedProcessSummary.activeCount > 0 && (
                            <button
                              type="button"
                              disabled={closingProcessConns}
                              onClick={() =>
                                handleCloseProcessConnections(
                                  selectedProcessSummary.key,
                                  selectedProcessSummary.label
                                )
                              }
                              className="cl-btn-secondary inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium transition hover:border-[var(--danger-text)] hover:text-[var(--danger-text)] disabled:opacity-50"
                              title={m.activity.disconnectProcessTooltip}
                            >
                              <Unplug className="h-3 w-3 shrink-0" />
                              <span>
                                {closingProcessConns
                                  ? m.activity.disconnecting
                                  : fmt(m.activity.disconnectCount, {
                                      count: selectedProcessSummary.activeCount,
                                    })}
                              </span>
                            </button>
                          )}

                          <button
                            type="button"
                            onClick={() => setConnProcessFilter("all")}
                            className="cl-btn-ghost inline-flex h-6 w-6 items-center justify-center"
                            title={m.activity.exitProcessFilterTooltip}
                          >
                            <X className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Sticky Proportional Grid Header */}
                  <div
                    className="grid shrink-0 grid-cols-[104px_minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,1.15fr)_148px] items-center gap-3 px-4 py-2.5 text-[11px] font-medium"
                    style={{
                      backgroundColor: "var(--bg-subtle)",
                      color: "var(--text-secondary)",
                      borderBottom: "1px solid var(--border-subtle)",
                    }}
                  >
                    <span>{m.activity.colStatusTime}</span>
                    <span>{m.activity.colTarget}</span>
                    <span>{m.activity.colProcess}</span>
                    <span>{m.activity.colOutboundRule}</span>
                    <span className="text-right">{m.activity.colTraffic}</span>
                  </div>

                  {/* Scrollable Stream Rows */}
                  <div className="flex-1 divide-y overflow-y-auto">
                    {filteredConnections.map((c) => {
                      const activeRow = selectedConn?.id === c.id;
                      const dest = splitDestinationHostPort(c.destination);
                      const live = isConnectionLive(c.status);
                      const statusMeta = getConnectionStatusMeta(c.status, locale);
                      const displayError = localizeDaemonText(c.error_message, locale);
                      const outboundChain = parseOutboundChainDisplay(c.outbound, locale);
                      const durationText =
                        live || (c.closed_at_ms != null && c.closed_at_ms - c.timestamp_ms >= 1000)
                          ? formatConnDuration(c.timestamp_ms, c.closed_at_ms, nowMs)
                          : null;

                      return (
                        <div
                          key={c.id}
                          onClick={() => setSelectedConn(c)}
                          className="group grid cursor-pointer grid-cols-[104px_minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,1.15fr)_148px] items-center gap-3 px-4 py-2.5 text-xs transition-colors"
                          style={{
                            borderColor: "var(--border-subtle)",
                            backgroundColor: activeRow ? "var(--bg-subtle)" : undefined,
                          }}
                          onMouseEnter={(e) => {
                            if (!activeRow) {
                              e.currentTarget.style.backgroundColor = "var(--bg-subtle)";
                            }
                          }}
                          onMouseLeave={(e) => {
                            if (!activeRow) {
                              e.currentTarget.style.backgroundColor = "transparent";
                            }
                          }}
                        >
                          {/* Col 1: Semantic Status Dot + Label & Crisp 24h Time / Live Duration */}
                          <div
                            className="min-w-0"
                            title={displayError ? `${statusMeta.label}: ${displayError}` : statusMeta.label}
                          >
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                  statusMeta.pulse ? "animate-pulse" : ""
                                }`}
                                style={{
                                  backgroundColor: statusMeta.dotColor,
                                  opacity: c.status === "closed" ? 0.45 : 1,
                                }}
                              />
                              <span
                                className="truncate text-[11px] font-medium"
                                style={{ color: statusMeta.textColor }}
                              >
                                {statusMeta.label}
                              </span>
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono text-[10.5px] tabular-nums"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {formatTime24h(c.timestamp_ms)}
                              {durationText ? ` · ${durationText}` : ""}
                            </div>
                          </div>

                          {/* Col 2: Hero Destination (Domain/IP + Port + Resolved IP / Error Summary) */}
                          <div
                            className="min-w-0"
                            title={
                              displayError
                                ? `${c.destination}\n${displayError}`
                                : c.destination
                            }
                          >
                            <div className="truncate font-mono text-[12px] font-medium">
                              <span>{dest.host}</span>
                              {dest.port && (
                                <span style={{ color: "var(--text-muted)" }}>
                                  :{dest.port}
                                </span>
                              )}
                            </div>
                            {c.resolved_ip ? (
                              <div
                                className="mt-0.5 truncate font-mono text-[10.5px] tabular-nums"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {c.resolved_ip}
                              </div>
                            ) : c.status === "error" && displayError ? (
                              <div
                                className="mt-0.5 truncate text-[10.5px]"
                                style={{ color: "var(--danger-text)", opacity: 0.85 }}
                              >
                                {displayError}
                              </div>
                            ) : null}
                          </div>

                          {/* Col 3: Initiator Process Icon + Name (click to filter) + Compact Path */}
                          <div
                            className="flex min-w-0 items-center gap-2"
                            title={c.process_path ?? c.source}
                          >
                            <ProcessIcon
                              processPath={c.process_path}
                              processName={c.process_name}
                              size={22}
                            />
                            <div className="min-w-0 flex-1">
                              {c.process_name ? (
                                <>
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      const pKey = getConnProcessKey(c);
                                      setConnProcessFilter((prev) => (prev === pKey ? "all" : pKey));
                                    }}
                                    className="block max-w-full truncate text-left font-medium transition-colors hover:text-[var(--accent-text)] hover:underline"
                                    style={{
                                      color:
                                        connProcessFilter === getConnProcessKey(c)
                                          ? "var(--accent-text)"
                                          : undefined,
                                    }}
                                    title={
                                      connProcessFilter === getConnProcessKey(c)
                                        ? fmt(m.activity.clickToClearProcess, {
                                            name: c.process_name,
                                          })
                                        : fmt(m.activity.clickToFilterProcess, {
                                            name: c.process_name,
                                          })
                                    }
                                  >
                                    {c.process_name}
                                  </button>
                                  {c.process_path && (
                                    <div
                                      className="mt-0.5 truncate font-mono text-[10.5px]"
                                      style={{ color: "var(--text-muted)" }}
                                    >
                                      {formatCompactProcessPath(c.process_path)}
                                    </div>
                                  )}
                                </>
                              ) : (
                                <span
                                  className="block truncate font-mono text-[11px]"
                                  style={{ color: "var(--text-muted)" }}
                                >
                                  {c.source}
                                </span>
                              )}
                            </div>
                          </div>

                          {/* Col 4: Semantic Outbound Pill (Final Exit First) + Compact Relay Tag + Rule */}
                          <div
                            className="min-w-0"
                            title={`${outboundChain.full}\n${c.matched_rule}`}
                          >
                            <div className="flex min-w-0 items-center gap-1.5">
                              <span
                                className={`inline-block truncate whitespace-nowrap px-2 py-0.5 font-mono text-[11px] font-medium ${
                                  outboundChain.via ? "max-w-[70%] shrink-0" : "max-w-full"
                                } ${
                                  c.status === "rejected" || c.outbound.includes("REJECT")
                                    ? "cl-pill-danger"
                                    : c.outbound === "DIRECT"
                                    ? "cl-pill-ok"
                                    : outboundChain.isRelayFallback
                                    ? "cl-pill"
                                    : "cl-pill-accent"
                                }`}
                                style={
                                  outboundChain.isRelayFallback
                                    ? {
                                        color: "#b45309",
                                        backgroundColor: "rgba(217, 119, 6, 0.12)",
                                        borderColor: "rgba(217, 119, 6, 0.28)",
                                      }
                                    : undefined
                                }
                              >
                                {outboundChain.exit}
                              </span>
                              {outboundChain.via && (
                                <span
                                  className="min-w-0 truncate font-mono text-[10.5px]"
                                  style={{
                                    color: outboundChain.isRelayFallback
                                      ? "#b45309"
                                      : "var(--text-muted)",
                                  }}
                                >
                                  {fmt(m.activity.viaRelay, { via: outboundChain.via })}
                                </span>
                              )}
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono text-[10.5px]"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {formatMatchedRuleShort(c.matched_rule, locale)}
                            </div>
                          </div>

                          {/* Col 5: Resting Live Traffic -> Smooth Hover Single-Line Controls */}
                          <div className="flex items-center justify-end whitespace-nowrap">
                            <div
                              className={`items-center gap-1 font-mono text-[11px] tabular-nums ${
                                activeRow ? "hidden" : "flex group-hover:hidden"
                              }`}
                              style={{
                                color: live ? "var(--text-primary)" : "var(--text-secondary)",
                              }}
                            >
                              <span>
                                {formatBytes(c.upload_bytes)} / {formatBytes(c.download_bytes)}
                              </span>
                              <ChevronRight
                                className="h-3.5 w-3.5 shrink-0 opacity-45"
                                style={{ color: "var(--text-muted)" }}
                              />
                            </div>

                            <div
                              className={`items-center gap-1.5 ${
                                activeRow ? "inline-flex" : "hidden group-hover:inline-flex"
                              }`}
                            >
                              {live && (
                                <button
                                  type="button"
                                  disabled={closingConnId === c.id}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleCloseConnection(c);
                                  }}
                                  className="cl-btn-secondary inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-1 text-[11px] font-medium transition hover:border-[var(--danger-text)] hover:text-[var(--danger-text)] disabled:opacity-50"
                                  title={m.activity.disconnectConnTooltip}
                                >
                                  <Unplug className="h-3 w-3 shrink-0" />
                                  <span>
                                    {closingConnId === c.id
                                      ? m.activity.disconnectingShort
                                      : m.activity.disconnectShort}
                                  </span>
                                </button>
                              )}

                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedConn(c);
                                }}
                                className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                                  activeRow ? "cl-pill-accent" : "cl-btn-secondary"
                                }`}
                              >
                                <Plus className="h-3 w-3 shrink-0" />
                                <span>{live ? m.activity.ruleShort : m.activity.makeRule}</span>
                              </button>
                            </div>
                          </div>
                        </div>
                      );
                    })}

                    {filteredConnections.length === 0 && (
                      <div
                        className="flex flex-col items-center justify-center gap-2 py-16 text-center text-xs"
                        style={{ color: "var(--text-muted)" }}
                      >
                        <span>
                          {connFilter.trim()
                            ? m.activity.emptyFiltered
                            : selectedProcessSummary
                            ? connStatusFilter === "active"
                              ? fmt(m.activity.emptyProcessActive, {
                                  name: selectedProcessSummary.label,
                                })
                              : connStatusFilter === "rejected"
                              ? fmt(m.activity.emptyProcessRejected, {
                                  name: selectedProcessSummary.label,
                                })
                              : connStatusFilter === "failed"
                              ? fmt(m.activity.emptyProcessFailed, {
                                  name: selectedProcessSummary.label,
                                })
                              : fmt(m.activity.emptyProcessAll, {
                                  name: selectedProcessSummary.label,
                                })
                            : connStatusFilter === "active"
                            ? m.activity.emptyActive
                            : connStatusFilter === "rejected"
                            ? m.activity.emptyRejected
                            : connStatusFilter === "failed"
                            ? m.activity.emptyFailed
                            : m.activity.emptyAll}
                        </span>
                        {(connStatusFilter !== "all" ||
                          connProcessFilter !== "all" ||
                          connFilter.trim()) && (
                          <button
                            type="button"
                            onClick={() => {
                              setConnStatusFilter("all");
                              setConnProcessFilter("all");
                              setConnFilter("");
                            }}
                            className="cl-btn-ghost px-2.5 py-1 text-[11px]"
                            style={{ color: "var(--accent-text)" }}
                          >
                            {m.activity.viewAllConnections}
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })()}
        </main>
      </div>

      {/* ================================================================
          CONTEXTUAL SLIDE-OVER: CONNECTION INSPECTOR & QUICK RULE DRAWER
         ================================================================ */}
      {selectedConn && (() => {
        const liveSelected = connections.find((x) => x.id === selectedConn.id) ?? selectedConn;
        return (
          <ConnectionRuleDrawer
            conn={liveSelected}
            topLevelTargets={topLevelTargets}
            subscriptions={subscriptions}
            nodeTelemetry={status?.node_telemetry}
            latencyMode={latencyMode}
            disconnecting={closingConnId === liveSelected.id}
            onDisconnect={() => handleCloseConnection(liveSelected)}
            onFilterProcess={(procKey) => {
              setConnProcessFilter(procKey);
              setSelectedConn(null);
            }}
            onClose={() => setSelectedConn(null)}
            onCopy={(text, label) => {
              navigator.clipboard?.writeText(text).catch(() => {});
              notify("ok", fmt(m.common.copiedLabel, { label }));
            }}
            onSaveRule={async (kind, pattern, target, stage2) => {
              await handleUpsertPriorityRuleFromConn(kind, pattern, target, stage2);
              setSelectedConn(null);
            }}
            onError={(errMsg) => notify("err", errMsg)}
          />
        );
      })()}

      {/* ================================================================
          CONTEXTUAL SLIDE-OVER: EVENT HISTORY & REMEDIATION DRAWER
         ================================================================ */}
      {showEventsDrawer && (
        <div
          className="fixed inset-0 z-40 flex justify-end bg-black/30 backdrop-blur-[1px]"
          onClick={() => setShowEventsDrawer(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="flex h-full w-full max-w-md flex-col p-6 shadow-2xl"
            style={{
              backgroundColor: "var(--bg-app)",
              borderLeft: "1px solid var(--border-subtle)",
            }}
          >
            <div className="mb-5 flex items-center justify-between">
              <div>
                <h3 className="cl-heading text-lg font-medium">{m.events.title}</h3>
                <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  {m.events.subtitle}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {events.some((e) => e.resolved) && (
                  <button
                    onClick={async () => setEvents(await api.clearResolvedEvents())}
                    className="cl-btn-secondary px-2.5 py-1 text-[11px]"
                  >
                    {m.events.clearResolved}
                  </button>
                )}
                <button
                  onClick={() => setShowEventsDrawer(false)}
                  className="rounded-lg p-1 opacity-60 hover:opacity-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="flex-1 space-y-3 overflow-y-auto">
              {events.length === 0 ? (
                <div className="cl-card py-14 text-center text-xs">
                  <Check
                    className="mx-auto mb-2 h-5 w-5"
                    style={{ color: "var(--ok-text)" }}
                  />
                  <div className="font-medium">{m.events.allClearTitle}</div>
                  <div className="mt-1" style={{ color: "var(--text-muted)" }}>
                    {m.events.allClearDesc}
                  </div>
                </div>
              ) : (
                events.map((evt) => {
                  const sub = subscriptions.find((s) => s.id === evt.subscription_id);
                  const evtGroups = sub
                    ? groupSubNodesByRegion(sub, status?.node_telemetry, latencyMode, locale)
                    : [];
                  const defaultFallbackNode =
                    evtGroups
                      .flatMap((g) => g.nodes)
                      .find((x) => x.node.name !== evt.failed_node)?.node.name ?? "AUTO";
                  const curSelect = rebindChoices[evt.id] ?? defaultFallbackNode;
                  return (
                    <div
                      key={evt.id}
                      className="cl-card p-3.5 text-xs"
                      style={{ opacity: evt.resolved ? 0.72 : 1 }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-semibold">
                          {evt.subscription_name} ·{" "}
                          <code className="font-mono">{evt.rule_expr}</code>
                        </span>
                        <span
                          className="shrink-0 font-mono text-[10px]"
                          style={{ color: "var(--text-muted)" }}
                        >
                          {formatTime24h(evt.updated_at_ms)}
                        </span>
                      </div>
                      <p
                        className="mt-1.5 leading-relaxed"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {evt.message}
                      </p>

                      {!evt.resolved && evt.kind === "relay-fallback-direct" && (
                        <div
                          className="mt-3 flex items-center justify-between gap-2 pt-2.5"
                          style={{ borderTop: "1px solid var(--border-subtle)" }}
                        >
                          <span
                            className="font-mono text-[10.5px]"
                            style={{ color: "#b45309" }}
                          >
                            {fmt(m.overview.fallbackHits, { count: evt.blocked_hits })}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              disabled={busyAction === `evt-${evt.id}`}
                              onClick={() => handleRetryRelayEvent(evt)}
                              className="cl-btn-primary px-2.5 py-1 text-[11px]"
                            >
                              {busyAction === `evt-${evt.id}`
                                ? m.common.probing
                                : m.events.retryRelay}
                            </button>
                            <button
                              onClick={() => handleDismissEvent(evt.id)}
                              className="cl-btn-secondary px-2.5 py-1 text-[11px]"
                            >
                              {m.overview.acknowledge}
                            </button>
                          </div>
                        </div>
                      )}

                      {!evt.resolved && evt.kind !== "relay-fallback-direct" && sub && (
                        <div
                          className="mt-3 space-y-2 pt-2.5"
                          style={{ borderTop: "1px solid var(--border-subtle)" }}
                        >
                          <button
                            onClick={() => handleEventSameRegion(evt)}
                            className="cl-btn-primary w-full py-1.5"
                          >
                            {m.events.enableSameCountryFailover}
                          </button>
                          <div className="flex gap-1.5">
                            <select
                              value={curSelect}
                              onChange={(e) =>
                                setRebindChoices((p) => ({
                                  ...p,
                                  [evt.id]: e.target.value,
                                }))
                              }
                              className="cl-select min-w-0 flex-1 px-2.5 py-1.5"
                            >
                              <option value="AUTO">{m.overview.autoFastestOption}</option>
                              {evtGroups.map((rg) => (
                                <optgroup
                                  key={rg.code}
                                  label={`${rg.label} (${rg.nodes.length})`}
                                >
                                  {rg.nodes
                                    .filter((it) => it.node.name !== evt.failed_node)
                                    .map((it) => (
                                      <option key={it.node.name} value={it.node.name}>
                                        {it.node.name}
                                        {it.latencyMs != null
                                          ? ` (${it.latencyMs}ms)`
                                          : ""}
                                      </option>
                                    ))}
                                </optgroup>
                              ))}
                            </select>
                            <button
                              onClick={() => handleEventRebind(evt)}
                              className="cl-btn-secondary shrink-0 px-3 py-1.5"
                            >
                              {m.events.rebindShort}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* ================================================================
          PREFERENCES & YAML MODAL (Claude Desktop Settings Sheet)
         ================================================================ */}
      {showSettingsModal && (
        <SettingsModal
          themeMode={themeMode}
          onChangeTheme={setThemeMode}
          latencyMode={latencyMode}
          onChangeLatencyMode={updateLatencyMode}
          configPath={status?.config_path}
          updateInfo={updateInfo}
          onUpdateInfoChange={setUpdateInfo}
          onNotify={notify}
          onRefreshAll={refreshAll}
          onClose={() => setShowSettingsModal(false)}
          onSavedConfig={(cfg) => {
            setConfig(cfg);
            notify("ok", m.toasts.yamlReloaded);
          }}
          onError={(errMsg) => notify("err", errMsg)}
        />
      )}

      {/* ================================================================
          ADD OUTBOUND / SUBSCRIPTION MODAL
         ================================================================ */}
      {showAddModal && config && (
        <AddPeerModal
          detourOptions={computeValidDetourTargets(null, outbounds, subscriptions)}
          onClose={() => setShowAddModal(false)}
          onImportSmart={async (rawLink, subName, detour) => {
            if (
              rawLink.startsWith("https://") ||
              (rawLink.startsWith("http://") && !rawLink.includes("@"))
            ) {
              const summary = await api.importSubscription(rawLink, subName);
              let finalCfg = summary.config;
              if (detour) {
                finalCfg = await api.setSubscriptionDetour(
                  summary.subscription.id,
                  detour
                );
              }
              setConfig(finalCfg);
              setOpenedPeer({ kind: "sub", id: summary.subscription.id });
              notify(
                "ok",
                fmt(m.toasts.subAdded, {
                  name: summary.subscription.name,
                  count: summary.imported_nodes,
                })
              );
            } else {
              const added = await api.importUri(rawLink);
              let latestCfg = await api.getConfig();
              if (detour) {
                latestCfg = await api.upsertOutbound(added.name, {
                  ...added,
                  detour,
                });
              }
              setConfig(latestCfg);
              setOpenedPeer({ kind: "node", name: added.name });
              notify("ok", fmt(m.toasts.nodeAdded, { name: added.name }));
            }
            setShowAddModal(false);
          }}
          onCreateManual={async (newNode) => {
            const saved = await api.upsertOutbound(null, newNode);
            setConfig(saved);
            setOpenedPeer({ kind: "node", name: newNode.name });
            setShowAddModal(false);
            notify("ok", fmt(m.toasts.nodeCreated, { name: newNode.name }));
          }}
          onError={(errMsg) => notify("err", errMsg)}
        />
      )}
    </div>
  );
}

function ClaudeSwitch({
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
      className="relative h-6 w-10 shrink-0 rounded-full transition-colors duration-200 disabled:opacity-50"
      style={{
        backgroundColor: checked ? "var(--accent)" : "var(--border-strong)",
      }}
    >
      <span
        className={`block h-5 w-5 transform rounded-full bg-white shadow-sm transition-transform duration-200 ${
          checked ? "translate-x-[18px]" : "translate-x-0.5"
        }`}
      />
    </button>
  );
}

interface QuickRulePreset {
  id: string;
  label: string;
  hint: string;
  kind: string;
  pattern: string;
}

function StandaloneNodeDetailPane({
  node,
  detourOptions,
  telemetry,
  latencyMode,
  isTesting,
  onBack,
  onPing,
  onSave,
  onDelete,
  onCopy,
  onError,
}: {
  node: OutboundConfig;
  detourOptions: DetourCandidate[];
  telemetry?: NodeRuntimeTelemetry;
  latencyMode: LatencyDisplayMode;
  isTesting: boolean;
  onBack: () => void;
  onPing: () => void;
  onSave: (updated: OutboundConfig) => Promise<void>;
  onDelete: () => void;
  onCopy: (text: string, label: string) => void;
  onError: (msg: string) => void;
}) {
  const { locale, m, fmt } = useI18n();
  const [name, setName] = useState(node.name);
  const [server, setServer] = useState(node.server);
  const [port, setPort] = useState(String(node.port));
  const [detour, setDetour] = useState(node.detour ?? "");
  const [uuid, setUuid] = useState(node.type === "vless" ? node.uuid : "");
  const [transport, setTransport] = useState<VlessTransport>(
    node.type === "vless" ? node.transport : "reality"
  );
  const [flow, setFlow] = useState(
    node.type === "vless" ? node.flow ?? "" : ""
  );
  const [sni, setSni] = useState(
    node.type === "vless" || node.type === "trojan" ? node.sni ?? "" : ""
  );
  const [pbk, setPbk] = useState(
    node.type === "vless" ? node.reality_public_key ?? "" : ""
  );
  const [sid, setSid] = useState(
    node.type === "vless" ? node.reality_short_id ?? "" : ""
  );
  const [fingerprint, setFingerprint] = useState(
    node.type === "vless" ? node.fingerprint ?? "chrome" : "chrome"
  );
  const [wsPath, setWsPath] = useState(
    node.type === "vless" || node.type === "trojan" ? node.ws_path ?? "" : ""
  );
  const [wsHost, setWsHost] = useState(
    node.type === "vless" || node.type === "trojan" ? node.ws_host ?? "" : ""
  );
  const [skipCertVerify, setSkipCertVerify] = useState(
    node.type === "vless" || node.type === "trojan"
      ? !!node.skip_cert_verify
      : false
  );
  const [cipher, setCipher] = useState(
    node.type === "shadowsocks" ? node.cipher : "aes-256-gcm"
  );
  const [username, setUsername] = useState(
    node.type === "socks5" || node.type === "http" ? node.username ?? "" : ""
  );
  const [password, setPassword] = useState(
    node.type === "trojan" ||
      node.type === "shadowsocks" ||
      node.type === "socks5" ||
      node.type === "http"
      ? node.password ?? ""
      : ""
  );
  const [saving, setSaving] = useState(false);

  // Sync local form state whenever selected node changes
  useEffect(() => {
    setName(node.name);
    setServer(node.server);
    setPort(String(node.port));
    setDetour(node.detour ?? "");
    setUuid(node.type === "vless" ? node.uuid : "");
    setTransport(node.type === "vless" ? node.transport : "reality");
    setFlow(node.type === "vless" ? node.flow ?? "" : "");
    setSni(node.type === "vless" || node.type === "trojan" ? node.sni ?? "" : "");
    setPbk(node.type === "vless" ? node.reality_public_key ?? "" : "");
    setSid(node.type === "vless" ? node.reality_short_id ?? "" : "");
    setFingerprint(node.type === "vless" ? node.fingerprint ?? "chrome" : "chrome");
    setWsPath(
      node.type === "vless" || node.type === "trojan" ? node.ws_path ?? "" : ""
    );
    setWsHost(
      node.type === "vless" || node.type === "trojan" ? node.ws_host ?? "" : ""
    );
    setSkipCertVerify(
      node.type === "vless" || node.type === "trojan"
        ? !!node.skip_cert_verify
        : false
    );
    setCipher(node.type === "shadowsocks" ? node.cipher : "aes-256-gcm");
    setUsername(
      node.type === "socks5" || node.type === "http" ? node.username ?? "" : ""
    );
    setPassword(
      node.type === "trojan" ||
        node.type === "shadowsocks" ||
        node.type === "socks5" ||
        node.type === "http"
        ? node.password ?? ""
        : ""
    );
  }, [node]);

  const exitIp = telemetry?.exit_ip ?? node.exit_ip ?? null;
  const countryCode = telemetry?.country_code ?? node.country_code ?? null;
  const latencyMs = pickLatencyMs(telemetry, latencyMode);
  const balancedMs = telemetry?.latency_ms ?? null;
  const realMs = telemetry?.real_latency_ms ?? null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const p = Number(port);
    if (!name.trim() || !server.trim() || !p) {
      onError(m.nodeDetail.missingRequiredFields);
      return;
    }
    setSaving(true);
    try {
      const cleanDetour = detour.trim() || undefined;
      let updated: OutboundConfig;
      if (node.type === "vless") {
        updated = {
          type: "vless",
          name: name.trim(),
          server: server.trim(),
          port: p,
          uuid: uuid.trim(),
          transport,
          flow: flow.trim() || undefined,
          sni: sni.trim() || undefined,
          reality_public_key: pbk.trim() || undefined,
          reality_short_id: sid.trim() || undefined,
          fingerprint: fingerprint.trim() || undefined,
          ws_path: wsPath.trim() || undefined,
          ws_host: wsHost.trim() || undefined,
          skip_cert_verify: skipCertVerify,
          exit_ip: node.exit_ip,
          country_code: node.country_code,
          detour: cleanDetour,
        };
      } else if (node.type === "trojan") {
        updated = {
          type: "trojan",
          name: name.trim(),
          server: server.trim(),
          port: p,
          password,
          sni: sni.trim() || undefined,
          ws_path: wsPath.trim() || undefined,
          ws_host: wsHost.trim() || undefined,
          skip_cert_verify: skipCertVerify,
          exit_ip: node.exit_ip,
          country_code: node.country_code,
          detour: cleanDetour,
        };
      } else if (node.type === "shadowsocks") {
        updated = {
          type: "shadowsocks",
          name: name.trim(),
          server: server.trim(),
          port: p,
          cipher: cipher.trim(),
          password,
          exit_ip: node.exit_ip,
          country_code: node.country_code,
          detour: cleanDetour,
        };
      } else if (node.type === "socks5") {
        updated = {
          type: "socks5",
          name: name.trim(),
          server: server.trim(),
          port: p,
          username: username.trim() || undefined,
          password: password || undefined,
          exit_ip: node.exit_ip,
          country_code: node.country_code,
          detour: cleanDetour,
        };
      } else {
        updated = {
          type: "http",
          name: name.trim(),
          server: server.trim(),
          port: p,
          username: username.trim() || undefined,
          password: password || undefined,
          exit_ip: node.exit_ip,
          country_code: node.country_code,
          detour: cleanDetour,
        };
      }
      await onSave(updated);
    } catch (err: unknown) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const protoBadge =
    node.type === "vless" && transport === "reality"
      ? "VLESS · REALITY"
      : node.type.toUpperCase();

  return (
    <div className="space-y-4 pb-8">
      {/* Top Breadcrumb & Node Actions */}
      <div className="flex items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="cl-btn-ghost -ml-2 inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>{m.outbounds.backToList}</span>
        </button>

        <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
          <button
            type="button"
            disabled={isTesting}
            onClick={onPing}
            title={formatLatencyTooltip(telemetry, locale)}
            className="cl-btn-secondary flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3 w-3 ${isTesting ? "animate-spin" : ""}`} />
            <span>
              {isTesting
                ? m.common.testing
                : latencyMs != null
                ? fmt(m.common.retest, { ms: latencyMs })
                : m.common.probeNow}
            </span>
          </button>

          <button
            type="button"
            onClick={onDelete}
            className="cl-btn-secondary flex items-center gap-1.5 px-3 py-1.5 text-xs"
            style={{ color: "var(--danger-text)" }}
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>{m.nodeDetail.deleteNode}</span>
          </button>
        </div>
      </div>

      {/* Editorial Node Title & Single-Line Horizontal Telemetry Strip (Zero 3-Box Truncation!) */}
      <header className="space-y-3">
        <div>
          <h2 className="cl-heading break-all text-2xl font-medium">{node.name}</h2>
          <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
            {m.nodeDetail.subtitle}
          </p>
        </div>

        <div className="cl-well flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2.5 text-xs">
          <span className="cl-pill whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px] font-medium">
            {protoBadge}
          </span>

          {node.detour && (
            <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px] font-medium">
              {fmt(m.outbounds.detourTag, { name: node.detour })}
            </span>
          )}

          <div className="flex items-center gap-1.5 font-mono">
            <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.entry}</span>
            <span className="font-medium">
              {node.server}:{node.port}
            </span>
            <button
              type="button"
              onClick={() =>
                onCopy(`${node.server}:${node.port}`, m.nodeDetail.serverAddressLabel)
              }
              className="cl-btn-ghost p-1"
              title={m.nodeDetail.copyServerTooltip}
            >
              <Copy className="h-3 w-3" />
            </button>
          </div>

          <div className="flex items-center gap-1.5 font-mono">
            <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.testedExitIp}</span>
            <span className="font-medium">{exitIp ?? m.common.pendingTest}</span>
          </div>

          <div className="flex items-center gap-1.5">
            <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.region}</span>
            {countryCode ? (
              <span className="cl-pill-ok whitespace-nowrap px-2 py-0.5 text-[11px] font-medium">
                {formatCountry(countryCode, locale)}
              </span>
            ) : (
              <span style={{ color: "var(--text-secondary)" }}>
                {m.common.pendingProbe}
              </span>
            )}
          </div>

          {(balancedMs != null || realMs != null) && (
            <div className="flex items-center gap-1.5 font-mono tabular-nums">
              <span style={{ color: "var(--text-muted)" }}>{m.nodeDetail.latency}</span>
              {balancedMs != null && (
                <span
                  style={{
                    color:
                      latencyMode === "balanced"
                        ? "var(--ok-text)"
                        : "var(--text-secondary)",
                    fontWeight: latencyMode === "balanced" ? 600 : 400,
                  }}
                >
                  {fmt(m.common.balancedMs, { ms: balancedMs })}
                </span>
              )}
              {balancedMs != null && realMs != null && (
                <span style={{ color: "var(--text-muted)" }}>·</span>
              )}
              {realMs != null && (
                <span
                  style={{
                    color:
                      latencyMode === "real"
                        ? "var(--ok-text)"
                        : "var(--text-secondary)",
                    fontWeight: latencyMode === "real" ? 600 : 400,
                  }}
                >
                  {fmt(m.common.realMs, { ms: realMs })}
                </span>
              )}
            </div>
          )}
        </div>
      </header>

      {/* Spacious Full-Width Connection & Protocol Form (Single-Line Labels, Zero Truncation) */}
      <form onSubmit={handleSubmit} className="cl-card space-y-5 p-6 text-xs">
        <div className="text-sm font-medium">{m.nodeDetail.paramsHeading}</div>

        {/* Row 1: Short Single-Line Labels -> 100% Flush Input Alignment */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-12">
          <div className="sm:col-span-5">
            <label
              className="mb-1.5 block whitespace-nowrap text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              {m.nodeDetail.nodeName}
            </label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="cl-input w-full px-3 py-2"
            />
          </div>

          <div className="sm:col-span-5">
            <label
              className="mb-1.5 block whitespace-nowrap text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              {m.nodeDetail.serverAddress}
            </label>
            <input
              value={server}
              onChange={(e) => setServer(e.target.value)}
              className="cl-input w-full px-3 py-2 font-mono"
            />
          </div>

          <div className="sm:col-span-2">
            <label
              className="mb-1.5 block whitespace-nowrap text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              {m.nodeDetail.port}
            </label>
            <input
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="cl-input w-full px-3 py-2 font-mono tabular-nums"
            />
          </div>
        </div>

        {node.type === "vless" && (
          <div className="space-y-4">
            {/* Full-Width UUID Row */}
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label
                  className="whitespace-nowrap text-xs font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  UUID
                </label>
                {uuid && (
                  <button
                    type="button"
                    onClick={() => onCopy(uuid, "UUID")}
                    className="cl-btn-ghost inline-flex items-center gap-1 px-1.5 py-0.5 text-[11px]"
                  >
                    <Copy className="h-3 w-3" />
                    <span>{m.common.copy}</span>
                  </button>
                )}
              </div>
              <input
                value={uuid}
                onChange={(e) => setUuid(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>

            {/* Spacious 3-Column Transport / Flow / SNI (~250px each -> `xtls-rprx-vision` never truncates!) */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label
                  className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.nodeDetail.transport}
                </label>
                <select
                  value={transport}
                  onChange={(e) => setTransport(e.target.value as VlessTransport)}
                  className="cl-select w-full px-3 py-2 font-mono"
                >
                  <option value="reality">reality</option>
                  <option value="tls">tls</option>
                  <option value="ws-tls">ws-tls</option>
                  <option value="ws">ws</option>
                  <option value="tcp">tcp</option>
                </select>
              </div>

              <div>
                <label
                  className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.nodeDetail.flow}
                </label>
                <input
                  value={flow}
                  onChange={(e) => setFlow(e.target.value)}
                  placeholder="xtls-rprx-vision"
                  className="cl-input w-full px-3 py-2 font-mono"
                />
              </div>

              <div>
                <label
                  className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.nodeDetail.sniDomain}
                </label>
                <input
                  value={sni}
                  onChange={(e) => setSni(e.target.value)}
                  placeholder="www.apple.com"
                  className="cl-input w-full px-3 py-2 font-mono"
                />
              </div>
            </div>

            {transport === "reality" && (
              <>
                {/* Full-Width REALITY Public Key Row (44-char key fits with >400px to spare!) */}
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label
                      className="whitespace-nowrap text-xs font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      REALITY Public Key (pbk)
                    </label>
                    {pbk && (
                      <button
                        type="button"
                        onClick={() => onCopy(pbk, "Public Key")}
                        className="cl-btn-ghost inline-flex items-center gap-1 px-1.5 py-0.5 text-[11px]"
                      >
                        <Copy className="h-3 w-3" />
                        <span>{m.common.copy}</span>
                      </button>
                    )}
                  </div>
                  <input
                    value={pbk}
                    onChange={(e) => setPbk(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>

                {/* Spacious 2-Column Short ID & Fingerprint (`chrome` never squeezes to `chrc`!) */}
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      Short ID (sid)
                    </label>
                    <input
                      value={sid}
                      onChange={(e) => setSid(e.target.value)}
                      className="cl-input w-full px-3 py-2 font-mono"
                    />
                  </div>

                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {m.nodeDetail.fingerprint}
                    </label>
                    <input
                      value={fingerprint}
                      onChange={(e) => setFingerprint(e.target.value)}
                      placeholder="chrome"
                      className="cl-input w-full px-3 py-2 font-mono"
                    />
                  </div>
                </div>
              </>
            )}

            {(transport === "ws" || transport === "ws-tls") && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    WebSocket Path
                  </label>
                  <input
                    value={wsPath}
                    onChange={(e) => setWsPath(e.target.value)}
                    placeholder="/ws"
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    WebSocket Host
                  </label>
                  <input
                    value={wsHost}
                    onChange={(e) => setWsHost(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {node.type === "trojan" && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.password}
              </label>
              <input
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label
                className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.sniDomain}
              </label>
              <input
                value={sni}
                onChange={(e) => setSni(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>
          </div>
        )}

        {node.type === "shadowsocks" && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.cipher}
              </label>
              <input
                value={cipher}
                onChange={(e) => setCipher(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label
                className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.password}
              </label>
              <input
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>
          </div>
        )}

        {(node.type === "socks5" || node.type === "http") && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.usernameOptional}
              </label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label
                className="mb-1.5 block whitespace-nowrap text-xs font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.passwordOptional}
              </label>
              <input
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="cl-input w-full px-3 py-2 font-mono"
              />
            </div>
          </div>
        )}

        {/* Chained Upstream Jump Proxy (`detour`) */}
        <div
          className="space-y-2 pt-4"
          style={{ borderTop: "1px solid var(--border-subtle)" }}
        >
          <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-12">
            <div className="sm:col-span-6">
              <div className="text-xs font-medium">{m.nodeDetail.detourTitle}</div>
              <p
                className="mt-0.5 leading-relaxed"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.nodeDetail.detourDesc}
              </p>
            </div>
            <div className="sm:col-span-6">
              <select
                value={detour}
                onChange={(e) => setDetour(e.target.value)}
                className="cl-select w-full px-3 py-2 font-mono text-xs"
              >
                <option value="">{m.nodeDetail.detourNoneDirect}</option>
                {detourOptions.map((cand) => (
                  <option key={cand.name} value={cand.name}>
                    {cand.name} (
                    {cand.kind === "sub" ? m.common.clashSub : m.common.standaloneNode})
                  </option>
                ))}
              </select>
            </div>
          </div>
        </div>

        <div
          className="flex flex-wrap items-center justify-between gap-3 pt-4"
          style={{ borderTop: "1px solid var(--border-subtle)" }}
        >
          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            {m.nodeDetail.renameSyncHint}
          </span>

          <button
            type="submit"
            disabled={saving}
            className="cl-btn-primary whitespace-nowrap px-5 py-2 text-xs font-medium disabled:opacity-50"
          >
            {saving ? m.common.savingChanges : m.common.saveChanges}
          </button>
        </div>
      </form>
    </div>
  );
}

function SubStage2TargetPicker({
  sub,
  nodeTelemetry,
  latencyMode,
  allowFollowDefault,
  value,
  onChange,
  failover,
  onChangeFailover,
}: {
  sub: SubscriptionConfig;
  nodeTelemetry?: Record<string, NodeRuntimeTelemetry>;
  latencyMode: LatencyDisplayMode;
  allowFollowDefault: boolean;
  value: string; // "__FOLLOW__" | "AUTO" | "REGION:<CC>" | "<node_name>"
  onChange: (nextTarget: string) => void;
  failover: RuleFailoverPolicy;
  onChangeFailover: (f: RuleFailoverPolicy) => void;
}) {
  const { locale, m, fmt } = useI18n();
  const regionGroups = useMemo(
    () => groupSubNodesByRegion(sub, nodeTelemetry, latencyMode, locale),
    [sub, nodeTelemetry, latencyMode, locale]
  );
  const [expandedNodes, setExpandedNodes] = useState(false);
  const [showAllPickerRegions, setShowAllPickerRegions] = useState(false);

  // Determine which region group is currently selected (either via `REGION:XX` or a concrete node)
  const activeRegionGroup = useMemo(() => {
    if (value === "__FOLLOW__" || value === "AUTO") return null;
    if (value.startsWith("REGION:")) {
      const cc = value.slice("REGION:".length).toUpperCase();
      return regionGroups.find((g) => g.code === cc) ?? null;
    }
    return (
      regionGroups.find((g) => g.nodes.some((n) => n.node.name === value)) ?? null
    );
  }, [value, regionGroups]);

  const isConcreteNode =
    value !== "__FOLLOW__" && value !== "AUTO" && !value.startsWith("REGION:");

  const defaultOptionValue = allowFollowDefault ? "__FOLLOW__" : "AUTO";
  const defaultOptionLabel = allowFollowDefault
    ? m.stage2Picker.followDefault
    : m.stage2Picker.allSubAutoFastest;

  const visiblePickerRegions = showAllPickerRegions
    ? regionGroups
    : regionGroups.filter(
        (rg, idx) => idx < 6 || rg.code === activeRegionGroup?.code
      );
  const hiddenPickerRegionCount = regionGroups.length - visiblePickerRegions.length;

  return (
    <div className="space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => {
            onChange(defaultOptionValue);
            setExpandedNodes(false);
          }}
          className={`whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
            value === defaultOptionValue ? "cl-pill-accent" : "cl-pill hover:opacity-85"
          }`}
        >
          {defaultOptionLabel}
        </button>

        {allowFollowDefault && (
          <button
            type="button"
            onClick={() => {
              onChange("AUTO");
              setExpandedNodes(false);
            }}
            className={`whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
              value === "AUTO" ? "cl-pill-accent" : "cl-pill hover:opacity-85"
            }`}
          >
            {m.stage2Picker.allSubFastestShort}
          </button>
        )}

        {visiblePickerRegions.map((rg) => {
          const isGroupSelected = activeRegionGroup?.code === rg.code;
          return (
            <button
              key={rg.code}
              type="button"
              onClick={() => {
                if (rg.code === "OTHER") {
                  const firstNode = rg.nodes[0]?.node.name;
                  if (firstNode) onChange(firstNode);
                  setExpandedNodes(true);
                } else {
                  onChange(`REGION:${rg.code}`);
                  setExpandedNodes(false);
                }
              }}
              className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                isGroupSelected ? "cl-pill-accent" : "cl-pill hover:opacity-85"
              }`}
              title={
                rg.bestLatencyMs != null
                  ? fmt(m.stage2Picker.regionOptionWithBest, {
                      label: rg.label,
                      count: rg.nodes.length,
                      best: rg.bestLatencyMs,
                    })
                  : fmt(m.stage2Picker.regionOptionNoBest, {
                      label: rg.label,
                      count: rg.nodes.length,
                    })
              }
            >
              <span>{rg.label}</span>
              <span className="font-mono text-[10px] opacity-75">
                {rg.nodes.length}
              </span>
            </button>
          );
        })}

        {(hiddenPickerRegionCount > 0 || showAllPickerRegions) &&
          regionGroups.length > 6 && (
            <button
              type="button"
              onClick={() => setShowAllPickerRegions((v) => !v)}
              className="whitespace-nowrap rounded-full px-2.5 py-1 text-[11px] font-medium transition hover:opacity-100"
              style={{
                color: "var(--text-secondary)",
                border: "1px dashed var(--border-strong)",
              }}
            >
              {showAllPickerRegions
                ? m.common.collapse
                : fmt(m.stage2Picker.moreRegions, { count: hiddenPickerRegionCount })}
            </button>
          )}
      </div>

      {/* Progressive Disclosure: Only appears when a Region Group is selected! */}
      {activeRegionGroup && (
        <div className="cl-well overflow-hidden">
          <div className="flex items-center justify-between gap-2 px-3 py-2 text-[11px]">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="truncate font-medium">
                {isConcreteNode
                  ? fmt(m.stage2Picker.lockedNode, { node: value })
                  : fmt(m.stage2Picker.autoBestInRegion, {
                      region: activeRegionGroup.label,
                    })}
              </span>
              {!isConcreteNode && activeRegionGroup.bestLatencyMs != null && (
                <span className="cl-pill-ok shrink-0 whitespace-nowrap px-1.5 py-0.5 font-mono text-[10px]">
                  {activeRegionGroup.bestLatencyMs} ms
                </span>
              )}
            </div>

            <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
              {isConcreteNode && activeRegionGroup.code !== "OTHER" && (
                <button
                  type="button"
                  onClick={() => {
                    onChange(`REGION:${activeRegionGroup.code}`);
                    setExpandedNodes(false);
                  }}
                  className="text-[11px] underline opacity-75 hover:opacity-100"
                  style={{ color: "var(--accent-text)" }}
                >
                  {m.stage2Picker.restoreRegionAuto}
                </button>
              )}
              <button
                type="button"
                onClick={() => setExpandedNodes((v) => !v)}
                className="font-medium opacity-80 hover:opacity-100"
                style={{ color: "var(--text-secondary)" }}
              >
                {expandedNodes
                  ? m.stage2Picker.hideNodes
                  : m.stage2Picker.pickSpecificNode}
              </button>
            </div>
          </div>

          {expandedNodes && (
            <div
              className="max-h-36 divide-y overflow-y-auto"
              style={{ borderTop: "1px solid var(--border-subtle)" }}
            >
              {activeRegionGroup.nodes.map((it) => {
                const picked = value === it.node.name;
                return (
                  <div
                    key={it.node.name}
                    onClick={() => onChange(it.node.name)}
                    className="flex cursor-pointer items-center justify-between gap-2 px-3 py-1.5 text-[11px] transition-colors"
                    style={{
                      borderColor: "var(--border-subtle)",
                      backgroundColor: picked ? "var(--accent-soft)" : "transparent",
                    }}
                  >
                    <span className="truncate font-mono">{it.node.name}</span>
                    <span
                      title={formatLatencyTooltip(it.telemetry, locale)}
                      className={`shrink-0 whitespace-nowrap px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                        it.latencyMs != null
                          ? "cl-pill-ok"
                          : it.isFailed
                          ? "cl-pill-danger"
                          : "cl-pill"
                      }`}
                    >
                      {it.latencyMs != null
                        ? `${it.latencyMs} ms`
                        : it.isFailed
                        ? m.common.unreachable
                        : m.common.untested}
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          {isConcreteNode && (
            <div
              className="flex items-center justify-between px-3 py-1.5 text-[11px]"
              style={{ borderTop: "1px solid var(--border-subtle)" }}
            >
              <span style={{ color: "var(--text-muted)" }}>
                {m.stage2Picker.onNodeOffline}
              </span>
              <div className="cl-segmented inline-flex text-[10.5px]">
                <button
                  type="button"
                  data-active={failover === "same-region"}
                  onClick={() => onChangeFailover("same-region")}
                  className="cl-segmented-item whitespace-nowrap px-2 py-0.5 font-medium"
                >
                  {m.stage2Picker.sameCountryAutoFailover}
                </button>
                <button
                  type="button"
                  data-active={failover === "reject"}
                  onClick={() => onChangeFailover("reject")}
                  className="cl-segmented-item whitespace-nowrap px-2 py-0.5 font-medium"
                >
                  {m.stage2Picker.blockProtection}
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ConnectionRuleDrawer({
  conn,
  topLevelTargets,
  subscriptions,
  nodeTelemetry,
  latencyMode,
  disconnecting,
  onDisconnect,
  onFilterProcess,
  onClose,
  onCopy,
  onSaveRule,
  onError,
}: {
  conn: ConnectionRecord;
  topLevelTargets: string[];
  subscriptions: SubscriptionConfig[];
  nodeTelemetry?: Record<string, NodeRuntimeTelemetry>;
  latencyMode: LatencyDisplayMode;
  disconnecting?: boolean;
  onDisconnect?: () => void;
  onFilterProcess?: (procKey: string) => void;
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
  onSaveRule: (
    kind: string,
    pattern: string,
    target: string,
    stage2?: {
      subId: string;
      mode: "follow" | "custom";
      subTarget: string;
      failover: RuleFailoverPolicy;
    } | null
  ) => Promise<void>;
  onError: (msg: string) => void;
}) {
  const { locale, m, fmt } = useI18n();
  const destInfo = useMemo(
    () => splitDestinationHostPort(conn.destination),
    [conn.destination]
  );

  const presets = useMemo<QuickRulePreset[]>(() => {
    const items: QuickRulePreset[] = [];
    if (!destInfo.isIp && destInfo.host) {
      const rootSuffix = extractRootDomainSuffix(destInfo.host);
      items.push({
        id: "domain-suffix",
        label: m.drawer.optRootDomain,
        hint: m.drawer.optRootDomainHint,
        kind: "DOMAIN-SUFFIX",
        pattern: rootSuffix,
      });
      if (destInfo.host.toLowerCase() !== rootSuffix.toLowerCase()) {
        items.push({
          id: "domain-exact",
          label: m.drawer.optExactDomain,
          hint: m.drawer.optExactDomainHint,
          kind: "DOMAIN",
          pattern: destInfo.host.toLowerCase(),
        });
      }
    } else if (destInfo.isIp && destInfo.host) {
      const kind = destInfo.isIpv6 ? "IP-CIDR6" : "IP-CIDR";
      const exactSuffix = destInfo.isIpv6 ? "/128" : "/32";
      items.push({
        id: "ip-exact",
        label: m.drawer.optExactIp,
        hint: m.drawer.optExactIpHint,
        kind,
        pattern: `${destInfo.host}${exactSuffix}`,
      });
      if (!destInfo.isIpv6) {
        const octs = destInfo.host.split(".");
        if (octs.length === 4) {
          items.push({
            id: "ip-24",
            label: m.drawer.optCidr24,
            hint: m.drawer.optCidr24Hint,
            kind: "IP-CIDR",
            pattern: `${octs[0]}.${octs[1]}.${octs[2]}.0/24`,
          });
        }
      }
    }

    if (conn.resolved_ip && !destInfo.isIp) {
      const isV6 = conn.resolved_ip.includes(":");
      items.push({
        id: "resolved-ip",
        label: m.drawer.optResolvedIp,
        hint: m.drawer.optResolvedIpHint,
        kind: isV6 ? "IP-CIDR6" : "IP-CIDR",
        pattern: `${conn.resolved_ip}${isV6 ? "/128" : "/32"}`,
      });
    }

    const appBundle = extractAppBundlePrefix(conn.process_path);
    if (appBundle) {
      items.push({
        id: "proc-bundle",
        label: m.drawer.optAppBundle,
        hint: m.drawer.optAppBundleHint,
        kind: "PROCESS-PATH",
        pattern: appBundle,
      });
    }

    if (conn.process_path) {
      items.push({
        id: "proc-path",
        label: m.drawer.optExactExe,
        hint: m.drawer.optExactExeHint,
        kind: "PROCESS-PATH",
        pattern: conn.process_path,
      });
    }

    if (conn.process_name) {
      items.push({
        id: "proc-name",
        label: m.drawer.optProcessName,
        hint: m.drawer.optProcessNameHint,
        kind: "PROCESS-NAME",
        pattern: conn.process_name,
      });
    }

    return items;
  }, [destInfo, conn.resolved_ip, conn.process_path, conn.process_name, m]);

  const [selectedPresetId, setSelectedPresetId] = useState<string>(
    () => presets[0]?.id ?? "custom"
  );
  const [ruleKind, setRuleKind] = useState<string>(
    () => presets[0]?.kind ?? "DOMAIN-SUFFIX"
  );
  const [rulePattern, setRulePattern] = useState<string>(
    () => presets[0]?.pattern ?? destInfo.host
  );

  // Smart default target: if currently DIRECT/REJECT, pre-select first non-DIRECT/REJECT proxy if available, else DIRECT
  const [ruleTarget, setRuleTarget] = useState<string>(() => {
    const firstProxy = topLevelTargets.find(
      (t) => t !== "DIRECT" && t !== "REJECT"
    );
    if (conn.outbound === "DIRECT" && firstProxy) return firstProxy;
    const rawParts = conn.outbound.split(" → ");
    const rawExit = rawParts[rawParts.length - 1]?.trim() ?? conn.outbound;
    const currentTop = topLevelTargets.find(
      (t) => rawExit === t || rawExit.startsWith(`${t} `)
    );
    return currentTop ?? firstProxy ?? "DIRECT";
  });
  const [saving, setSaving] = useState(false);
  const [subStage2Target, setSubStage2Target] = useState<string>("__FOLLOW__");
  const [subStage2Failover, setSubStage2Failover] =
    useState<RuleFailoverPolicy>("same-region");

  const matchedSub = useMemo(
    () => subscriptions.find((s) => s.name === ruleTarget) ?? null,
    [subscriptions, ruleTarget]
  );

  // Reset Stage-2 selection when switching between different subscriptions
  useEffect(() => {
    setSubStage2Target("__FOLLOW__");
  }, [matchedSub?.id]);

  useEffect(() => {
    const first = presets[0];
    if (first) {
      setSelectedPresetId(first.id);
      setRuleKind(first.kind);
      setRulePattern(first.pattern);
    }
  }, [conn.id, presets]);

  const selectPreset = (p: QuickRulePreset) => {
    setSelectedPresetId(p.id);
    setRuleKind(p.kind);
    setRulePattern(p.pattern);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rulePattern.trim()) {
      onError(m.drawer.emptyPatternError);
      return;
    }
    setSaving(true);
    try {
      const stage2Payload = matchedSub
        ? {
            subId: matchedSub.id,
            mode: (subStage2Target === "__FOLLOW__" ? "follow" : "custom") as
              | "follow"
              | "custom",
            subTarget: subStage2Target,
            failover: subStage2Failover,
          }
        : null;
      await onSaveRule(ruleKind, rulePattern, ruleTarget, stage2Payload);
    } catch (err: unknown) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/30 backdrop-blur-[1px]"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-[460px] flex-col p-6 text-xs shadow-2xl"
        style={{
          backgroundColor: "var(--bg-app)",
          borderLeft: "1px solid var(--border-subtle)",
        }}
      >
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="cl-heading text-lg font-medium">{m.drawer.title}</h3>
            <p style={{ color: "var(--text-secondary)" }}>
              {m.drawer.subtitle}
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 opacity-60 hover:opacity-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto pr-0.5">
          {/* Section 1: Connection Attribution & Live Status Details */}
          <section className="cl-card divide-y">
            {(() => {
              const live = isConnectionLive(conn.status);
              const meta = getConnectionStatusMeta(conn.status, locale);
              const dur = formatConnDuration(conn.timestamp_ms, conn.closed_at_ms);
              const displayError = localizeDaemonText(conn.error_message, locale);
              return (
                <div className="p-3.5" style={{ borderColor: "var(--border-subtle)" }}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`${meta.pillClass} inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-medium`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${meta.pulse ? "animate-pulse" : ""}`}
                          style={{
                            backgroundColor: meta.dotColor,
                            opacity: conn.status === "closed" ? 0.5 : 1,
                          }}
                        />
                        <span>{meta.label}</span>
                      </span>
                      <span
                        className="font-mono text-[11px] tabular-nums"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {live
                          ? fmt(m.drawer.activeDuration, { dur })
                          : fmt(m.drawer.elapsedDuration, { dur })}
                      </span>
                    </div>

                    {live && onDisconnect && (
                      <button
                        type="button"
                        disabled={disconnecting}
                        onClick={onDisconnect}
                        className="cl-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-2.5 py-1 text-[11px] transition hover:border-[var(--danger-text)] hover:text-[var(--danger-text)] disabled:opacity-50"
                      >
                        <Unplug className="h-3 w-3" />
                        <span>
                          {disconnecting
                            ? m.activity.disconnectingAll
                            : m.drawer.disconnectConn}
                        </span>
                      </button>
                    )}
                  </div>

                  <div
                    className="mt-2 flex items-center justify-between font-mono text-[11px] tabular-nums"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <span>
                      {fmt(m.drawer.startedAt, { time: formatTime24h(conn.timestamp_ms) })}
                    </span>
                    <span>
                      ↑ {formatBytes(conn.upload_bytes)} · ↓ {formatBytes(conn.download_bytes)}
                    </span>
                  </div>

                  {displayError && (
                    <div
                      className="cl-well mt-2.5 break-all px-2.5 py-2 text-[11px] leading-relaxed"
                      style={{
                        color:
                          conn.status === "error"
                            ? "var(--danger-text)"
                            : conn.status === "rejected"
                            ? "#b45309"
                            : "var(--text-secondary)",
                      }}
                    >
                      {displayError}
                    </div>
                  )}
                </div>
              );
            })()}

            <div className="p-3.5" style={{ borderColor: "var(--border-subtle)" }}>
              <div className="flex items-center justify-between">
                <span style={{ color: "var(--text-muted)" }}>
                  {destInfo.isIp ? m.drawer.targetIpPort : m.drawer.targetDomainPort}
                </span>
                <button
                  type="button"
                  onClick={() => onCopy(destInfo.host, m.drawer.targetAddressLabel)}
                  className="flex items-center gap-1 rounded px-1.5 py-0.5 opacity-65 hover:opacity-100"
                  style={{ color: "var(--text-secondary)" }}
                >
                  <Copy className="h-3 w-3" />
                  <span>{m.common.copy}</span>
                </button>
              </div>
              <div className="mt-1 break-all font-mono text-[13px] font-medium">
                {conn.destination}
              </div>
              {conn.resolved_ip && (
                <div
                  className="mt-1 font-mono text-[11px]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {fmt(m.drawer.resolvedIp, { ip: conn.resolved_ip })}
                </div>
              )}
            </div>

            <div className="p-3.5" style={{ borderColor: "var(--border-subtle)" }}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span style={{ color: "var(--text-muted)" }}>
                    {m.drawer.sourceProcess}
                  </span>
                  {conn.process_pid && (
                    <span className="cl-pill px-1.5 py-0.5 font-mono text-[10px]">
                      PID {conn.process_pid}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {conn.process_name && onFilterProcess && (
                    <button
                      type="button"
                      onClick={() => onFilterProcess(getConnProcessKey(conn))}
                      className="flex items-center gap-1 rounded px-1.5 py-0.5 font-medium opacity-85 transition hover:opacity-100"
                      style={{ color: "var(--accent-text)" }}
                    >
                      <Cpu className="h-3 w-3" />
                      <span>{m.drawer.focusThisProcess}</span>
                    </button>
                  )}
                  {conn.process_path && (
                    <button
                      type="button"
                      onClick={() => onCopy(conn.process_path!, m.drawer.processPathLabel)}
                      className="flex items-center gap-1 rounded px-1.5 py-0.5 opacity-65 hover:opacity-100"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <Copy className="h-3 w-3" />
                      <span>{m.drawer.copyPath}</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="mt-1.5 flex items-center gap-2.5">
                <ProcessIcon
                  processPath={conn.process_path}
                  processName={conn.process_name}
                  size={26}
                />
                <div className="min-w-0 flex-1 truncate font-medium">
                  {conn.process_name ?? m.drawer.unknownLocalProcess}
                </div>
              </div>
              {conn.process_path && (
                <div
                  className="cl-well mt-2 break-all px-2.5 py-2 font-mono text-[11px] leading-relaxed"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {conn.process_path}
                </div>
              )}
            </div>

            <div
              className="grid grid-cols-2 gap-2 p-3.5 text-[11px]"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <div>
                <div style={{ color: "var(--text-muted)" }}>{m.drawer.matchedRule}</div>
                <div className="mt-0.5 truncate font-mono" title={conn.matched_rule}>
                  {formatMatchedRuleShort(conn.matched_rule, locale)}
                </div>
              </div>
              <div>
                <div style={{ color: "var(--text-muted)" }}>
                  {m.drawer.inboundAndOutbound}
                </div>
                <div
                  className="mt-0.5 break-words font-mono"
                  title={localizeDaemonText(conn.outbound, locale)}
                >
                  {conn.inbound} → {localizeDaemonText(conn.outbound, locale)}
                </div>
              </div>
            </div>
          </section>

          {/* Section 2: Surge-Style Quick Rule Builder (Unified Radio Sheet) */}
          <form onSubmit={handleSubmit} className="space-y-3">
            <div className="font-medium">{m.drawer.quickRuleHeading}</div>

            <div className="cl-card divide-y overflow-hidden">
              {presets.map((p) => {
                const active = selectedPresetId === p.id;
                return (
                  <div
                    key={p.id}
                    onClick={() => selectPreset(p)}
                    className="flex cursor-pointer items-start gap-2.5 px-3.5 py-2.5 transition-colors"
                    style={{
                      borderColor: "var(--border-subtle)",
                      backgroundColor: active ? "var(--accent-soft)" : "transparent",
                    }}
                  >
                    <span
                      className="mt-0.5 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border"
                      style={{
                        borderColor: active ? "var(--accent)" : "var(--border-strong)",
                      }}
                    >
                      {active && (
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: "var(--accent)" }}
                        />
                      )}
                    </span>

                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium">{p.label}</span>
                        <span className="cl-pill shrink-0 whitespace-nowrap px-1.5 py-0.5 font-mono text-[10px]">
                          {p.kind}
                        </span>
                      </div>
                      <div
                        className="mt-0.5 truncate font-mono text-[11px]"
                        style={{ color: "var(--text-secondary)" }}
                        title={p.pattern}
                      >
                        {p.pattern}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Editable Pattern & Outbound Target */}
            <div className="cl-card space-y-3 p-3.5">
              <div>
                <label
                  className="mb-1 block text-[11px]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.drawer.patternLabel}
                </label>
                <div className="flex gap-1.5">
                  <select
                    value={ruleKind}
                    onChange={(e) => {
                      setSelectedPresetId("custom");
                      setRuleKind(e.target.value);
                    }}
                    className="cl-select w-[142px] shrink-0 px-2 py-1.5 font-mono text-[10px]"
                  >
                    <option value="DOMAIN-SUFFIX">DOMAIN-SUFFIX</option>
                    <option value="DOMAIN">DOMAIN</option>
                    <option value="DOMAIN-KEYWORD">DOMAIN-KEYWORD</option>
                    <option value="IP-CIDR">IP-CIDR</option>
                    <option value="IP-CIDR6">IP-CIDR6</option>
                    <option value="PROCESS-PATH">PROCESS-PATH</option>
                    <option value="PROCESS-NAME">PROCESS-NAME</option>
                  </select>
                  <input
                    value={rulePattern}
                    onChange={(e) => {
                      setSelectedPresetId("custom");
                      setRulePattern(e.target.value);
                    }}
                    className="cl-input min-w-0 flex-1 px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>

              <div>
                <label
                  className="mb-1 block text-[11px]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.drawer.stage1TargetLabel}
                </label>
                <select
                  value={ruleTarget}
                  onChange={(e) => setRuleTarget(e.target.value)}
                  className="cl-select w-full px-3 py-2 font-mono text-xs font-medium"
                >
                  {topLevelTargets.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </div>

              {/* Conditional Stage-2 Region-First Sub-Router Picker when `ruleTarget` is a Subscription! */}
              {matchedSub && (
                <div
                  className="space-y-2 pt-2.5"
                  style={{ borderTop: "1px solid var(--border-subtle)" }}
                >
                  <div className="flex items-center justify-between">
                    <span
                      className="text-[11px] font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {fmt(m.drawer.stage2Heading, { name: matchedSub.name })}
                    </span>
                    <span
                      className="font-mono text-[10px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {fmt(m.common.internalNodesCount, {
                        count: matchedSub.nodes.length,
                      })}
                    </span>
                  </div>

                  <SubStage2TargetPicker
                    sub={matchedSub}
                    nodeTelemetry={nodeTelemetry}
                    latencyMode={latencyMode}
                    allowFollowDefault={true}
                    value={subStage2Target}
                    onChange={setSubStage2Target}
                    failover={subStage2Failover}
                    onChangeFailover={setSubStage2Failover}
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={saving}
                className="cl-btn-primary w-full py-2 text-xs font-medium disabled:opacity-50"
              >
                {saving ? m.common.saving : m.drawer.savePinButton}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}

function SettingsModal({
  themeMode,
  onChangeTheme,
  latencyMode,
  onChangeLatencyMode,
  configPath,
  updateInfo,
  onUpdateInfoChange,
  onNotify,
  onRefreshAll,
  onClose,
  onSavedConfig,
  onError,
}: {
  themeMode: ThemeMode;
  onChangeTheme: (m: ThemeMode) => void;
  latencyMode: LatencyDisplayMode;
  onChangeLatencyMode: (m: LatencyDisplayMode) => void;
  configPath?: string;
  updateInfo: UpdateCheckInfo | null;
  onUpdateInfoChange: (info: UpdateCheckInfo) => void;
  onNotify: (type: "ok" | "err", msg: string) => void;
  onRefreshAll: () => Promise<void>;
  onClose: () => void;
  onSavedConfig: (cfg: AppConfig) => void;
  onError: (msg: string) => void;
}) {
  const { languageMode, setLanguageMode, locale, m, fmt } = useI18n();
  const [rawYaml, setRawYaml] = useState("");
  const [loading, setLoading] = useState(true);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressPayload | null>(null);
  const [checkedUpToDate, setCheckedUpToDate] = useState(false);
  const [serviceStatus, setServiceStatus] = useState<SystemServiceStatus | null>(null);
  const [serviceBusy, setServiceBusy] = useState<"autostart" | "install" | "uninstall" | null>(
    null
  );

  useEffect(() => {
    api
      .getRawConfig()
      .then((r) => setRawYaml(r.content))
      .catch((e) => onError(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
    api
      .getSystemServiceStatus()
      .then((st) => setServiceStatus(st))
      .catch(() => {});
  }, [onError]);

  const handleToggleLaunchAtLogin = async () => {
    if (!serviceStatus || serviceBusy) return;
    const next = !serviceStatus.launch_at_login;
    setServiceBusy("autostart");
    try {
      const updated = await api.setLaunchAtLogin(next);
      setServiceStatus(updated);
      onNotify("ok", next ? m.toasts.launchAtLoginOn : m.toasts.launchAtLoginOff);
    } catch (e: unknown) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setServiceBusy(null);
    }
  };

  const handleInstallTunService = async () => {
    if (serviceBusy) return;
    setServiceBusy("install");
    try {
      onNotify("ok", m.toasts.installServicePrompt);
      const updated = await api.installTunService();
      setServiceStatus(updated);
      await onRefreshAll();
      onNotify("ok", m.toasts.installServiceDone);
    } catch (e: unknown) {
      onError(e instanceof Error ? e.message : String(e));
      api
        .getSystemServiceStatus()
        .then((st) => setServiceStatus(st))
        .catch(() => {});
    } finally {
      setServiceBusy(null);
    }
  };

  const handleUninstallTunService = async () => {
    if (serviceBusy) return;
    setServiceBusy("uninstall");
    try {
      onNotify("ok", m.toasts.uninstallServicePrompt);
      const updated = await api.uninstallTunService();
      setServiceStatus(updated);
      await onRefreshAll();
      onNotify("ok", m.toasts.uninstallServiceDone);
    } catch (e: unknown) {
      onError(e instanceof Error ? e.message : String(e));
      api
        .getSystemServiceStatus()
        .then((st) => setServiceStatus(st))
        .catch(() => {});
    } finally {
      setServiceBusy(null);
    }
  };

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    listen<UpdateProgressPayload>("updater://progress", (ev) => {
      setUpdateProgress(ev.payload);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setCheckedUpToDate(false);
    try {
      const info = await api.checkAppUpdate();
      onUpdateInfoChange(info);
      if (info.has_update) {
        onNotify("ok", fmt(m.toasts.updateAvailable, { version: info.latest_version }));
      } else {
        setCheckedUpToDate(true);
        onNotify("ok", fmt(m.toasts.alreadyLatest, { version: info.current_version }));
      }
    } catch (e: unknown) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleInstallUpdate = async () => {
    setInstallingUpdate(true);
    setUpdateProgress({
      stage: "checking",
      downloaded_bytes: 0,
      total_bytes: updateInfo?.asset_size ?? 0,
      percent: 1,
      message: m.settings.preparingUpdate,
    });
    try {
      await api.downloadAndInstallUpdate();
    } catch (e: unknown) {
      setInstallingUpdate(false);
      setUpdateProgress(null);
      onError(e instanceof Error ? e.message : String(e));
    }
  };

  const saveYaml = async () => {
    try {
      const parsed = await api.saveRawConfig(rawYaml);
      onSavedConfig(parsed);
      onClose();
    } catch (e: unknown) {
      onError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/40 p-6 backdrop-blur-[2px]"
      onClick={() => {
        if (!installingUpdate) onClose();
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="cl-card flex max-h-[88vh] w-full max-w-2xl flex-col overflow-y-auto p-6 text-xs shadow-2xl"
      >
        <div className="mb-5 flex items-center justify-between">
          <h3 className="cl-heading text-lg font-medium">{m.settings.title}</h3>
          <button
            onClick={onClose}
            disabled={installingUpdate}
            className="rounded-lg p-1 opacity-60 hover:opacity-100 disabled:opacity-30"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* App Version & Self-Update Row */}
        <div
          className="mb-5 pb-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium">{m.settings.versionTitle}</span>
                <span
                  className="rounded-md px-2 py-0.5 font-mono text-[11px]"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    color: "var(--text-secondary)",
                  }}
                >
                  v{updateInfo?.current_version ?? "0.1.0-beta.27"}
                </span>
                {checkedUpToDate && !updateInfo?.has_update && (
                  <span className="text-[11px]" style={{ color: "var(--ok-text)" }}>
                    {m.settings.upToDate}
                  </span>
                )}
              </div>
              <div className="mt-0.5" style={{ color: "var(--text-secondary)" }}>
                {m.settings.versionDesc}
              </div>
            </div>

            <button
              type="button"
              onClick={handleCheckUpdate}
              disabled={checkingUpdate || installingUpdate}
              className="cl-btn-secondary flex shrink-0 items-center gap-1.5 px-3 py-1.5"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdate ? "animate-spin" : ""}`} />
              <span>
                {checkingUpdate ? m.settings.checkingUpdate : m.settings.checkUpdate}
              </span>
            </button>
          </div>

          {updateInfo?.has_update && (
            <div
              className="mt-3.5 rounded-xl p-3.5"
              style={{
                backgroundColor: "var(--bg-subtle)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 font-medium">
                    <span style={{ color: "var(--accent)" }}>
                      {fmt(m.settings.newVersionFound, {
                        version: updateInfo.latest_version,
                      })}
                    </span>
                    {updateInfo.asset_size > 0 && (
                      <span
                        className="font-mono text-[11px] font-normal"
                        style={{ color: "var(--text-muted)" }}
                      >
                        {(updateInfo.asset_size / 1_048_576).toFixed(2)} MiB
                      </span>
                    )}
                  </div>
                  <div
                    className="mt-0.5 truncate font-mono text-[11px]"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {fmt(m.settings.installTarget, {
                      path: updateInfo.install_target_path,
                    })}
                  </div>
                </div>

                {updateInfo.can_auto_install && (
                  <button
                    type="button"
                    onClick={handleInstallUpdate}
                    disabled={installingUpdate}
                    className="cl-btn-primary flex shrink-0 items-center gap-1.5 px-3.5 py-1.5"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>
                      {installingUpdate
                        ? m.settings.updating
                        : m.settings.downloadAndInstall}
                    </span>
                  </button>
                )}
              </div>

              {installingUpdate && updateProgress && (
                <div className="mt-3">
                  <div
                    className="h-1.5 w-full overflow-hidden rounded-full"
                    style={{ backgroundColor: "var(--border-subtle)" }}
                  >
                    <div
                      className="h-full rounded-full transition-all duration-150"
                      style={{
                        width: `${Math.max(2, Math.min(100, updateProgress.percent))}%`,
                        backgroundColor: "var(--accent)",
                      }}
                    />
                  </div>
                  <div
                    className="mt-1.5 flex items-center justify-between text-[11px]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <span>{localizeUpdateProgress(updateProgress, locale)}</span>
                    <span className="font-mono tabular-nums">
                      {Math.round(updateProgress.percent)}%
                    </span>
                  </div>
                </div>
              )}

              {!installingUpdate && updateInfo.release_notes.trim() && (
                <pre
                  className="mt-2.5 max-h-24 overflow-y-auto whitespace-pre-wrap font-sans text-[11px] leading-relaxed"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {updateInfo.release_notes.trim()}
                </pre>
              )}
            </div>
          )}
        </div>

        {/* Autostart & Passwordless TUN LaunchDaemon Section */}
        {serviceStatus?.supported && (
          <div
            className="mb-5 space-y-4 pb-5"
            style={{ borderBottom: "1px solid var(--border-subtle)" }}
          >
            {/* Login Autostart */}
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">
                    {m.settings.launchAtLoginTitle}
                  </span>
                  {serviceStatus.launch_at_login && (
                    <span className="cl-pill-ok px-1.5 py-0.5 text-[10px]">
                      {m.settings.enabledBadge}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {m.settings.launchAtLoginDesc}
                </div>
              </div>
              <ClaudeSwitch
                checked={serviceStatus.launch_at_login}
                disabled={
                  installingUpdate ||
                  serviceBusy !== null ||
                  (!serviceStatus.launch_at_login && !serviceStatus.can_install)
                }
                onChange={handleToggleLaunchAtLogin}
              />
            </div>

            {/* Passwordless TUN LaunchDaemon */}
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{m.settings.tunServiceTitle}</span>
                  {serviceStatus.service_running && !serviceStatus.service_needs_repair ? (
                    <span className="cl-pill-ok px-1.5 py-0.5 text-[10px]">
                      {m.settings.serviceRunningRoot}
                    </span>
                  ) : serviceStatus.service_needs_repair ? (
                    <span
                      className="rounded-md px-1.5 py-0.5 text-[10px] font-medium"
                      style={{
                        backgroundColor: "var(--accent-soft, rgba(217,119,87,0.14))",
                        color: "var(--accent)",
                      }}
                    >
                      {m.settings.serviceNeedsRepair}
                    </span>
                  ) : (
                    <span
                      className="rounded-md px-1.5 py-0.5 text-[10px]"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        color: "var(--text-muted)",
                      }}
                    >
                      {m.settings.serviceNotInstalled}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {m.settings.tunServiceDesc}
                </div>
                {!serviceStatus.can_install && serviceStatus.block_reason && (
                  <div className="mt-1.5 text-[11px]" style={{ color: "var(--accent)" }}>
                    {localizeDaemonText(serviceStatus.block_reason, locale)}
                  </div>
                )}
              </div>

              <div className="flex shrink-0 items-center gap-2 pt-0.5">
                {(!serviceStatus.service_installed || serviceStatus.service_needs_repair) && (
                  <button
                    type="button"
                    onClick={handleInstallTunService}
                    disabled={
                      installingUpdate || serviceBusy !== null || !serviceStatus.can_install
                    }
                    className="cl-btn-primary flex items-center gap-1.5 whitespace-nowrap px-3 py-1.5"
                  >
                    <Shield className="h-3.5 w-3.5" />
                    <span>
                      {serviceBusy === "install"
                        ? m.settings.installing
                        : serviceStatus.service_needs_repair
                          ? m.settings.repairAndReinstall
                          : m.settings.installService}
                    </span>
                  </button>
                )}
                {serviceStatus.service_installed && (
                  <button
                    type="button"
                    onClick={handleUninstallTunService}
                    disabled={installingUpdate || serviceBusy !== null}
                    className="cl-btn-secondary whitespace-nowrap px-3 py-1.5"
                  >
                    {serviceBusy === "uninstall"
                      ? m.settings.uninstalling
                      : m.settings.uninstallService}
                  </button>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Language Row (Extensible Multi-Locale Picker) */}
        <div
          className="mb-5 flex items-center justify-between gap-4 pb-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div className="min-w-0">
            <div className="text-sm font-medium">{m.settings.languageTitle}</div>
            <div className="mt-0.5" style={{ color: "var(--text-secondary)" }}>
              {m.settings.languageDesc}
            </div>
          </div>

          <div className="cl-segmented inline-flex shrink-0 text-xs">
            <button
              type="button"
              data-active={languageMode === "system"}
              onClick={() => setLanguageMode("system")}
              className="cl-segmented-item whitespace-nowrap px-3 py-1.5 font-medium"
            >
              {m.settings.languageSystem}
            </button>
            {SUPPORTED_LANGUAGES.map((lang) => (
              <button
                key={lang.id}
                type="button"
                data-active={languageMode === lang.id}
                onClick={() => setLanguageMode(lang.id)}
                className="cl-segmented-item whitespace-nowrap px-3 py-1.5 font-medium"
              >
                {lang.nativeLabel}
              </button>
            ))}
          </div>
        </div>

        {/* Appearance Row */}
        <div
          className="mb-5 flex items-center justify-between gap-4 pb-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div>
            <div className="text-sm font-medium">{m.settings.themeTitle}</div>
            <div className="mt-0.5" style={{ color: "var(--text-secondary)" }}>
              {m.settings.themeDesc}
            </div>
          </div>

          <div className="cl-segmented inline-flex shrink-0 text-xs">
            {(
              [
                { id: "light", label: m.settings.themeLight, icon: Sun },
                { id: "dark", label: m.settings.themeDark, icon: Moon },
                { id: "system", label: m.settings.themeSystem, icon: Monitor },
              ] as const
            ).map((opt) => {
              const Icon = opt.icon;
              return (
                <button
                  key={opt.id}
                  type="button"
                  data-active={themeMode === opt.id}
                  onClick={() => onChangeTheme(opt.id)}
                  className="cl-segmented-item flex items-center gap-1.5 whitespace-nowrap px-3 py-1.5 font-medium"
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{opt.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Latency Display Metric Row */}
        <div
          className="mb-5 flex items-center justify-between gap-4 pb-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div className="min-w-0">
            <div className="text-sm font-medium">{m.settings.latencyTitle}</div>
            <div className="mt-0.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {m.settings.latencyDesc}
            </div>
          </div>

          <div className="cl-segmented inline-flex shrink-0 text-xs">
            {(
              [
                { id: "balanced", label: m.settings.latencyBalanced },
                { id: "real", label: m.settings.latencyReal },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                data-active={latencyMode === opt.id}
                onClick={() => onChangeLatencyMode(opt.id)}
                className="cl-segmented-item whitespace-nowrap px-3.5 py-1.5 font-medium"
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {/* Raw Config YAML */}
        <div className="flex min-h-0 flex-1 flex-col">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-medium">{m.settings.rawConfigTitle}</span>
            {configPath && (
              <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {configPath}
              </span>
            )}
          </div>
          <textarea
            rows={12}
            value={loading ? m.common.loading : rawYaml}
            onChange={(e) => setRawYaml(e.target.value)}
            spellCheck={false}
            className="cl-input min-h-[240px] flex-1 resize-none p-3.5 font-mono text-xs leading-relaxed"
          />
          <div className="mt-4 flex justify-end gap-2">
            <button onClick={onClose} className="cl-btn-secondary px-4 py-2">
              {m.common.close}
            </button>
            <button onClick={saveYaml} className="cl-btn-primary px-4 py-2">
              {m.settings.saveAndReload}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function AddPeerModal({
  detourOptions,
  onClose,
  onImportSmart,
  onCreateManual,
  onError,
}: {
  detourOptions: DetourCandidate[];
  onClose: () => void;
  onImportSmart: (link: string, subName?: string, detour?: string) => Promise<void>;
  onCreateManual: (node: OutboundConfig) => Promise<void>;
  onError: (msg: string) => void;
}) {
  const { m } = useI18n();
  const [mode, setMode] = useState<"link" | "manual">("link");
  const [busy, setBusy] = useState(false);

  const [linkText, setLinkText] = useState("");
  const [subTitle, setSubTitle] = useState("");
  const [detour, setDetour] = useState("");

  const [proto, setProto] = useState<"vless" | "trojan" | "shadowsocks" | "socks5" | "http">(
    "vless"
  );
  const [name, setName] = useState("");
  const [server, setServer] = useState("");
  const [port, setPort] = useState("443");
  const [uuid, setUuid] = useState("");
  const [transport, setTransport] = useState<VlessTransport>("reality");
  const [flow, setFlow] = useState("xtls-rprx-vision");
  const [sni, setSni] = useState("");
  const [pbk, setPbk] = useState("");
  const [sid, setSid] = useState("");
  const [cipher, setCipher] = useState("aes-256-gcm");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const submitLink = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!linkText.trim()) return;
    setBusy(true);
    try {
      await onImportSmart(
        linkText.trim(),
        subTitle.trim() || undefined,
        detour.trim() || undefined
      );
    } catch (err: unknown) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const submitManual = async (e: React.FormEvent) => {
    e.preventDefault();
    const p = Number(port);
    if (!name.trim() || !server.trim() || !p) {
      onError(m.nodeDetail.missingRequiredFields);
      return;
    }
    setBusy(true);
    try {
      const cleanDetour = detour.trim() || undefined;
      let cfg: OutboundConfig;
      if (proto === "vless") {
        cfg = {
          type: "vless",
          name: name.trim(),
          server: server.trim(),
          port: p,
          uuid: uuid.trim(),
          transport,
          flow: flow.trim() || undefined,
          sni: sni.trim() || undefined,
          reality_public_key: pbk.trim() || undefined,
          reality_short_id: sid.trim() || undefined,
          fingerprint: "chrome",
          detour: cleanDetour,
        };
      } else if (proto === "trojan") {
        cfg = {
          type: "trojan",
          name: name.trim(),
          server: server.trim(),
          port: p,
          password,
          sni: sni.trim() || undefined,
          detour: cleanDetour,
        };
      } else if (proto === "shadowsocks") {
        cfg = {
          type: "shadowsocks",
          name: name.trim(),
          server: server.trim(),
          port: p,
          cipher,
          password,
          detour: cleanDetour,
        };
      } else if (proto === "socks5") {
        cfg = {
          type: "socks5",
          name: name.trim(),
          server: server.trim(),
          port: p,
          username: username.trim() || undefined,
          password: password || undefined,
          detour: cleanDetour,
        };
      } else {
        cfg = {
          type: "http",
          name: name.trim(),
          server: server.trim(),
          port: p,
          username: username.trim() || undefined,
          password: password || undefined,
          detour: cleanDetour,
        };
      }
      await onCreateManual(cfg);
    } catch (err: unknown) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/40 p-4 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="cl-card w-full max-w-lg p-6 text-xs shadow-2xl"
      >
        <div className="mb-4 flex items-center justify-between">
          <h3 className="cl-heading text-lg font-medium">{m.addPeer.title}</h3>
          <button
            onClick={onClose}
            className="cl-btn-ghost p-1"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="cl-segmented mb-5 grid grid-cols-2 text-xs">
          <button
            type="button"
            data-active={mode === "link"}
            onClick={() => setMode("link")}
            className="cl-segmented-item py-1.5 font-medium"
          >
            {m.addPeer.tabLink}
          </button>
          <button
            type="button"
            data-active={mode === "manual"}
            onClick={() => setMode("manual")}
            className="cl-segmented-item py-1.5 font-medium"
          >
            {m.addPeer.tabManual}
          </button>
        </div>

        {mode === "link" ? (
          <form onSubmit={submitLink} className="space-y-4">
            <div>
              <label
                className="mb-1.5 block font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.addPeer.linkLabel}
              </label>
              <textarea
                rows={3}
                value={linkText}
                onChange={(e) => setLinkText(e.target.value)}
                placeholder={m.addPeer.linkPlaceholder}
                className="cl-input w-full resize-none p-3 font-mono text-xs"
              />
            </div>
            <div>
              <label
                className="mb-1.5 block font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                {m.addPeer.subNameLabel}
              </label>
              <input
                value={subTitle}
                onChange={(e) => setSubTitle(e.target.value)}
                placeholder={m.addPeer.subNamePlaceholder}
                className="cl-input w-full px-3 py-2"
              />
            </div>
            {detourOptions.length > 0 && (
              <div>
                <label
                  className="mb-1.5 block font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.addPeer.detourLabel}
                </label>
                <select
                  value={detour}
                  onChange={(e) => setDetour(e.target.value)}
                  className="cl-select w-full px-3 py-2 font-mono text-xs"
                >
                  <option value="">{m.outbounds.detourNone}</option>
                  {detourOptions.map((cand) => (
                    <option key={cand.name} value={cand.name}>
                      {cand.name} (
                      {cand.kind === "sub" ? m.common.clashSub : m.common.standaloneNode})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="cl-btn-secondary px-4 py-2"
              >
                {m.common.cancel}
              </button>
              <button
                type="submit"
                disabled={busy}
                className="cl-btn-primary px-4 py-2 disabled:opacity-50"
              >
                {busy ? m.addPeer.importing : m.addPeer.confirmImport}
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={submitManual} className="space-y-3.5">
            <div className="grid grid-cols-12 gap-3">
              <div className="col-span-4">
                <label
                  className="mb-1.5 block whitespace-nowrap font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.addPeer.protocolType}
                </label>
                <select
                  value={proto}
                  onChange={(e) => setProto(e.target.value as typeof proto)}
                  className="cl-select w-full px-3 py-2"
                >
                  <option value="vless">VLESS</option>
                  <option value="trojan">Trojan</option>
                  <option value="shadowsocks">Shadowsocks</option>
                  <option value="socks5">SOCKS5</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div className="col-span-8">
                <label
                  className="mb-1.5 block whitespace-nowrap font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.nodeDetail.nodeName}
                </label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={m.addPeer.nodeNamePlaceholder}
                  className="cl-input w-full px-3 py-2"
                />
              </div>
            </div>

            <div className="grid grid-cols-12 gap-3">
              <div className="col-span-9">
                <label
                  className="mb-1.5 block whitespace-nowrap font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.nodeDetail.serverAddress}
                </label>
                <input
                  value={server}
                  onChange={(e) => setServer(e.target.value)}
                  placeholder={m.addPeer.serverPlaceholder}
                  className="cl-input w-full px-3 py-2 font-mono"
                />
              </div>
              <div className="col-span-3">
                <label
                  className="mb-1.5 block whitespace-nowrap font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.nodeDetail.port}
                </label>
                <input
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  className="cl-input w-full px-3 py-2 font-mono tabular-nums"
                />
              </div>
            </div>

            {proto === "vless" && (
              <div className="space-y-3.5">
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    UUID
                  </label>
                  <input
                    value={uuid}
                    onChange={(e) => setUuid(e.target.value)}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {m.nodeDetail.transport}
                    </label>
                    <select
                      value={transport}
                      onChange={(e) => setTransport(e.target.value as VlessTransport)}
                      className="cl-select w-full px-3 py-2 font-mono"
                    >
                      <option value="reality">reality</option>
                      <option value="tls">tls</option>
                      <option value="ws-tls">ws-tls</option>
                      <option value="ws">ws</option>
                      <option value="tcp">tcp</option>
                    </select>
                  </div>
                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {m.nodeDetail.flow}
                    </label>
                    <input
                      value={flow}
                      onChange={(e) => setFlow(e.target.value)}
                      placeholder="xtls-rprx-vision"
                      className="cl-input w-full px-3 py-2 font-mono"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {m.nodeDetail.sniDomain}
                    </label>
                    <input
                      value={sni}
                      onChange={(e) => setSni(e.target.value)}
                      placeholder="www.apple.com"
                      className="cl-input w-full px-3 py-2 font-mono"
                    />
                  </div>
                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      Short ID (sid)
                    </label>
                    <input
                      value={sid}
                      onChange={(e) => setSid(e.target.value)}
                      placeholder={m.common.optional}
                      className="cl-input w-full px-3 py-2 font-mono"
                    />
                  </div>
                </div>

                {transport === "reality" && (
                  <div>
                    <label
                      className="mb-1.5 block whitespace-nowrap font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      REALITY Public Key (pbk)
                    </label>
                    <input
                      value={pbk}
                      onChange={(e) => setPbk(e.target.value)}
                      placeholder={m.addPeer.publicKeyPlaceholder}
                      className="cl-input w-full px-3 py-2 font-mono"
                    />
                  </div>
                )}
              </div>
            )}

            {proto === "trojan" && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {m.nodeDetail.password}
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {m.addPeer.sniOptional}
                  </label>
                  <input
                    value={sni}
                    onChange={(e) => setSni(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
              </div>
            )}

            {proto === "shadowsocks" && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {m.nodeDetail.cipher}
                  </label>
                  <select
                    value={cipher}
                    onChange={(e) => setCipher(e.target.value)}
                    className="cl-select w-full px-3 py-2 font-mono"
                  >
                    <option value="aes-256-gcm">aes-256-gcm</option>
                    <option value="aes-128-gcm">aes-128-gcm</option>
                    <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
                  </select>
                </div>
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {m.nodeDetail.password}
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
              </div>
            )}

            {(proto === "socks5" || proto === "http") && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {m.nodeDetail.usernameOptional}
                  </label>
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label
                    className="mb-1.5 block whitespace-nowrap font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {m.nodeDetail.passwordOptional}
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="cl-input w-full px-3 py-2 font-mono"
                  />
                </div>
              </div>
            )}

            {detourOptions.length > 0 && (
              <div>
                <label
                  className="mb-1.5 block font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {m.addPeer.detourLabel}
                </label>
                <select
                  value={detour}
                  onChange={(e) => setDetour(e.target.value)}
                  className="cl-select w-full px-3 py-2 font-mono text-xs"
                >
                  <option value="">{m.outbounds.detourNone}</option>
                  {detourOptions.map((cand) => (
                    <option key={cand.name} value={cand.name}>
                      {cand.name} (
                      {cand.kind === "sub" ? m.common.clashSub : m.common.standaloneNode})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="cl-btn-secondary px-4 py-2"
              >
                {m.common.cancel}
              </button>
              <button
                type="submit"
                disabled={busy}
                className="cl-btn-primary px-4 py-2 disabled:opacity-50"
              >
                {m.addPeer.saveNode}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
