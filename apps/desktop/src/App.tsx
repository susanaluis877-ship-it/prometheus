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
  formatLatencyTooltip,
  LATENCY_MODE_EVENT,
  LATENCY_MODE_STORAGE_KEY,
  pickLatencyMs,
  readStoredLatencyMode,
} from "./latency";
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
type ConnStatusFilter = "all" | "active" | "closed" | "failed";
type ThemeMode = "light" | "dark" | "system";
type SelectedPeer = { kind: "sub"; id: string } | { kind: "node"; name: string };

const THEME_STORAGE_KEY = "prometheus-theme";

const COUNTRY_LABELS: Record<string, string> = {
  HK: "香港",
  TW: "台湾",
  JP: "日本",
  SG: "新加坡",
  KR: "韩国",
  US: "美国",
  CA: "加拿大",
  GB: "英国",
  DE: "德国",
  FR: "法国",
  NL: "荷兰",
  IT: "意大利",
  CH: "瑞士",
  RU: "俄罗斯",
  UA: "乌克兰",
  TR: "土耳其",
  AU: "澳大利亚",
  IN: "印度",
  MY: "马来西亚",
  TH: "泰国",
  VN: "越南",
  PH: "菲律宾",
  ID: "印尼",
  BR: "巴西",
  KZ: "哈萨克",
  CN: "中国",
};

function formatCountry(cc?: string | null): string {
  if (!cc) return "";
  const up = cc.toUpperCase();
  return COUNTRY_LABELS[up] ? `${COUNTRY_LABELS[up]} · ${up}` : up;
}

function countryNameShort(cc: string): string {
  const up = cc.toUpperCase();
  if (up === "OTHER") return "其他";
  return COUNTRY_LABELS[up] ?? up;
}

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
  latencyMode: LatencyDisplayMode = "balanced"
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
      label: countryNameShort(code),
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

function formatSubRuleTargetLabel(ir: SubInternalRule): string {
  if (ir.target === "AUTO") return "全订阅 · 自动最快";
  if (ir.target.startsWith("REGION:")) {
    const cc = ir.target.slice("REGION:".length).toUpperCase();
    return `${countryNameShort(cc)} (${cc}) · 自动最快`;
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

function getProcessDisplayName(key: string): string {
  return key === UNKNOWN_PROCESS_KEY ? "未知 / 系统进程" : key;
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

interface ParsedTopRule {
  kind: string;
  pattern: string;
  target: string;
  noResolve: boolean;
  isFinal: boolean;
}

function parseTopRule(raw: string): ParsedTopRule {
  const parts = raw.split(",").map((p) => p.trim());
  const rawKind = parts[0] ?? "DOMAIN-SUFFIX";
  const isFinal = rawKind === "FINAL" || rawKind === "MATCH";
  if (isFinal) {
    return {
      kind: "FINAL",
      pattern: "",
      target: parts[1] ?? "DIRECT",
      noResolve: false,
      isFinal: true,
    };
  }
  const noResolve =
    parts.length >= 4 && parts[parts.length - 1].toLowerCase() === "no-resolve";
  const target = noResolve
    ? parts[parts.length - 2] ?? "DIRECT"
    : parts[parts.length - 1] ?? "DIRECT";
  return {
    kind: rawKind,
    pattern: parts[1] ?? "",
    target,
    noResolve,
    isFinal: false,
  };
}

function formatTopRule(parsed: ParsedTopRule): string {
  if (parsed.isFinal) {
    return `FINAL,${parsed.target.trim()}`;
  }
  const base = `${parsed.kind.trim()},${parsed.pattern.trim()},${parsed.target.trim()}`;
  const isCidr = parsed.kind === "IP-CIDR" || parsed.kind === "IP-CIDR6";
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

function getConnectionStatusMeta(status: string): {
  label: string;
  dotColor: string;
  textColor: string;
  pillClass: string;
  pulse: boolean;
} {
  switch (status) {
    case "active":
      return {
        label: "活跃中",
        dotColor: "var(--ok-text)",
        textColor: "var(--ok-text)",
        pillClass: "cl-pill-ok",
        pulse: true,
      };
    case "connecting":
      return {
        label: "握手中",
        dotColor: "var(--accent)",
        textColor: "var(--accent-text)",
        pillClass: "cl-pill-accent",
        pulse: true,
      };
    case "rejected":
      return {
        label: "已拦截",
        dotColor: "var(--danger-text)",
        textColor: "var(--danger-text)",
        pillClass: "cl-pill-danger",
        pulse: false,
      };
    case "error":
      return {
        label: "失败",
        dotColor: "var(--danger-text)",
        textColor: "var(--danger-text)",
        pillClass: "cl-pill-danger",
        pulse: false,
      };
    default:
      return {
        label: "已关闭",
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

function formatMatchedRuleShort(rawRule: string): string {
  const trimmed = rawRule.trim();
  if (trimmed.startsWith("[内置]")) {
    if (trimmed.includes("PRIVATE-NET")) return "内置 · 局域网直连";
    if (trimmed.includes("CATEGORY-ADS")) return "内置 · 广告拦截";
    if (trimmed.includes("APPLE-CN")) return "内置 · Apple大陆直连";
    if (trimmed.includes("GEOSITE,CN")) return "内置 · 大陆域名直连";
    if (trimmed.includes("GEOIP,CN")) return "内置 · 大陆IP直连";
    if (trimmed.includes("PROTOCOL,QUIC")) return "内置 · QUIC阻断";
    return trimmed;
  }
  if (trimmed.startsWith("FINAL,") || trimmed.startsWith("MATCH,")) {
    return "FINAL · 默认兜底";
  }
  if (trimmed.startsWith("LOOPBACK")) {
    return "LOOPBACK · 本机直连";
  }
  if (trimmed.startsWith("PROXY-SERVER-BYPASS")) {
    return "BYPASS · 节点地址保护";
  }
  if (trimmed.startsWith("STALE-FAKEIP")) {
    return "FAKE-IP · 快速重解析";
  }
  if (trimmed === "MODE:GLOBAL") return "全局代理模式";
  if (trimmed === "MODE:DIRECT") return "全局直连模式";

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
  title: string;
  expr: string;
  target: "DIRECT" | "REJECT";
  description: string;
}> = [
  {
    key: "private_direct",
    priority: 1,
    title: "局域网与私有地址直连",
    expr: "PRIVATE-NET",
    target: "DIRECT",
    description: "覆盖内网私有网段与 .local 域名，保障局域网设备、NAS 与路由器直连互通",
  },
  {
    key: "reject_ads",
    priority: 2,
    title: "广告与追踪域名拦截",
    expr: "GEOSITE,CATEGORY-ADS",
    target: "REJECT",
    description: "在连接建立前静默阻断常见网页广告、移动 SDK 埋点与遥测追踪域名",
  },
  {
    key: "apple_cn_direct",
    priority: 3,
    title: "Apple 大陆 CDN 服务直连",
    expr: "GEOSITE,APPLE-CN",
    target: "DIRECT",
    description: "加速 App Store 与系统更新下载，不影响 Apple Intelligence 等海外服务",
  },
  {
    key: "geosite_cn_direct",
    priority: 4,
    title: "中国大陆常见域名直连",
    expr: "GEOSITE,CN",
    target: "DIRECT",
    description: "匹配 .cn 及大陆权威白名单域名（零 DNS 查询），其余域名交由自定义规则",
  },
  {
    key: "geoip_cn_direct",
    priority: 5,
    title: "中国大陆 IP 网段直连",
    expr: "GEOIP,CN · no-resolve",
    target: "DIRECT",
    description: "仅对纯 IP 请求匹配大陆网段，对域名请求绝不触发本地 DNS 解析",
  },
  {
    key: "block_quic",
    priority: 6,
    title: "QUIC (UDP 443) 阻断降级",
    expr: "PROTOCOL,QUIC",
    target: "REJECT",
    description: "TUN 模式下拦截 UDP 443 握手，促使浏览器平滑回退至受控的 TCP HTTPS",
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

  // Top-Level Rules Sub-Tab (`custom` vs `builtin`), Composer & Collapsible Tester
  const [rulesSubTab, setRulesSubTab] = useState<"custom" | "builtin">("custom");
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
      const [st, cfg, evts] = await Promise.all([
        api.getStatus(),
        api.getConfig(),
        api.getEvents(),
      ]);
      setStatus(st);
      setConfig(cfg);
      setEvents(evts);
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
    let ws: WebSocket | null = null;
    let closedByUnmount = false;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let unlistenClosing: (() => void) | null = null;

    listen("prometheus-daemon-closing", () => {
      if (retryTimer) clearTimeout(retryTimer);
      ws?.close();
    })
      .then((fn) => {
        unlistenClosing = fn;
      })
      .catch(() => {});

    const connectWs = () => {
      ws = new WebSocket(DAEMON_WS);
      ws.onopen = () => {
        setWsConnected(true);
        // Always sync authoritative `AppConfig` whenever daemon starts / reconnects!
        Promise.all([api.getStatus(), api.getConfig(), api.getEvents()])
          .then(([st, cfg, evts]) => {
            setStatus(st);
            setConfig(cfg);
            setEvents(evts);
          })
          .catch(() => {});
      };
      ws.onmessage = (ev) => {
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
        setWsConnected(false);
        if (!closedByUnmount) {
          retryTimer = setTimeout(() => {
            api
              .ensureDaemon()
              .catch(() => {})
              .finally(() => {
                if (!closedByUnmount) connectWs();
              });
          }, 1200);
        }
      };
      ws.onerror = () => ws?.close();
    };

    connectWs();
    return () => {
      closedByUnmount = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (unlistenClosing) unlistenClosing();
      ws?.close();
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
          label: getProcessDisplayName(key),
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
  }, [connections, processSpeedMap]);

  const selectedProcessSummary = useMemo<ProcessTrafficSummary | null>(() => {
    if (connProcessFilter === "all") return null;
    const found = processSummaries.find((p) => p.key === connProcessFilter);
    if (found) return found;
    return {
      key: connProcessFilter,
      label: getProcessDisplayName(connProcessFilter),
      samplePath: null,
      totalCount: 0,
      activeCount: 0,
      uploadBytes: 0,
      downloadBytes: 0,
      totalBytes: 0,
      upBps: 0,
      downBps: 0,
    };
  }, [connProcessFilter, processSummaries]);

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

  const connCounts = useMemo(() => {
    let active = 0;
    let closed = 0;
    let failed = 0;
    for (const c of processScopedConnections) {
      if (isConnectionLive(c.status)) active += 1;
      else if (c.status === "error" || c.status === "rejected") failed += 1;
      else closed += 1;
    }
    return { all: processScopedConnections.length, active, closed, failed };
  }, [processScopedConnections]);

  const filteredConnections = useMemo(() => {
    const q = connFilter.trim().toLowerCase();
    return processScopedConnections.filter((c) => {
      if (connStatusFilter === "active" && !isConnectionLive(c.status)) return false;
      if (connStatusFilter === "closed" && c.status !== "closed") return false;
      if (
        connStatusFilter === "failed" &&
        c.status !== "error" &&
        c.status !== "rejected"
      ) {
        return false;
      }
      if (!q) return true;
      return (
        c.destination.toLowerCase().includes(q) ||
        (c.resolved_ip ?? "").toLowerCase().includes(q) ||
        c.outbound.toLowerCase().includes(q) ||
        c.matched_rule.toLowerCase().includes(q) ||
        (c.process_name ?? "").toLowerCase().includes(q) ||
        (c.process_path ?? "").toLowerCase().includes(q) ||
        (c.error_message ?? "").toLowerCase().includes(q) ||
        getConnectionStatusMeta(c.status).label.includes(q)
      );
    });
  }, [processScopedConnections, connFilter, connStatusFilter]);

  const handleCloseConnection = useCallback(
    async (conn: ConnectionRecord) => {
      if (closingConnId === conn.id) return;
      setClosingConnId(conn.id);
      try {
        const res = await api.closeConnection(conn.id);
        const host = splitDestinationHostPort(conn.destination).host;
        if (res.closed) {
          notify("ok", `已断开连接 ${host}`);
        } else {
          notify("ok", `连接 ${host} 已结束`);
        }
      } catch (e: unknown) {
        notify("err", e instanceof Error ? e.message : String(e));
      } finally {
        setClosingConnId(null);
      }
    },
    [closingConnId, notify]
  );

  const handleCloseProcessConnections = useCallback(
    async (procKey: string, procLabel: string) => {
      if (closingProcessConns) return;
      const targets = connections.filter(
        (c) => getConnProcessKey(c) === procKey && isConnectionLive(c.status)
      );
      if (targets.length === 0) {
        notify("ok", `${procLabel} 当前没有活跃连接`);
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
            ? `已断开 ${procLabel} 的 ${closedCount} 条活动连接`
            : `${procLabel} 的活动连接已结束`
        );
      } catch (e: unknown) {
        notify("err", e instanceof Error ? e.message : String(e));
      } finally {
        setClosingProcessConns(false);
      }
    },
    [closingProcessConns, connections, notify]
  );

  const handleCloseAllConnections = useCallback(async () => {
    if (closingAllConns) return;
    setClosingAllConns(true);
    try {
      const res = await api.closeAllConnections();
      notify(
        "ok",
        res.closed_count > 0
          ? `已断开 ${res.closed_count} 条活动连接`
          : "当前没有正在活动的连接"
      );
    } catch (e: unknown) {
      notify("err", e instanceof Error ? e.message : String(e));
    } finally {
      setClosingAllConns(false);
    }
  }, [closingAllConns, notify]);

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
        next ? `已开启局域网连接${addrHint}` : "已关闭局域网连接（仅限本机访问）"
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
          notify(
            "ok",
            next ? "已开启局域网连接" : "已关闭局域网连接（仅限本机访问）"
          );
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
      notify("ok", next ? "已开启系统代理" : "已关闭系统代理");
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
      notify("ok", targetEnabled ? "TUN 模式已启动" : "TUN 模式已关闭");
    } catch (e: unknown) {
      if (e instanceof ApiClientError && e.code === "REQUIRES_ROOT" && targetEnabled) {
        try {
          notify("ok", "请在授权窗口输入管理员密码以创建 utun 网卡...");
          await api.elevateDaemonForTun();
          await refreshAll();
          notify("ok", "已提权并开启 TUN 模式");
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
      const loc = res.country_code ? ` · ${formatCountry(res.country_code)}` : "";
      const shownMs =
        latencyMode === "real" ? res.real_latency_ms ?? res.latency_ms : res.latency_ms;
      const dualNote =
        res.real_latency_ms != null
          ? latencyMode === "real"
            ? ` (平衡 ${res.latency_ms} ms)`
            : ` (真实 ${res.real_latency_ms} ms)`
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
      notify("ok", `已移除「${name}」`);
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
      notify("err", "节点名称不能为空");
      return;
    }
    const saved = await api.upsertOutbound(originalName, updatedNode);
    setConfig(saved);
    setEvents(await api.getEvents());
    setOpenedPeer({ kind: "node", name: newName });
    notify("ok", `已保存节点「${newName}」配置`);
  };

  const handleSubDetourChange = async (subId: string, detour: string | null) => {
    try {
      setConfig(await api.setSubscriptionDetour(subId, detour));
      setEvents(await api.getEvents());
      notify(
        "ok",
        detour ? `已设置前置跳板为「${detour}」` : "已关闭前置跳板（恢复本地直连）"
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
      const item = BUILTIN_RULE_ITEMS.find((x) => x.key === key);
      if (item) {
        notify("ok", `${next[key] ? "已开启" : "已关闭"}内置规则「${item.title}」`);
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
        `权威规则库已更新并校验通过（大陆域名 ${dbStatus.geosite_cn_count.toLocaleString()} 条 · 大陆网段 ${dbStatus.geoip_cn_count.toLocaleString()} 条）`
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
      notify("ok", `前置跳板「${evt.failed_node}」已恢复连通，熔断冷却已解除`);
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
      notify("ok", `已同步「${summary.subscription.name}」(${summary.imported_nodes} 个节点)`);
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
      notify("ok", `已移除订阅「${subName}」`);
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
        `探测完成：${okCount}/${Object.keys(res.results).length} 可用${
          res.winner ? ` · 最快 ${res.winner}` : ""
        }`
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
      notify("ok", "已添加订阅内部二次规则");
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
    const finalIdx = rules.findIndex(
      (r) => r.trim().startsWith("FINAL,") || r.trim().startsWith("MATCH,")
    );
    if (finalIdx >= 0) rules.splice(finalIdx, 0, formatted);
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
      if (p.isFinal) return true;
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
          stage2ToastSuffix = ` → ${formatSubRuleTargetLabel(newIr)}`;
        } else if (filteredSubRules.length !== (targetSub.internal_rules ?? []).length) {
          latestCfg = await api.saveSubscriptionRules(stage2.subId, filteredSubRules);
        }
      }
    }

    setConfig(latestCfg);
    notify("ok", `已置顶生效：${formatted}${stage2ToastSuffix}`);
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
    setEditingRuleIdx(index);
    setEditRuleIsFinal(parsed.isFinal);
    setEditRuleKind(parsed.kind);
    setEditRulePattern(parsed.pattern);
    setEditRuleTarget(
      topLevelTargets.includes(parsed.target) ? parsed.target : "DIRECT"
    );
    setEditRuleNoResolve(parsed.noResolve);
  };

  const handleCancelEditRule = () => {
    setEditingRuleIdx(null);
  };

  const handleSaveEditRule = async (index: number) => {
    if (!config) return;
    if (!editRuleIsFinal && !editRulePattern.trim()) {
      notify("err", "规则匹配内容不能为空");
      return;
    }
    const formatted = formatTopRule({
      kind: editRuleKind,
      pattern: editRulePattern,
      target: editRuleTarget,
      noResolve: editRuleNoResolve,
      isFinal: editRuleIsFinal,
    });
    const rules = [...config.rules];
    rules[index] = formatted;
    try {
      setConfig(await api.saveCustomRules(rules));
      setEditingRuleIdx(null);
      notify("ok", editRuleIsFinal ? `已更新兜底路由为「${editRuleTarget}」` : "规则已更新");
    } catch (err: unknown) {
      notify("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteRule = async (index: number) => {
    if (!config) return;
    if (parseTopRule(config.rules[index] ?? "").isFinal) return;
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
      notify("ok", `已换绑至「${chosen}」并恢复放行`);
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
        notify("ok", `已开启同国家自动容灾，当前由「${res.chosen_backup}」接管`);
      } else {
        notify("err", "已开启同国家容灾策略，但暂无同地区可用节点");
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
                { id: "overview", label: "概览", icon: Layers },
                { id: "outbounds", label: "节点与订阅", icon: Server },
                { id: "rules", label: "分流规则", icon: Route },
                { id: "activity", label: "连接动态", icon: Activity },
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
                <span>{wsConnected ? "引擎运行中" : "正在重连..."}</span>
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
                <span>偏好与配置</span>
              </span>
              {updateInfo?.has_update && (
                <span
                  className="rounded-full px-1.5 py-0.5 text-[10px] font-medium leading-none"
                  style={{
                    backgroundColor: "var(--accent-soft)",
                    color: "var(--accent)",
                  }}
                >
                  新版本
                </span>
              )}
            </button>

            <button
              onClick={() => setShowEventsDrawer(true)}
              className="cl-btn-ghost relative p-2"
              title="容灾事件记录"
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
                  <h2 className="cl-heading text-2xl font-medium">网络概览</h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                    本地混合代理监听于{" "}
                    <code className="font-mono">
                      {status?.bind_address ?? (effectiveAllowLan ? "0.0.0.0" : "127.0.0.1")}:
                      {status?.mixed_port ?? 7890}
                    </code>
                    {effectiveAllowLan && status?.lan_ip ? (
                      <>
                        {" · 局域网 "}
                        <code className="font-mono">
                          {status.lan_ip}:{status.mixed_port}
                        </code>
                      </>
                    ) : null}
                    {status?.physical_interface ? ` · 物理出站网卡 ${status.physical_interface}` : ""}
                  </p>
                </div>
                {status?.is_root && (
                  <span className="cl-pill-ok shrink-0 px-2 py-0.5 text-[11px]">
                    Root 已授权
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
                            链式代理跳板降级告警 ·{" "}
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
                            已降级直连 {evt.blocked_hits} 次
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
                            ? "正在探测跳板..."
                            : `探测并恢复跳板 (${evt.failed_node})`}
                        </button>
                        <button
                          onClick={() => handleDismissEvent(evt.id)}
                          className="cl-btn-secondary whitespace-nowrap px-3 py-1.5"
                        >
                          已知晓
                        </button>
                      </div>
                    </div>
                  );
                }

                const sub = subscriptions.find((s) => s.id === evt.subscription_id);
                const evtGroups = sub
                  ? groupSubNodesByRegion(sub, status?.node_telemetry, latencyMode)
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
                          订阅「{evt.subscription_name}」节点下线保护 ·{" "}
                          <code className="font-mono">{evt.rule_expr}</code>
                        </span>
                      </div>
                      {evt.blocked_hits > 0 && (
                        <span className="cl-pill-danger shrink-0 whitespace-nowrap px-2 py-0.5 font-mono text-[10px]">
                          已拦截 {evt.blocked_hits} 次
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
                          自动选同国家节点
                          {evt.expected_country ? ` (${evt.expected_country})` : ""}
                        </button>
                        <select
                          value={curSelect}
                          onChange={(e) =>
                            setRebindChoices((p) => ({ ...p, [evt.id]: e.target.value }))
                          }
                          className="cl-select max-w-[240px] px-2.5 py-1.5"
                        >
                          <option value="AUTO">自动最快 (AUTO)</option>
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
                          换绑此节点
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
                      <div className="text-sm font-medium">路由模式</div>
                      <div
                        className="mt-0.5 text-xs"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        决定入站请求如何分发至顶层订阅项目或自建节点
                      </div>
                    </div>

                    <div className="cl-segmented flex text-xs">
                      {(
                        [
                          { id: "rule", label: "规则分流" },
                          { id: "global", label: "全局代理" },
                          { id: "direct", label: "全局直连" },
                        ] as const
                      ).map((m) => (
                        <button
                          key={m.id}
                          data-active={status?.mode === m.id}
                          onClick={() => handleModeChange(m.id)}
                          className="cl-segmented-item whitespace-nowrap px-3.5 py-1.5 font-medium"
                        >
                          {m.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {status?.mode === "global" && (
                    <div
                      className="mt-4 flex items-center justify-between pt-3.5 text-xs"
                      style={{ borderTop: "1px solid var(--border-subtle)" }}
                    >
                      <span style={{ color: "var(--text-secondary)" }}>全局指定出口</span>
                      <select
                        value={status.selected_global ?? ""}
                        onChange={(e) => handleModeChange("global", e.target.value || null)}
                        className="cl-select px-3 py-1.5 text-xs"
                      >
                        {outbounds.map((o) => (
                          <option key={o.name} value={o.name}>
                            {o.name} (自建)
                          </option>
                        ))}
                        {subscriptions.map((s) => (
                          <option key={s.id} value={s.name}>
                            {s.name} (订阅)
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
                    <div className="text-sm font-medium">系统代理</div>
                    <div
                      className="mt-0.5 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      自动配置 macOS 系统 HTTP、HTTPS 与 SOCKS5 代理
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
                      <span>TUN 虚拟网卡</span>
                      {status?.tun_interface && (
                        <span className="cl-pill-ok px-1.5 py-0.5 font-mono text-[10px]">
                          {status.tun_interface}
                        </span>
                      )}
                      {status?.service_mode && status?.is_root ? (
                        <span className="cl-pill-ok px-1.5 py-0.5 text-[10px]">
                          免密服务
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
                          title="前往设置一次性安装 macOS 后台免密服务，之后开关 TUN 与重启均无需再输密码"
                        >
                          配置免密服务 →
                        </button>
                      )}
                    </div>
                    <div
                      className="mt-0.5 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      通过 utun 与 Fake-IP 透明接管全局流量（开启时自动关闭 IPv6 防绕流，关闭时自动恢复）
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
                      <span>接受局域网连接</span>
                      {effectiveAllowLan && status?.lan_ip && (
                        <button
                          type="button"
                          onClick={() => {
                            const endpoint = `${status.lan_ip}:${status.mixed_port}`;
                            navigator.clipboard?.writeText(endpoint).catch(() => {});
                            notify("ok", `已复制局域网代理地址 ${endpoint}`);
                          }}
                          className="cl-pill-ok inline-flex items-center gap-1 px-2 py-0.5 font-mono text-[10.5px] transition hover:opacity-80"
                          title="点击复制局域网 HTTP / SOCKS5 代理地址"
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
                        ? `已监听 0.0.0.0:${status?.mixed_port ?? 7890}，局域网内其他设备可通过 HTTP / SOCKS5 代理接入`
                        : "仅允许本机 (127.0.0.1) 访问；开启后将监听 0.0.0.0 供同一局域网设备共用代理"}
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
                      活跃连接{" "}
                      <strong
                        className="ml-1 font-mono font-semibold tabular-nums"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {status?.traffic.active_connections ?? 0}
                      </strong>
                    </span>
                    <span>
                      累计上传{" "}
                      <strong
                        className="ml-1 font-mono font-semibold tabular-nums"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {formatBytes(status?.traffic.upload_total ?? 0)}
                      </strong>
                    </span>
                    <span>
                      累计下载{" "}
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
                    <span>查看实时连接</span>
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
                    notify("ok", `已复制${label}`);
                  }}
                  onError={(m) => notify("err", m)}
                />
              ) : activeSub ? (
                /* LEVEL 2A: FULL-WIDTH SUBSCRIPTION PROJECT WORKSPACE */
                (() => {
                  const regionGroups = groupSubNodesByRegion(
                    activeSub,
                    status?.node_telemetry,
                    latencyMode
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
                      countryNameShort(item.countryCode).toLowerCase().includes(q) ||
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
                          <span>返回节点与订阅</span>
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
                            <span>同步订阅</span>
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
                                ? "探测中..."
                                : "全量测速与归属地"}
                            </span>
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              handleDeleteSubscription(activeSub.id, activeSub.name)
                            }
                            className="cl-btn-secondary px-2.5 py-1.5 text-xs"
                            style={{ color: "var(--danger-text)" }}
                            title="删除此订阅"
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
                            <span>{activeSub.nodes.length} 个内部节点</span>
                            <span>·</span>
                            <span>
                              覆盖{" "}
                              {regionGroups.filter((g) => g.code !== "OTHER").length}{" "}
                              个国家/地区
                            </span>
                            {totalBytes > 0 && (
                              <>
                                <span>·</span>
                                <span className="font-mono tabular-nums">
                                  已用 {formatBytes(usedBytes)} / {formatBytes(totalBytes)}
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
                              前置跳板
                            </span>
                            <select
                              value={activeSub.detour ?? ""}
                              onChange={(e) =>
                                handleSubDetourChange(
                                  activeSub.id,
                                  e.target.value || null
                                )
                              }
                              title="链式代理：先通过所选一等公民节点或订阅建立前置隧道，跳板不可达时自动降级直连并告警"
                              className="cl-select max-w-[200px] truncate px-2.5 py-1.5 text-xs font-medium"
                            >
                              <option value="">无（本地直连）</option>
                              {validSubDetours.map((cand) => (
                                <option key={cand.name} value={cand.name}>
                                  {cand.name} ({cand.kind === "sub" ? "订阅" : "节点"})
                                </option>
                              ))}
                            </select>
                          </div>

                          <div className="flex items-center gap-2">
                            <span
                              className="shrink-0 whitespace-nowrap"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              默认出口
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
                                自动最快 (
                                {status?.sub_active_defaults?.[activeSub.id] ?? "URL-Test"}
                                )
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
                              内部节点 ({activeSub.nodes.length})
                            </button>
                            <button
                              type="button"
                              data-active={subDetailTab === "rules"}
                              onClick={() => setSubDetailTab("rules")}
                              className="cl-segmented-item whitespace-nowrap px-4 py-1.5 font-medium"
                            >
                              二次分流规则 ({activeSub.internal_rules?.length ?? 0})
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
                                placeholder="搜索节点、地区或落地 IP..."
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
                                全部 {activeSub.nodes.length}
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
                                      ? "收起地区 ▴"
                                      : `+${hiddenRegionCount} 更多地区 ▾`}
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
                                          {countryNameShort(countryCode)}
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
                                          当前默认
                                        </span>
                                      )}
                                    </div>

                                    <div className="flex shrink-0 items-center gap-3 whitespace-nowrap">
                                      {exitIp && (
                                        <span
                                          className="font-mono text-[11px] tabular-nums"
                                          style={{ color: "var(--text-muted)" }}
                                        >
                                          落地 {exitIp}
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
                                          设为默认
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
                                        title={formatLatencyTooltip(item.telemetry)}
                                        className={`w-[68px] shrink-0 whitespace-nowrap py-1 text-center font-mono text-[11px] tabular-nums ${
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
                                          ? "不可达"
                                          : "测速"}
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
                                  当前筛选条件下没有匹配的节点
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
                                  placeholder="输入匹配域名、CIDR 或本地进程路径 (如 claude.ai)..."
                                  className="min-w-0 bg-transparent px-2 py-1.5 font-mono outline-none"
                                />

                                <button
                                  type="submit"
                                  className="cl-btn-primary whitespace-nowrap py-1.5 text-center"
                                >
                                  添加规则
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
                                  尚未添加二次规则，进入「{activeSub.name}
                                  」的流量将全部走默认出口
                                </div>
                              ) : (
                                <div className="divide-y">
                                  {activeSub.internal_rules?.map((ir, rIdx) => {
                                    const isRegionRule =
                                      ir.target.startsWith("REGION:") ||
                                      ir.target === "AUTO";
                                    return (
                                      <div
                                        key={ir.id}
                                        className="group grid grid-cols-[28px_132px_minmax(0,1fr)_180px_92px] items-center gap-3 px-4 py-2.5 text-xs"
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
                                          title={formatSubRuleTargetLabel(ir)}
                                        >
                                          {formatSubRuleTargetLabel(ir)}
                                        </span>

                                        <div className="flex items-center justify-end gap-1 whitespace-nowrap">
                                          {isRegionRule ? (
                                            <span className="cl-pill-ok whitespace-nowrap px-1.5 py-0.5 text-[10px]">
                                              自动切换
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
                                                ? "同国容灾"
                                                : "下线阻断"}
                                            </button>
                                          )}
                                          <button
                                            type="button"
                                            onClick={() =>
                                              handleDeleteSubInternalRule(ir.id)
                                            }
                                            className="rounded p-1 opacity-0 transition group-hover:opacity-65 hover:!opacity-100"
                                            style={{ color: "var(--danger-text)" }}
                                            title="删除规则"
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
                      <h2 className="cl-heading text-2xl font-medium">节点与订阅</h2>
                      <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                        管理顶层订阅项目与自建独立节点，点击任意卡片或节点即可进入全宽配置页
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setShowAddModal(true)}
                      className="cl-btn-primary flex shrink-0 items-center gap-1.5 whitespace-nowrap px-3.5 py-2 text-xs"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>添加节点 / 订阅</span>
                    </button>
                  </header>

                  {subscriptions.length === 0 && outbounds.length === 0 ? (
                    <div className="cl-card py-16 text-center">
                      <p className="text-sm font-medium">暂无出站节点或订阅</p>
                      <p
                        className="mt-1 text-xs"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        点击右上角粘贴 Clash 订阅链接或单节点分享链接即可使用
                      </p>
                    </div>
                  ) : (
                    <>
                      {/* Section A: Subscription Projects */}
                      {subscriptions.length > 0 && (
                        <section className="space-y-2.5">
                          <div className="flex items-center justify-between px-0.5 text-xs font-medium">
                            <span style={{ color: "var(--text-secondary)" }}>
                              订阅项目 ({subscriptions.length})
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
                                latencyMode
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
                                          {sub.nodes.length} 节点
                                        </span>
                                        {ruleCount > 0 && (
                                          <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                            {ruleCount} 条二次规则
                                          </span>
                                        )}
                                        {sub.detour && (
                                          <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                            前置跳板 · {sub.detour}
                                          </span>
                                        )}
                                      </div>

                                      <div
                                        className="mt-1.5 font-mono text-[11.5px]"
                                        style={{ color: "var(--text-secondary)" }}
                                      >
                                        默认出口：
                                        {sub.default_mode === "auto-fastest"
                                          ? `自动最快 · ${activeDef ?? "-"}`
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
                                        title="同步更新订阅"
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
                                        title="删除订阅"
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
                                          +{subRegions.length - 6} 个地区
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
                                          流量已用 {formatBytes(used)} /{" "}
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
                              自建独立节点 ({outbounds.length})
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
                                          {formatCountry(cc)}
                                        </span>
                                      )}
                                      {node.detour && (
                                        <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px]">
                                          前置跳板 · {node.detour}
                                        </span>
                                      )}
                                    </div>

                                    <div
                                      className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]"
                                      style={{ color: "var(--text-muted)" }}
                                    >
                                      <span>
                                        入口 {node.server}:{node.port}
                                      </span>
                                      {exitIp && <span>· 落地 {exitIp}</span>}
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
                                      title={formatLatencyTooltip(tel)}
                                      className={`whitespace-nowrap px-2.5 py-1 font-mono text-[11px] tabular-nums ${
                                        ms != null ? "cl-pill-ok" : "cl-pill hover:opacity-80"
                                      }`}
                                    >
                                      {isTesting
                                        ? "测速中..."
                                        : ms != null
                                        ? `${ms} ms`
                                        : "测速"}
                                    </button>

                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        handleDeleteStandaloneNode(node.name);
                                      }}
                                      className="cl-btn-ghost p-1.5 opacity-0 group-hover:opacity-100"
                                      style={{ color: "var(--danger-text)" }}
                                      title="删除节点"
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
              VIEW 3: TOP-LEVEL ROUTING RULES (Claude Projects / Capabilities Paradigm)
             ============================================================== */}
          {tab === "rules" && (
            <div className="mx-auto w-full max-w-4xl space-y-4 pt-2">
              <header className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="cl-heading text-2xl font-medium">分流规则</h2>
                  <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                    匹配顺序：本机回环 → 内置规则 → 自定义规则 → 兜底路由
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <div className="cl-segmented inline-flex text-xs">
                    <button
                      type="button"
                      data-active={rulesSubTab === "custom"}
                      onClick={() => setRulesSubTab("custom")}
                      className="cl-segmented-item whitespace-nowrap px-3.5 py-1.5 font-medium"
                    >
                      自定义规则 ({config?.rules.length ?? 0})
                    </button>
                    <button
                      type="button"
                      data-active={rulesSubTab === "builtin"}
                      onClick={() => setRulesSubTab("builtin")}
                      className="cl-segmented-item whitespace-nowrap px-3.5 py-1.5 font-medium"
                    >
                      内置规则 ({enabledBuiltinCount}/{BUILTIN_RULE_ITEMS.length})
                    </button>
                  </div>

                  <button
                    type="button"
                    onClick={() => setShowRuleTester((v) => !v)}
                    className="cl-btn-secondary flex items-center gap-1.5 whitespace-nowrap px-3 py-1.5 text-xs"
                  >
                    <FlaskConical className="h-3.5 w-3.5" />
                    <span>{showRuleTester ? "收起模拟" : "模拟测试"}</span>
                  </button>
                </div>
              </header>

              {showRuleTester && (
                <form onSubmit={handleSimulateRule} className="cl-well space-y-2.5 p-3.5">
                  <div className="flex flex-wrap gap-2 text-xs">
                    <input
                      value={simTarget}
                      onChange={(e) => setSimTarget(e.target.value)}
                      placeholder="输入测试域名、IP 或 URL (如 https://www.qq.com 或 https://claude.ai)"
                      className="cl-input min-w-[220px] flex-1 px-3 py-1.5 font-mono"
                    />
                    <input
                      value={simProcess}
                      onChange={(e) => setSimProcess(e.target.value)}
                      placeholder="进程名 (可选)"
                      className="cl-input w-32 px-3 py-1.5 font-mono"
                    />
                    <button type="submit" className="cl-btn-primary px-3.5 py-1.5">
                      运行测试
                    </button>
                  </div>
                  {simResult && (
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span style={{ color: "var(--text-secondary)" }}>
                        命中 {simResult.matched_rule} →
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

              {rulesSubTab === "builtin" ? (
                <div className="space-y-3.5">
                  {/* Quiet Editorial Guardrail Bar (Preserves all essential priority, immutability & zero-DNS-leak hints!) */}
                  <div
                    className="cl-well flex items-start gap-2.5 px-4 py-2.5 text-xs leading-relaxed"
                    style={{ color: "var(--text-secondary)" }}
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
                          优先级高于「自定义规则」
                        </span>
                        <span>·</span>
                        <span>
                          系统预置项仅支持开关切换、不可删除，目标出口严格限定为{" "}
                          <code className="font-mono text-[11px]">DIRECT</code> 或{" "}
                          <code className="font-mono text-[11px]">REJECT</code>
                        </span>
                      </div>
                      <div>
                        零 DNS 泄漏 (<code className="font-mono text-[11px]">no-resolve</code>)：仅明确归属中国大陆的域名与纯 IP 走直连；归属不明的目标绝不发起本地 DNS 解析，直接交由自定义规则处理。
                      </div>
                    </div>
                  </div>

                  {/* Cohesive Claude Capabilities Sheet + Integrated Ruleset Status Footer */}
                  <section className="cl-card divide-y overflow-hidden">
                    {BUILTIN_RULE_ITEMS.map((item) => {
                      const enabled = effectiveBuiltinRules[item.key];
                      const busy = busyAction === `builtin-${item.key}`;
                      return (
                        <div
                          key={item.key}
                          className="flex items-center justify-between gap-4 px-5 py-3.5 transition-colors"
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
                                className="text-[13.5px] font-medium"
                                style={{
                                  color: enabled
                                    ? "var(--text-primary)"
                                    : "var(--text-secondary)",
                                }}
                              >
                                {item.title}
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
                              title={item.description}
                            >
                              {item.description}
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

                    {/* Calm Integrated Ruleset Footer (Matches Overview Telemetry Strip) */}
                    <div
                      className="flex flex-wrap items-center justify-between gap-3 px-5 py-2.5 text-[11.5px]"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        borderColor: "var(--border-subtle)",
                        color: "var(--text-secondary)",
                      }}
                    >
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <span className="font-medium" style={{ color: "var(--text-primary)" }}>
                          {status?.builtin_ruleset?.source_label ??
                            "Loyalsoldier 权威防污染库"}
                        </span>
                        {status?.builtin_ruleset && (
                          <span
                            className="font-mono text-[11px] tabular-nums"
                            style={{ color: "var(--text-muted)" }}
                          >
                            CN 域名{" "}
                            {status.builtin_ruleset.geosite_cn_count.toLocaleString()} · CN 网段{" "}
                            {status.builtin_ruleset.geoip_cn_count.toLocaleString()} · Apple{" "}
                            {status.builtin_ruleset.apple_cn_count.toLocaleString()} · 广告{" "}
                            {status.builtin_ruleset.ads_count.toLocaleString()}
                          </span>
                        )}
                        {status?.builtin_ruleset?.updated_at_ms && (
                          <span
                            className="font-mono text-[11px]"
                            style={{ color: "var(--text-muted)" }}
                          >
                            ·{" "}
                            {new Date(
                              status.builtin_ruleset.updated_at_ms
                            ).toLocaleTimeString("zh-CN", { hour12: false })}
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
                            ? "校验更新中..."
                            : "更新规则库"}
                        </span>
                      </button>
                    </div>
                  </section>
                </div>
              ) : (
                <>
                  {enabledBuiltinCount > 0 && (
                    <div
                      className="cl-well flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <span>
                        已启用 <strong>{enabledBuiltinCount}</strong> 条高优先级内置规则 · 未命中流量按下方自定义规则顺序匹配
                      </span>
                      <button
                        type="button"
                        onClick={() => setRulesSubTab("builtin")}
                        className="shrink-0 font-medium transition hover:opacity-80"
                        style={{ color: "var(--accent-text)" }}
                      >
                        查看内置规则 →
                      </button>
                    </div>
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
                  placeholder="输入域名、CIDR 网段或本地进程名，回车即可添加..."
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
                  添加
                </button>
              </form>

              {/* Strictly Aligned Tabular Rule Sheet */}
              <div className="cl-card overflow-hidden">
                <div
                  className="grid grid-cols-[32px_132px_minmax(0,1fr)_172px_92px] items-center gap-3 px-4 py-2 text-[11px] font-medium"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    color: "var(--text-secondary)",
                    borderBottom: "1px solid var(--border-subtle)",
                  }}
                >
                  <span className="text-right">#</span>
                  <span>规则类型</span>
                  <span>匹配内容</span>
                  <span>出站策略</span>
                  <span className="text-right">操作</span>
                </div>

                <div className="divide-y">
                  {config?.rules.map((rule, idx) => {
                    const parsed = parseTopRule(rule);
                    const isEditing = editingRuleIdx === idx;
                    const nextIsFinal =
                      idx + 1 < config.rules.length &&
                      parseTopRule(config.rules[idx + 1]).isFinal;
                    const canMoveUp = !parsed.isFinal && idx > 0;
                    const canMoveDown =
                      !parsed.isFinal &&
                      idx < config.rules.length - 1 &&
                      !nextIsFinal;

                    if (isEditing) {
                      return (
                        <form
                          key={`edit-${idx}`}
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
                          className="grid grid-cols-[32px_132px_minmax(0,1fr)_172px_92px] items-center gap-3 px-4 py-2.5 text-xs"
                          style={{
                            borderColor: "var(--border-subtle)",
                            backgroundColor: "var(--bg-subtle)",
                          }}
                        >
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
                              默认兜底路由（匹配其余全部未命中流量）
                            </span>
                          ) : (
                            <input
                              autoFocus
                              value={editRulePattern}
                              onChange={(e) => setEditRulePattern(e.target.value)}
                              placeholder="输入匹配内容..."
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
                              title="保存修改 (Enter)"
                            >
                              <Check className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={handleCancelEditRule}
                              className="cl-btn-secondary rounded-md p-1.5"
                              title="取消 (Esc)"
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </form>
                      );
                    }

                    return (
                      <div
                        key={`${idx}-${rule}`}
                        onDoubleClick={() => handleStartEditRule(idx)}
                        className="group grid grid-cols-[32px_132px_minmax(0,1fr)_172px_92px] items-center gap-3 px-4 py-2.5 text-xs transition-colors"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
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
                              ? "默认兜底路由（未命中流量）"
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
                            title="点击修改出站目标或规则内容"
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
                            title={parsed.isFinal ? "修改兜底出站" : "编辑规则"}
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
                                title="上移"
                              >
                                ↑
                              </button>
                              <button
                                type="button"
                                disabled={!canMoveDown}
                                onClick={() => handleMoveRule(idx, 1)}
                                className="rounded px-1 py-0.5 font-mono opacity-0 transition hover:opacity-100 disabled:pointer-events-none disabled:!opacity-20 group-hover:opacity-65"
                                style={{ color: "var(--text-secondary)" }}
                                title="下移"
                              >
                                ↓
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteRule(idx)}
                                className="rounded p-1 opacity-0 transition hover:!opacity-100 group-hover:opacity-65"
                                style={{ color: "var(--danger-text)" }}
                                title="删除"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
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
                    当前兜底路由指向「{finalRule.target}
                    」：引擎已对本地回环（127.0.0.1 / localhost / ::1）、自身代理端口、代理节点上游服务器地址与物理网卡出口绑定启用自动防回环保护。
                  </p>
                );
              })()}
                </>
              )}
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
                    <h2 className="cl-heading text-2xl font-medium">连接动态</h2>
                    <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                      实时观测活动连接与历史路由轨迹，点击任意条目查看详情、断开连接或一键建规
                    </p>
                  </div>

                  {totalLiveConnCount > 0 && (
                    <button
                      type="button"
                      disabled={closingAllConns}
                      onClick={handleCloseAllConnections}
                      className="cl-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs transition hover:border-[var(--danger-text)] hover:text-[var(--danger-text)] disabled:opacity-50"
                      title="立即断开当前所有活跃及握手中的连接"
                    >
                      <Unplug className="h-3.5 w-3.5" />
                      <span>{closingAllConns ? "正在断开..." : "断开全部"}</span>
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
                        { id: "all", label: "全部", count: connCounts.all },
                        { id: "active", label: "活跃中", count: connCounts.active },
                        { id: "closed", label: "已关闭", count: connCounts.closed },
                        { id: "failed", label: "异常", count: connCounts.failed },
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
                          title="按发起进程筛选连接与实时流量"
                        >
                          {selectedProcessSummary ? (
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                selectedProcessSummary.activeCount > 0 ? "animate-pulse" : ""
                              }`}
                              style={{
                                backgroundColor:
                                  selectedProcessSummary.activeCount > 0
                                    ? "var(--ok-text)"
                                    : "var(--accent-text)",
                                opacity: selectedProcessSummary.activeCount > 0 ? 1 : 0.6,
                              }}
                            />
                          ) : (
                            <Cpu
                              className="h-3.5 w-3.5 shrink-0"
                              style={{ color: "var(--text-muted)" }}
                            />
                          )}
                          <span className="max-w-[132px] truncate">
                            {selectedProcessSummary ? selectedProcessSummary.label : "全部进程"}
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
                            title="清除进程筛选"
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
                                    placeholder="搜索进程名或路径..."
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
                                      <div className="font-medium">全部进程</div>
                                      <div
                                        className="font-mono text-[10.5px] tabular-nums"
                                        style={{ color: "var(--text-muted)" }}
                                      >
                                        {processSummaries.length} 个进程 · {connections.length} 条连接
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
                                      <span
                                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                          p.activeCount > 0 ? "animate-pulse" : ""
                                        }`}
                                        style={{
                                          backgroundColor:
                                            p.activeCount > 0
                                              ? "var(--ok-text)"
                                              : "var(--text-muted)",
                                          opacity: p.activeCount > 0 ? 1 : 0.35,
                                        }}
                                      />
                                      <div className="min-w-0">
                                        <div
                                          className="truncate font-medium"
                                          style={{
                                            color: isSel
                                              ? "var(--accent-text)"
                                              : "var(--text-primary)",
                                          }}
                                        >
                                          {p.label}
                                        </div>
                                        <div
                                          className="mt-0.5 font-mono text-[10.5px] tabular-nums"
                                          style={{ color: "var(--text-muted)" }}
                                        >
                                          {p.activeCount > 0
                                            ? `${p.activeCount} 活跃 · 共 ${p.totalCount} 条`
                                            : `${p.totalCount} 条连接`}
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
                                  未找到匹配的进程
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
                        placeholder="过滤域名 / IP / 节点 / 状态..."
                        className="cl-input w-52 py-1.5 pl-8 pr-7 text-xs"
                      />
                      {connFilter && (
                        <button
                          type="button"
                          onClick={() => setConnFilter("")}
                          className="absolute right-2 top-1.5 inline-flex h-4 w-4 items-center justify-center rounded opacity-55 transition hover:opacity-100"
                          style={{ color: "var(--text-secondary)" }}
                          title="清除搜索词"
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
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            selectedProcessSummary.activeCount > 0 ? "animate-pulse" : ""
                          }`}
                          style={{
                            backgroundColor:
                              selectedProcessSummary.activeCount > 0
                                ? "var(--ok-text)"
                                : "var(--text-muted)",
                            opacity: selectedProcessSummary.activeCount > 0 ? 1 : 0.45,
                          }}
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
                              {selectedProcessSummary.activeCount} 活跃 / {selectedProcessSummary.totalCount} 条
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
                            实时速率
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
                            进程流量 (当前列表)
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
                              title="断开该进程当前所有活跃连接"
                            >
                              <Unplug className="h-3 w-3 shrink-0" />
                              <span>
                                {closingProcessConns
                                  ? "断开中..."
                                  : `断开 (${selectedProcessSummary.activeCount})`}
                              </span>
                            </button>
                          )}

                          <button
                            type="button"
                            onClick={() => setConnProcessFilter("all")}
                            className="cl-btn-ghost inline-flex h-6 w-6 items-center justify-center"
                            title="退出进程筛选"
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
                    <span>状态与时间</span>
                    <span>目标域名 / IP</span>
                    <span>发起进程</span>
                    <span>出站与命中规则</span>
                    <span className="text-right">流量</span>
                  </div>

                  {/* Scrollable Stream Rows */}
                  <div className="flex-1 divide-y overflow-y-auto">
                    {filteredConnections.map((c) => {
                      const activeRow = selectedConn?.id === c.id;
                      const dest = splitDestinationHostPort(c.destination);
                      const live = isConnectionLive(c.status);
                      const statusMeta = getConnectionStatusMeta(c.status);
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
                            title={c.error_message ? `${statusMeta.label}：${c.error_message}` : statusMeta.label}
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
                              c.error_message
                                ? `${c.destination}\n${c.error_message}`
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
                            ) : c.status === "error" && c.error_message ? (
                              <div
                                className="mt-0.5 truncate text-[10.5px]"
                                style={{ color: "var(--danger-text)", opacity: 0.85 }}
                              >
                                {c.error_message}
                              </div>
                            ) : null}
                          </div>

                          {/* Col 3: Initiator Process Name (click to filter process traffic) + Compact Path */}
                          <div className="min-w-0" title={c.process_path ?? c.source}>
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
                                      ? `点击取消筛选 ${c.process_name}`
                                      : `点击仅查看 ${c.process_name} 的实时流量`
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
                                className="truncate font-mono text-[11px]"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {c.source}
                              </span>
                            )}
                          </div>

                          {/* Col 4: Semantic Outbound Pill + De-duplicated Rule Summary */}
                          <div className="min-w-0" title={c.matched_rule}>
                            <div>
                              <span
                                className={`inline-block max-w-full truncate whitespace-nowrap px-2 py-0.5 font-mono text-[11px] font-medium ${
                                  c.status === "rejected" || c.outbound.includes("REJECT")
                                    ? "cl-pill-danger"
                                    : c.outbound === "DIRECT"
                                    ? "cl-pill-ok"
                                    : c.outbound.startsWith("DIRECT (跳板降级)")
                                    ? "cl-pill"
                                    : "cl-pill-accent"
                                }`}
                                style={
                                  c.outbound.startsWith("DIRECT (跳板降级)")
                                    ? {
                                        color: "#b45309",
                                        backgroundColor: "rgba(217, 119, 6, 0.12)",
                                        borderColor: "rgba(217, 119, 6, 0.28)",
                                      }
                                    : undefined
                                }
                              >
                                {c.outbound}
                              </span>
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono text-[10.5px]"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {formatMatchedRuleShort(c.matched_rule)}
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
                                  title="断开此活动连接"
                                >
                                  <Unplug className="h-3 w-3 shrink-0" />
                                  <span>{closingConnId === c.id ? "断开中" : "断开"}</span>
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
                                <span>{live ? "规则" : "设为规则"}</span>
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
                            ? "没有符合过滤条件的连接记录"
                            : selectedProcessSummary
                            ? connStatusFilter === "active"
                              ? `${selectedProcessSummary.label} 当前没有活跃连接`
                              : connStatusFilter === "failed"
                              ? `${selectedProcessSummary.label} 近期没有异常或被拦截的连接`
                              : `${selectedProcessSummary.label} 暂无连接记录`
                            : connStatusFilter === "active"
                            ? "当前没有正在活动的连接"
                            : connStatusFilter === "failed"
                            ? "近期没有失败或被拦截的请求"
                            : "暂无网络请求记录"}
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
                            查看全部连接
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
              notify("ok", `已复制${label}`);
            }}
            onSaveRule={async (kind, pattern, target, stage2) => {
              await handleUpsertPriorityRuleFromConn(kind, pattern, target, stage2);
              setSelectedConn(null);
            }}
            onError={(m) => notify("err", m)}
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
                <h3 className="cl-heading text-lg font-medium">容灾事件记录</h3>
                <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  链式代理跳板降级告警、订阅节点下线阻断与同国家自动切换审计
                </p>
              </div>
              <div className="flex items-center gap-2">
                {events.some((e) => e.resolved) && (
                  <button
                    onClick={async () => setEvents(await api.clearResolvedEvents())}
                    className="cl-btn-secondary px-2.5 py-1 text-[11px]"
                  >
                    清空已读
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
                  <div className="font-medium">一切运行平稳</div>
                  <div className="mt-1" style={{ color: "var(--text-muted)" }}>
                    暂无节点下线或容灾事件
                  </div>
                </div>
              ) : (
                events.map((evt) => {
                  const sub = subscriptions.find((s) => s.id === evt.subscription_id);
                  const evtGroups = sub
                    ? groupSubNodesByRegion(sub, status?.node_telemetry, latencyMode)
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
                            已降级直连 {evt.blocked_hits} 次
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              disabled={busyAction === `evt-${evt.id}`}
                              onClick={() => handleRetryRelayEvent(evt)}
                              className="cl-btn-primary px-2.5 py-1 text-[11px]"
                            >
                              {busyAction === `evt-${evt.id}`
                                ? "探测中..."
                                : "重试跳板"}
                            </button>
                            <button
                              onClick={() => handleDismissEvent(evt.id)}
                              className="cl-btn-secondary px-2.5 py-1 text-[11px]"
                            >
                              已知晓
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
                            开启同国家自动容灾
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
                              <option value="AUTO">自动最快 (AUTO)</option>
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
                              换绑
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
            notify("ok", "YAML 配置校验通过并已完成热重载");
          }}
          onError={(m) => notify("err", m)}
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
                `已添加订阅「${summary.subscription.name}」(${summary.imported_nodes} 个节点)`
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
              notify("ok", `已添加节点「${added.name}」`);
            }
            setShowAddModal(false);
          }}
          onCreateManual={async (newNode) => {
            const saved = await api.upsertOutbound(null, newNode);
            setConfig(saved);
            setOpenedPeer({ kind: "node", name: newNode.name });
            setShowAddModal(false);
            notify("ok", `已创建节点「${newNode.name}」`);
          }}
          onError={(m) => notify("err", m)}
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
      onError("请填写完整的节点名称、服务器地址与端口");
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
          <span>返回节点与订阅</span>
        </button>

        <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
          <button
            type="button"
            disabled={isTesting}
            onClick={onPing}
            title={formatLatencyTooltip(telemetry)}
            className="cl-btn-secondary flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RefreshCw className={`h-3 w-3 ${isTesting ? "animate-spin" : ""}`} />
            <span>
              {isTesting
                ? "测速中..."
                : latencyMs != null
                ? `${latencyMs} ms · 重新测速`
                : "立即测速与探测"}
            </span>
          </button>

          <button
            type="button"
            onClick={onDelete}
            className="cl-btn-secondary flex items-center gap-1.5 px-3 py-1.5 text-xs"
            style={{ color: "var(--danger-text)" }}
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>删除节点</span>
          </button>
        </div>
      </div>

      {/* Editorial Node Title & Single-Line Horizontal Telemetry Strip (Zero 3-Box Truncation!) */}
      <header className="space-y-3">
        <div>
          <h2 className="cl-heading break-all text-2xl font-medium">{node.name}</h2>
          <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
            顶层自建独立节点，可在分流规则与全局代理中直接作为出口选用
          </p>
        </div>

        <div className="cl-well flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2.5 text-xs">
          <span className="cl-pill whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px] font-medium">
            {protoBadge}
          </span>

          {node.detour && (
            <span className="cl-pill-accent whitespace-nowrap px-2 py-0.5 font-mono text-[10.5px] font-medium">
              前置跳板 · {node.detour}
            </span>
          )}

          <div className="flex items-center gap-1.5 font-mono">
            <span style={{ color: "var(--text-muted)" }}>入口</span>
            <span className="font-medium">
              {node.server}:{node.port}
            </span>
            <button
              type="button"
              onClick={() => onCopy(`${node.server}:${node.port}`, "服务器地址")}
              className="cl-btn-ghost p-1"
              title="复制服务器地址"
            >
              <Copy className="h-3 w-3" />
            </button>
          </div>

          <div className="flex items-center gap-1.5 font-mono">
            <span style={{ color: "var(--text-muted)" }}>实测落地</span>
            <span className="font-medium">{exitIp ?? "待测速获取"}</span>
          </div>

          <div className="flex items-center gap-1.5">
            <span style={{ color: "var(--text-muted)" }}>归属地</span>
            {countryCode ? (
              <span className="cl-pill-ok whitespace-nowrap px-2 py-0.5 text-[11px] font-medium">
                {formatCountry(countryCode)}
              </span>
            ) : (
              <span style={{ color: "var(--text-secondary)" }}>待探测</span>
            )}
          </div>

          {(balancedMs != null || realMs != null) && (
            <div className="flex items-center gap-1.5 font-mono tabular-nums">
              <span style={{ color: "var(--text-muted)" }}>延迟</span>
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
                  平衡 {balancedMs} ms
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
                  真实 {realMs} ms
                </span>
              )}
            </div>
          )}
        </div>
      </header>

      {/* Spacious Full-Width Connection & Protocol Form (Single-Line Labels, Zero Truncation) */}
      <form onSubmit={handleSubmit} className="cl-card space-y-5 p-6 text-xs">
        <div className="text-sm font-medium">连接与协议参数</div>

        {/* Row 1: Short Single-Line Labels -> 100% Flush Input Alignment */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-12">
          <div className="sm:col-span-5">
            <label
              className="mb-1.5 block whitespace-nowrap text-xs font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              节点名称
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
              服务器地址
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
              端口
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
                    <span>复制</span>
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
                  传输协议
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
                  流控 (Flow)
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
                  SNI 域名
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
                        <span>复制</span>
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
                      客户端指纹 (Fingerprint)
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
                连接密码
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
                SNI 域名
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
                加密套件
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
                连接密码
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
                用户名 (可选)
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
                密码 (可选)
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
              <div className="text-xs font-medium">前置代理（链式跳板）</div>
              <p
                className="mt-0.5 leading-relaxed"
                style={{ color: "var(--text-secondary)" }}
              >
                可选指定另一顶层节点或订阅作为前置中转；若前置跳板不可用或握手超时，自动降级为本地直连并在容灾事件中心告警
              </p>
            </div>
            <div className="sm:col-span-6">
              <select
                value={detour}
                onChange={(e) => setDetour(e.target.value)}
                className="cl-select w-full px-3 py-2 font-mono text-xs"
              >
                <option value="">无（本地直连入口服务器）</option>
                {detourOptions.map((cand) => (
                  <option key={cand.name} value={cand.name}>
                    {cand.name} ({cand.kind === "sub" ? "Clash 订阅" : "独立节点"})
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
            修改节点名称后，引用该节点的分流规则与全局出口将自动同步更新
          </span>

          <button
            type="submit"
            disabled={saving}
            className="cl-btn-primary whitespace-nowrap px-5 py-2 text-xs font-medium disabled:opacity-50"
          >
            {saving ? "正在保存..." : "保存修改"}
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
  const regionGroups = useMemo(
    () => groupSubNodesByRegion(sub, nodeTelemetry, latencyMode),
    [sub, nodeTelemetry, latencyMode]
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
  const defaultOptionLabel = allowFollowDefault ? "跟随默认出口" : "全订阅自动最快";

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
            全订阅最快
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
                  ? `${rg.label} (${rg.nodes.length} 节点 · 最快 ${rg.bestLatencyMs} ms)`
                  : `${rg.label} (${rg.nodes.length} 节点)`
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
                ? "收起 ▴"
                : `+${hiddenPickerRegionCount} 更多地区 ▾`}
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
                  ? `已锁定节点：${value}`
                  : `自动优选「${activeRegionGroup.label}」最快健康节点`}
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
                  恢复地区自动
                </button>
              )}
              <button
                type="button"
                onClick={() => setExpandedNodes((v) => !v)}
                className="font-medium opacity-80 hover:opacity-100"
                style={{ color: "var(--text-secondary)" }}
              >
                {expandedNodes ? "收起节点 ▴" : "指定具体节点 ▾"}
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
                      title={formatLatencyTooltip(it.telemetry)}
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
                        ? "不可达"
                        : "未测速"}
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
              <span style={{ color: "var(--text-muted)" }}>该节点离线时：</span>
              <div className="cl-segmented inline-flex text-[10.5px]">
                <button
                  type="button"
                  data-active={failover === "same-region"}
                  onClick={() => onChangeFailover("same-region")}
                  className="cl-segmented-item whitespace-nowrap px-2 py-0.5 font-medium"
                >
                  同国自动容灾
                </button>
                <button
                  type="button"
                  data-active={failover === "reject"}
                  onClick={() => onChangeFailover("reject")}
                  className="cl-segmented-item whitespace-nowrap px-2 py-0.5 font-medium"
                >
                  阻断保护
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
        label: "按根域名后缀（推荐）",
        hint: "覆盖该主域名及其所有子域名",
        kind: "DOMAIN-SUFFIX",
        pattern: rootSuffix,
      });
      if (destInfo.host.toLowerCase() !== rootSuffix.toLowerCase()) {
        items.push({
          id: "domain-exact",
          label: "按完整域名精确匹配",
          hint: "仅针对当前子域名生效",
          kind: "DOMAIN",
          pattern: destInfo.host.toLowerCase(),
        });
      }
    } else if (destInfo.isIp && destInfo.host) {
      const kind = destInfo.isIpv6 ? "IP-CIDR6" : "IP-CIDR";
      const exactSuffix = destInfo.isIpv6 ? "/128" : "/32";
      items.push({
        id: "ip-exact",
        label: "按目标 IP 精确匹配",
        hint: "仅匹配该单一目标 IP",
        kind,
        pattern: `${destInfo.host}${exactSuffix}`,
      });
      if (!destInfo.isIpv6) {
        const octs = destInfo.host.split(".");
        if (octs.length === 4) {
          items.push({
            id: "ip-24",
            label: "按 /24 网段匹配",
            hint: "覆盖同 C 段相邻服务器 IP",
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
        label: "按解析出的目标 IP",
        hint: "基于当前解析的真实 IP 建规",
        kind: isV6 ? "IP-CIDR6" : "IP-CIDR",
        pattern: `${conn.resolved_ip}${isV6 ? "/128" : "/32"}`,
      });
    }

    const appBundle = extractAppBundlePrefix(conn.process_path);
    if (appBundle) {
      items.push({
        id: "proc-bundle",
        label: "按整个 .app 应用包路径",
        hint: "自动涵盖主程序及其所有 Helper 子进程",
        kind: "PROCESS-PATH",
        pattern: appBundle,
      });
    }

    if (conn.process_path) {
      items.push({
        id: "proc-path",
        label: "按完整可执行文件路径",
        hint: "精确锁定该二进制文件",
        kind: "PROCESS-PATH",
        pattern: conn.process_path,
      });
    }

    if (conn.process_name) {
      items.push({
        id: "proc-name",
        label: "按进程名称",
        hint: "匹配同名进程（不区分大小写）",
        kind: "PROCESS-NAME",
        pattern: conn.process_name,
      });
    }

    return items;
  }, [destInfo, conn.resolved_ip, conn.process_path, conn.process_name]);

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
    const currentTop = topLevelTargets.find(
      (t) => conn.outbound === t || conn.outbound.startsWith(`${t} `)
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
      onError("匹配内容不能为空");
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
            <h3 className="cl-heading text-lg font-medium">连接详情与快速分流</h3>
            <p style={{ color: "var(--text-secondary)" }}>
              检视发起进程与目标地址，一键生成最高优先级规则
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
              const meta = getConnectionStatusMeta(conn.status);
              const dur = formatConnDuration(conn.timestamp_ms, conn.closed_at_ms);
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
                        {live ? `已持续 ${dur}` : `耗时 ${dur}`}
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
                        <span>{disconnecting ? "正在断开..." : "断开连接"}</span>
                      </button>
                    )}
                  </div>

                  <div
                    className="mt-2 flex items-center justify-between font-mono text-[11px] tabular-nums"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <span>开始于 {formatTime24h(conn.timestamp_ms)}</span>
                    <span>
                      ↑ {formatBytes(conn.upload_bytes)} · ↓ {formatBytes(conn.download_bytes)}
                    </span>
                  </div>

                  {conn.error_message && (
                    <div
                      className="cl-well mt-2.5 break-all px-2.5 py-2 text-[11px] leading-relaxed"
                      style={{
                        color:
                          conn.status === "error" || conn.status === "rejected"
                            ? "var(--danger-text)"
                            : "var(--text-secondary)",
                      }}
                    >
                      {conn.error_message}
                    </div>
                  )}
                </div>
              );
            })()}

            <div className="p-3.5" style={{ borderColor: "var(--border-subtle)" }}>
              <div className="flex items-center justify-between">
                <span style={{ color: "var(--text-muted)" }}>
                  {destInfo.isIp ? "目标 IP 与端口" : "访问域名与端口"}
                </span>
                <button
                  type="button"
                  onClick={() => onCopy(destInfo.host, "目标地址")}
                  className="flex items-center gap-1 rounded px-1.5 py-0.5 opacity-65 hover:opacity-100"
                  style={{ color: "var(--text-secondary)" }}
                >
                  <Copy className="h-3 w-3" />
                  <span>复制</span>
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
                  解析 IP: {conn.resolved_ip}
                </div>
              )}
            </div>

            <div className="p-3.5" style={{ borderColor: "var(--border-subtle)" }}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span style={{ color: "var(--text-muted)" }}>发起进程</span>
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
                      <span>仅看此进程</span>
                    </button>
                  )}
                  {conn.process_path && (
                    <button
                      type="button"
                      onClick={() => onCopy(conn.process_path!, "进程路径")}
                      className="flex items-center gap-1 rounded px-1.5 py-0.5 opacity-65 hover:opacity-100"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <Copy className="h-3 w-3" />
                      <span>复制路径</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="mt-1 font-medium">
                {conn.process_name ?? "未识别本机进程（局域网或短连接）"}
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
                <div style={{ color: "var(--text-muted)" }}>当前命中规则</div>
                <div className="mt-0.5 truncate font-mono" title={conn.matched_rule}>
                  {conn.matched_rule}
                </div>
              </div>
              <div>
                <div style={{ color: "var(--text-muted)" }}>入站与当前出口</div>
                <div className="mt-0.5 truncate font-mono" title={conn.outbound}>
                  {conn.inbound} → {conn.outbound}
                </div>
              </div>
            </div>
          </section>

          {/* Section 2: Surge-Style Quick Rule Builder (Unified Radio Sheet) */}
          <form onSubmit={handleSubmit} className="space-y-3">
            <div className="font-medium">由此连接快速创建分流规则</div>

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
                  规则内容（可按需微调，支持 * 通配符）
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
                  指定一级出站策略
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
                      「{matchedSub.name}」内部二次分流（可选）
                    </span>
                    <span
                      className="font-mono text-[10px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      {matchedSub.nodes.length} 个内部节点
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
                {saving ? "保存中..." : "置顶保存并立即生效"}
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
      onNotify("ok", next ? "已开启登录时自动启动（静默常驻菜单栏）" : "已关闭开机自动启动");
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
      onNotify("ok", "请在授权窗口输入管理员密码以安装 macOS 免密 TUN 后台服务...");
      const updated = await api.installTunService();
      setServiceStatus(updated);
      await onRefreshAll();
      onNotify("ok", "免密 TUN 后台服务已安装并激活，此后开关 TUN 与重启均无需再输密码");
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
      onNotify("ok", "请在授权窗口确认卸载系统后台服务...");
      const updated = await api.uninstallTunService();
      setServiceStatus(updated);
      await onRefreshAll();
      onNotify("ok", "已卸载免密 TUN 后台服务并切换回普通用户模式");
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
        onNotify("ok", `发现新版本 v${info.latest_version}`);
      } else {
        setCheckedUpToDate(true);
        onNotify("ok", `当前 v${info.current_version} 已是最新版本`);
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
      message: "正在准备下载并校验更新包...",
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
          <h3 className="cl-heading text-lg font-medium">偏好与高级配置</h3>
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
                <span className="text-sm font-medium">版本与软件更新</span>
                <span
                  className="rounded-md px-2 py-0.5 font-mono text-[11px]"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    color: "var(--text-secondary)",
                  }}
                >
                  v{updateInfo?.current_version ?? "0.1.0-beta.14"}
                </span>
                {checkedUpToDate && !updateInfo?.has_update && (
                  <span className="text-[11px]" style={{ color: "var(--ok-text)" }}>
                    已是最新
                  </span>
                )}
              </div>
              <div className="mt-0.5" style={{ color: "var(--text-secondary)" }}>
                支持通过当前代理链路自动检测 GitHub Release、校验 SHA256 并原位替换重启
              </div>
            </div>

            <button
              type="button"
              onClick={handleCheckUpdate}
              disabled={checkingUpdate || installingUpdate}
              className="cl-btn-secondary flex shrink-0 items-center gap-1.5 px-3 py-1.5"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdate ? "animate-spin" : ""}`} />
              <span>{checkingUpdate ? "正在检查..." : "检查更新"}</span>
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
                      发现新版本 v{updateInfo.latest_version}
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
                    安装目标：{updateInfo.install_target_path}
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
                    <span>{installingUpdate ? "正在更新..." : "下载并重启安装"}</span>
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
                    <span>{updateProgress.message}</span>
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
                  <span className="text-sm font-medium">登录时自动启动</span>
                  {serviceStatus.launch_at_login && (
                    <span className="cl-pill-ok px-1.5 py-0.5 text-[10px]">已开启</span>
                  )}
                </div>
                <div className="mt-0.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  开机登录 macOS 时静默启动并常驻菜单栏托盘，不弹出主窗口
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
                  <span className="text-sm font-medium">免密 TUN 后台服务</span>
                  {serviceStatus.service_running && !serviceStatus.service_needs_repair ? (
                    <span className="cl-pill-ok px-1.5 py-0.5 text-[10px]">
                      运行中 · root
                    </span>
                  ) : serviceStatus.service_needs_repair ? (
                    <span
                      className="rounded-md px-1.5 py-0.5 text-[10px] font-medium"
                      style={{
                        backgroundColor: "var(--accent-soft, rgba(217,119,87,0.14))",
                        color: "var(--accent)",
                      }}
                    >
                      需要修复
                    </span>
                  ) : (
                    <span
                      className="rounded-md px-1.5 py-0.5 text-[10px]"
                      style={{
                        backgroundColor: "var(--bg-subtle)",
                        color: "var(--text-muted)",
                      }}
                    >
                      未安装
                    </span>
                  )}
                </div>
                <div className="mt-0.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  通过一次管理员授权注册系统 LaunchDaemon，此后开机、重开应用及反复开关 TUN 均无需再输密码；退出应用（Cmd+Q）时自动进入待命态并还原系统代理、DNS 与 IPv6
                </div>
                {!serviceStatus.can_install && serviceStatus.block_reason && (
                  <div className="mt-1.5 text-[11px]" style={{ color: "var(--accent)" }}>
                    {serviceStatus.block_reason}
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
                        ? "正在安装..."
                        : serviceStatus.service_needs_repair
                          ? "修复并重装"
                          : "安装免密服务"}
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
                    {serviceBusy === "uninstall" ? "正在卸载..." : "卸载服务"}
                  </button>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Appearance Row */}
        <div
          className="mb-5 flex items-center justify-between pb-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div>
            <div className="text-sm font-medium">外观主题</div>
            <div className="mt-0.5" style={{ color: "var(--text-secondary)" }}>
              选择浅色、深色或自动跟随 macOS 系统外观
            </div>
          </div>

          <div className="cl-segmented inline-flex text-xs">
            {(
              [
                { id: "light", label: "浅色", icon: Sun },
                { id: "dark", label: "深色", icon: Moon },
                { id: "system", label: "跟随系统", icon: Monitor },
              ] as const
            ).map((opt) => {
              const Icon = opt.icon;
              return (
                <button
                  key={opt.id}
                  type="button"
                  data-active={themeMode === opt.id}
                  onClick={() => onChangeTheme(opt.id)}
                  className="cl-segmented-item flex items-center gap-1.5 px-3 py-1.5 font-medium"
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
            <div className="text-sm font-medium">测速延迟显示</div>
            <div className="mt-0.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              「平衡延迟」测量复用隧道后的单次往返耗时，剔除首次 TLS/REALITY 握手开销；「真实延迟」为包含完整建连握手的冷启动首包耗时
            </div>
          </div>

          <div className="cl-segmented inline-flex shrink-0 text-xs">
            {(
              [
                { id: "balanced", label: "平衡延迟" },
                { id: "real", label: "真实延迟" },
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
            <span className="font-medium">配置文件热重载编辑</span>
            {configPath && (
              <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {configPath}
              </span>
            )}
          </div>
          <textarea
            rows={12}
            value={loading ? "正在加载..." : rawYaml}
            onChange={(e) => setRawYaml(e.target.value)}
            spellCheck={false}
            className="cl-input min-h-[240px] flex-1 resize-none p-3.5 font-mono text-xs leading-relaxed"
          />
          <div className="mt-4 flex justify-end gap-2">
            <button onClick={onClose} className="cl-btn-secondary px-4 py-2">
              关闭
            </button>
            <button onClick={saveYaml} className="cl-btn-primary px-4 py-2">
              保存并热重载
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
      onError("请填写完整的节点名称、服务器地址与端口");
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
          <h3 className="cl-heading text-lg font-medium">添加节点或订阅</h3>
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
            链接导入 (订阅 / URI)
          </button>
          <button
            type="button"
            data-active={mode === "manual"}
            onClick={() => setMode("manual")}
            className="cl-segmented-item py-1.5 font-medium"
          >
            手动配置节点
          </button>
        </div>

        {mode === "link" ? (
          <form onSubmit={submitLink} className="space-y-4">
            <div>
              <label
                className="mb-1.5 block font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                订阅地址或分享链接
              </label>
              <textarea
                rows={3}
                value={linkText}
                onChange={(e) => setLinkText(e.target.value)}
                placeholder="粘贴 https://... (Clash 订阅) 或 vless:// / trojan:// / ss:// 单节点链接"
                className="cl-input w-full resize-none p-3 font-mono text-xs"
              />
            </div>
            <div>
              <label
                className="mb-1.5 block font-medium"
                style={{ color: "var(--text-secondary)" }}
              >
                订阅显示名称 (可选)
              </label>
              <input
                value={subTitle}
                onChange={(e) => setSubTitle(e.target.value)}
                placeholder="留空则自动读取订阅名称"
                className="cl-input w-full px-3 py-2"
              />
            </div>
            {detourOptions.length > 0 && (
              <div>
                <label
                  className="mb-1.5 block font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  前置代理 / 链式跳板 (可选)
                </label>
                <select
                  value={detour}
                  onChange={(e) => setDetour(e.target.value)}
                  className="cl-select w-full px-3 py-2 font-mono text-xs"
                >
                  <option value="">无（本地直连）</option>
                  {detourOptions.map((cand) => (
                    <option key={cand.name} value={cand.name}>
                      {cand.name} ({cand.kind === "sub" ? "Clash 订阅" : "独立节点"})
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
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="cl-btn-primary px-4 py-2 disabled:opacity-50"
              >
                {busy ? "导入中..." : "确认导入"}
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
                  协议类型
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
                  节点名称
                </label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如 HK-Reality"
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
                  服务器地址
                </label>
                <input
                  value={server}
                  onChange={(e) => setServer(e.target.value)}
                  placeholder="example.com 或 IP"
                  className="cl-input w-full px-3 py-2 font-mono"
                />
              </div>
              <div className="col-span-3">
                <label
                  className="mb-1.5 block whitespace-nowrap font-medium"
                  style={{ color: "var(--text-secondary)" }}
                >
                  端口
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
                      传输协议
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
                      流控 (Flow)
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
                      SNI 域名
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
                      placeholder="可选"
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
                      placeholder="粘贴服务端 Public Key"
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
                    连接密码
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
                    SNI 域名 (可选)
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
                    加密套件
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
                    连接密码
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
                    用户名 (可选)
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
                    密码 (可选)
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
                  前置代理 / 链式跳板 (可选)
                </label>
                <select
                  value={detour}
                  onChange={(e) => setDetour(e.target.value)}
                  className="cl-select w-full px-3 py-2 font-mono text-xs"
                >
                  <option value="">无（本地直连）</option>
                  {detourOptions.map((cand) => (
                    <option key={cand.name} value={cand.name}>
                      {cand.name} ({cand.kind === "sub" ? "Clash 订阅" : "独立节点"})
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
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="cl-btn-primary px-4 py-2 disabled:opacity-50"
              >
                保存节点
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
