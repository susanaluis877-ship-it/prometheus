import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { emit, listen } from "@tauri-apps/api/event";
import type { UpdateProgressPayload } from "../types";
import { en } from "./locales/en";
import { zhCN, type Messages } from "./locales/zh-CN";

/**
 * Extensible locale registry.
 * To add a new language in the future (e.g. "ja", "zh-TW", "ko"):
 * 1. Create `src/i18n/locales/<locale>.ts` exporting a `Messages`-typed dictionary.
 * 2. Add the locale ID to `ResolvedLocale`, `LOCALES`, and `SUPPORTED_LANGUAGES` below.
 */
export type ResolvedLocale = "zh-CN" | "en";
export type LanguageMode = "system" | ResolvedLocale;

export const LANGUAGE_STORAGE_KEY = "prometheus-language";
export const LANGUAGE_CHANGE_EVENT = "prometheus-language-sync";

export const SUPPORTED_LANGUAGES: ReadonlyArray<{
  id: ResolvedLocale;
  nativeLabel: string;
}> = [
  { id: "zh-CN", nativeLabel: "简体中文" },
  { id: "en", nativeLabel: "English" },
];

const LOCALES: Record<ResolvedLocale, Messages> = {
  "zh-CN": zhCN,
  en,
};

function isResolvedLocale(val: string | null | undefined): val is ResolvedLocale {
  return val != null && Object.prototype.hasOwnProperty.call(LOCALES, val);
}

export function detectSystemLocale(): ResolvedLocale {
  if (typeof navigator === "undefined") return "zh-CN";
  const candidates =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language || "en"];

  for (const raw of candidates) {
    const low = raw.toLowerCase();
    if (low.startsWith("zh")) return "zh-CN";
    if (low.startsWith("en")) return "en";
  }
  return "en";
}

export function readStoredLanguageMode(): LanguageMode {
  try {
    const saved = localStorage.getItem(LANGUAGE_STORAGE_KEY);
    if (saved === "system" || isResolvedLocale(saved)) {
      return saved;
    }
  } catch {
    // ignore storage access errors
  }
  return "system";
}

export function resolveLanguageMode(mode: LanguageMode): ResolvedLocale {
  return mode === "system" ? detectSystemLocale() : mode;
}

export function getCurrentResolvedLocale(): ResolvedLocale {
  return resolveLanguageMode(readStoredLanguageMode());
}

export function getMessages(locale?: ResolvedLocale): Messages {
  return LOCALES[locale ?? getCurrentResolvedLocale()];
}

export function fmt(
  template: string,
  vars?: Record<string, string | number | null | undefined>
): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, key) => {
    const val = vars[key];
    return val === undefined || val === null ? match : String(val);
  });
}

export function countryNameShort(cc: string, locale?: ResolvedLocale): string {
  const m = getMessages(locale);
  const up = cc.toUpperCase();
  if (up === "OTHER") return m.common.otherRegion;
  const map = m.countries as Record<string, string>;
  return map[up] ?? up;
}

export function formatCountry(
  cc?: string | null,
  locale?: ResolvedLocale
): string {
  if (!cc) return "";
  const up = cc.toUpperCase();
  const map = getMessages(locale).countries as Record<string, string>;
  return map[up] ? `${map[up]} · ${up}` : up;
}

/**
 * Translates well-known static Chinese labels emitted by the Rust daemon / updater
 * when the UI is in a non-Chinese locale, leaving arbitrary dynamic strings untouched.
 */
export function localizeDaemonText(
  raw: string | null | undefined,
  locale?: ResolvedLocale
): string {
  if (!raw) return "";
  const loc = locale ?? getCurrentResolvedLocale();
  if (loc === "zh-CN") return raw;

  if (raw.startsWith("DIRECT (跳板降级)")) {
    return raw.replace("DIRECT (跳板降级)", "DIRECT (Relay Fallback)");
  }

  switch (raw) {
    case "已手动断开":
      return "Disconnected manually";
    case "被分流规则 REJECT 拦截":
      return "Blocked by REJECT rule";
    case "引擎自身出站流量回流拦截":
      return "Blocked engine loopback traffic";
    case "内置权威基准库 (Loyalsoldier)":
      return "Built-in Baseline Ruleset (Loyalsoldier)";
    case "Loyalsoldier 在线权威库":
      return "Loyalsoldier Live Ruleset";
    case "Loyalsoldier 权威防污染库":
      return "Loyalsoldier Curated Ruleset";
    case "仅在桌面端运行时可用":
      return getMessages(loc).common.desktopOnly;
    default:
      return raw;
  }
}

export interface OutboundChainDisplay {
  /** Final egress exit node/subscription (shown prominently, e.g. `ExitNode`). */
  exit: string;
  /** Upstream detour relay chain when chained (e.g. `FrontRelay (HK-01)`), or `null`. */
  via: string | null;
  /** Full localized chain string (`FrontRelay (HK-01) → ExitNode`) for tooltips & drawers. */
  full: string;
  /** True when the upstream relay failed and fell back to direct dial (`DIRECT (跳板降级) → ...`). */
  isRelayFallback: boolean;
}

/**
 * Splits a daemon outbound chain label (`Relay → Exit`) so compact UI views can highlight the
 * actual final egress exit (`Exit`) without the front detour relay truncating it out of sight.
 */
export function parseOutboundChainDisplay(
  rawOutbound: string,
  locale?: ResolvedLocale
): OutboundChainDisplay {
  const full = localizeDaemonText(rawOutbound, locale) || rawOutbound;
  const isRelayFallback = rawOutbound.startsWith("DIRECT (跳板降级)");
  const parts = full
    .split(" → ")
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length >= 2) {
    return {
      exit: parts[parts.length - 1],
      via: parts.slice(0, -1).join(" → "),
      full,
      isRelayFallback,
    };
  }
  return { exit: full, via: null, full, isRelayFallback };
}

export function localizeUpdateProgress(
  progress: UpdateProgressPayload,
  locale?: ResolvedLocale
): string {
  const loc = locale ?? getCurrentResolvedLocale();
  if (loc === "zh-CN") {
    return progress.message;
  }
  const up = getMessages(loc).updateProgress;
  switch (progress.stage) {
    case "checking":
      return up.checking;
    case "downloading":
      if (progress.downloaded_bytes > 0) {
        const dl = (progress.downloaded_bytes / 1_048_576).toFixed(1);
        const tot = (
          Math.max(progress.total_bytes, progress.downloaded_bytes) / 1_048_576
        ).toFixed(1);
        return fmt(up.downloadingStats, {
          downloaded: dl,
          total: tot,
          percent: Math.round(progress.percent),
        });
      }
      return up.downloadingStart;
    case "verifying":
      return up.verifying;
    case "installing":
      return up.installing;
    case "restarting":
      return up.restarting;
    default:
      return progress.message;
  }
}

interface I18nContextValue {
  languageMode: LanguageMode;
  locale: ResolvedLocale;
  setLanguageMode: (mode: LanguageMode) => void;
  m: Messages;
  fmt: typeof fmt;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [languageMode, setLanguageModeState] = useState<LanguageMode>(() =>
    readStoredLanguageMode()
  );
  const [systemLocale, setSystemLocale] = useState<ResolvedLocale>(() =>
    detectSystemLocale()
  );

  const locale: ResolvedLocale =
    languageMode === "system" ? systemLocale : languageMode;

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const setLanguageMode = useCallback((next: LanguageMode) => {
    setLanguageModeState(next);
    try {
      localStorage.setItem(LANGUAGE_STORAGE_KEY, next);
    } catch {
      // ignore storage failure
    }
    const resolved = next === "system" ? detectSystemLocale() : next;
    document.documentElement.lang = resolved;
    emit(LANGUAGE_CHANGE_EVENT, { mode: next, resolved }).catch(() => {});
  }, []);

  useEffect(() => {
    const onLanguageChange = () => {
      setSystemLocale(detectSystemLocale());
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === LANGUAGE_STORAGE_KEY) {
        setLanguageModeState(readStoredLanguageMode());
      }
    };
    window.addEventListener("languagechange", onLanguageChange);
    window.addEventListener("storage", onStorage);

    let unlistenSync: (() => void) | null = null;
    listen<{ mode?: string; resolved?: string }>(LANGUAGE_CHANGE_EVENT, (ev) => {
      const nextMode = ev.payload?.mode;
      if (nextMode === "system" || isResolvedLocale(nextMode)) {
        setLanguageModeState(nextMode);
      }
    })
      .then((fn) => {
        unlistenSync = fn;
      })
      .catch(() => {});

    return () => {
      window.removeEventListener("languagechange", onLanguageChange);
      window.removeEventListener("storage", onStorage);
      if (unlistenSync) unlistenSync();
    };
  }, []);

  const value = useMemo<I18nContextValue>(
    () => ({
      languageMode,
      locale,
      setLanguageMode,
      m: LOCALES[locale],
      fmt,
    }),
    [languageMode, locale, setLanguageMode]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within an I18nProvider");
  }
  return ctx;
}
