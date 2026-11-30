import { fmt, getMessages, type ResolvedLocale } from "./i18n";
import type { LatencyDisplayMode, NodeRuntimeTelemetry } from "./types";

export const LATENCY_MODE_STORAGE_KEY = "prometheus-latency-mode";
export const LATENCY_MODE_EVENT = "prometheus-latency-mode-sync";

export function readStoredLatencyMode(): LatencyDisplayMode {
  try {
    const saved = localStorage.getItem(LATENCY_MODE_STORAGE_KEY);
    if (saved === "real" || saved === "balanced") return saved;
  } catch {
    // ignore storage access failures
  }
  return "balanced";
}

export function pickLatencyMs(
  tel: NodeRuntimeTelemetry | undefined,
  mode: LatencyDisplayMode
): number | null {
  if (!tel) return null;
  if (mode === "real") {
    return tel.real_latency_ms ?? tel.latency_ms ?? null;
  }
  return tel.latency_ms ?? null;
}

export function formatLatencyTooltip(
  tel: NodeRuntimeTelemetry | undefined,
  locale?: ResolvedLocale
): string | undefined {
  if (!tel) return undefined;
  const lat = getMessages(locale).latency;
  const balanced = tel.latency_ms;
  const real = tel.real_latency_ms;
  if (balanced != null && real != null) {
    return fmt(lat.tooltipDual, { balanced, real });
  }
  if (balanced != null) {
    return fmt(lat.tooltipBalancedOnly, { balanced });
  }
  if (real != null) {
    return fmt(lat.tooltipRealOnly, { real });
  }
  return undefined;
}
