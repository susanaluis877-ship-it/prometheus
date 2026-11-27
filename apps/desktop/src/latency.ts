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
  tel: NodeRuntimeTelemetry | undefined
): string | undefined {
  if (!tel) return undefined;
  const balanced = tel.latency_ms;
  const real = tel.real_latency_ms;
  if (balanced != null && real != null) {
    return `平衡延迟 ${balanced} ms（不含握手）· 真实延迟 ${real} ms（含建连首包）`;
  }
  if (balanced != null) {
    return `延迟 ${balanced} ms（重新测速后可同时查看平衡与真实延迟）`;
  }
  if (real != null) {
    return `真实延迟 ${real} ms`;
  }
  return undefined;
}
