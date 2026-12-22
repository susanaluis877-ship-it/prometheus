import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Cpu, Globe, Terminal } from "lucide-react";

const iconCache = new Map<string, string | null>();
const inFlightKeys = new Set<string>();
const subscribers = new Set<() => void>();

function notifySubscribers() {
  for (const fn of subscribers) {
    fn();
  }
}

export function normalizeProcessIconKey(processPath?: string | null): string | null {
  const trimmed = processPath?.trim();
  if (!trimmed) return null;
  const appIdx = trimmed.indexOf(".app/");
  if (appIdx > 0) {
    return trimmed.slice(0, appIdx + 4);
  }
  return trimmed;
}

export function requestProcessIcons(paths: Array<string | null | undefined>) {
  const missing: string[] = [];
  for (const raw of paths) {
    const key = normalizeProcessIconKey(raw);
    if (!key) continue;
    if (iconCache.has(key) || inFlightKeys.has(key)) continue;
    inFlightKeys.add(key);
    missing.push(key);
  }
  if (missing.length === 0) return;

  invoke<Record<string, string | null>>("get_process_icons", { paths: missing })
    .then((res) => {
      for (const key of missing) {
        inFlightKeys.delete(key);
        iconCache.set(key, res[key] ?? null);
      }
      notifySubscribers();
    })
    .catch(() => {
      for (const key of missing) {
        inFlightKeys.delete(key);
        iconCache.set(key, null);
      }
    });
}

export function useProcessIconSubscription(): number {
  const [rev, setRev] = useState(0);
  useEffect(() => {
    const bump = () => setRev((v) => v + 1);
    subscribers.add(bump);
    return () => {
      subscribers.delete(bump);
    };
  }, []);
  return rev;
}

export function ProcessIcon({
  processPath,
  processName,
  size = 20,
}: {
  processPath?: string | null;
  processName?: string | null;
  size?: number;
}) {
  useProcessIconSubscription();
  const key = normalizeProcessIconKey(processPath);

  useEffect(() => {
    if (key && !iconCache.has(key) && !inFlightKeys.has(key)) {
      requestProcessIcons([key]);
    }
  }, [key]);

  const dataUrl = key ? iconCache.get(key) ?? null : null;
  const radius = Math.max(4, Math.round(size * 0.22));

  if (dataUrl) {
    return (
      <img
        src={dataUrl}
        alt=""
        width={size}
        height={size}
        draggable={false}
        className="shrink-0 select-none object-contain"
        style={{ width: size, height: size, borderRadius: radius }}
      />
    );
  }

  const iconPx = Math.max(10, Math.round(size * 0.56));
  const isSystemDaemon =
    !!processPath &&
    (processPath.startsWith("/usr/libexec/") ||
      processPath.startsWith("/System/Library/") ||
      processPath.startsWith("/Library/"));

  return (
    <span
      className="inline-flex shrink-0 items-center justify-center"
      style={{
        width: size,
        height: size,
        borderRadius: radius,
        backgroundColor: "var(--bg-subtle)",
        border: "1px solid var(--border-subtle)",
        color: "var(--text-muted)",
      }}
    >
      {!processName ? (
        <Globe style={{ width: iconPx, height: iconPx }} />
      ) : isSystemDaemon ? (
        <Cpu style={{ width: iconPx, height: iconPx }} />
      ) : (
        <Terminal style={{ width: iconPx, height: iconPx }} />
      )}
    </span>
  );
}
