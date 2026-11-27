#!/usr/bin/env node
/**
 * Builds `core-daemon` (`prometheus-daemon`) and stages it into
 * `apps/desktop/src-tauri/binaries/prometheus-daemon-<target-triple>[.exe]`
 * so `tauri build` bundles a fresh self-contained sidecar inside `.app` / `.dmg` / `.msi` / `.exe`.
 */
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const desktopDir = resolve(__dirname, "..");
const workspaceRoot = resolve(desktopDir, "..", "..");
const binariesDir = join(desktopDir, "src-tauri", "binaries");

const isDev = process.argv.includes("--dev");
const profile = isDev ? "debug" : "release";

function detectTargetTriple() {
  if (process.env.TAURI_ENV_TARGET_TRIPLE) {
    return process.env.TAURI_ENV_TARGET_TRIPLE.trim();
  }
  const idx = process.argv.indexOf("--target");
  if (idx !== -1 && process.argv[idx + 1]) {
    return process.argv[idx + 1].trim();
  }
  const rustcOut = execFileSync("rustc", ["-vV"], { encoding: "utf8" });
  const hostLine = rustcOut
    .split(/\r?\n/)
    .find((line) => line.startsWith("host:"));
  if (!hostLine) {
    throw new Error("Unable to determine Rust host target triple from `rustc -vV`");
  }
  return hostLine.slice("host:".length).trim();
}

const targetTriple = detectTargetTriple();
const isWindowsTarget = targetTriple.includes("windows");
const exeSuffix = isWindowsTarget ? ".exe" : "";

const cargoArgs = [
  "build",
  "--manifest-path",
  join(workspaceRoot, "Cargo.toml"),
  "-p",
  "core-daemon",
];
if (!isDev) {
  cargoArgs.push("--release");
}
if (process.env.TAURI_ENV_TARGET_TRIPLE) {
  cargoArgs.push("--target", targetTriple);
}

console.log(
  `[prepare-sidecar] Building prometheus-daemon (${profile}) for ${targetTriple}...`
);
execFileSync("cargo", cargoArgs, { stdio: "inherit" });

const targetSpecificPath = join(
  workspaceRoot,
  "target",
  targetTriple,
  profile,
  `prometheus-daemon${exeSuffix}`
);
const hostDefaultPath = join(
  workspaceRoot,
  "target",
  profile,
  `prometheus-daemon${exeSuffix}`
);

const builtBin = existsSync(targetSpecificPath)
  ? targetSpecificPath
  : hostDefaultPath;

if (!existsSync(builtBin)) {
  throw new Error(`Expected built daemon binary not found at: ${builtBin}`);
}

mkdirSync(binariesDir, { recursive: true });
const stagedSidecar = join(
  binariesDir,
  `prometheus-daemon-${targetTriple}${exeSuffix}`
);
copyFileSync(builtBin, stagedSidecar);
if (!isWindowsTarget) {
  chmodSync(stagedSidecar, 0o755);
}

console.log(`[prepare-sidecar] Staged sidecar -> ${stagedSidecar}`);
