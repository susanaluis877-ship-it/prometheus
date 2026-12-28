#!/usr/bin/env bash
set -euo pipefail

# Builds privacy-sanitized macOS arm64 release artifacts (`.app.zip`, `.dmg`, `SHA256SUMS.txt`)
# into OUT_DIR and ALWAYS removes local `target/release/bundle` afterwards so Spotlight /
# LaunchServices never index duplicate `Prometheus.app` bundles.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(node -p "require('$ROOT_DIR/apps/desktop/package.json').version")"
TAG="v${VERSION}"
OUT_DIR="${1:-/tmp/prometheus-release-${TAG}}"

CARGO_H="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_H="${RUSTUP_HOME:-$HOME/.rustup}"
export PATH="$CARGO_H/bin:$PATH"
export RUSTFLAGS="--remap-path-prefix=$ROOT_DIR=/src --remap-path-prefix=$HOME=/home/builder --remap-path-prefix=$CARGO_H=/cargo --remap-path-prefix=$RUSTUP_H=/rustup -C debuginfo=0 -C strip=symbols"
export CFLAGS="-ffile-prefix-map=$ROOT_DIR=/src -ffile-prefix-map=$HOME=/home/builder"
export CXXFLAGS="-ffile-prefix-map=$ROOT_DIR=/src -ffile-prefix-map=$HOME=/home/builder"
export CARGO_PROFILE_RELEASE_DEBUG=false

cleanup_bundles() {
  rm -rf "$ROOT_DIR/target/release/bundle" \
         "$ROOT_DIR/apps/ios/build" \
         "$ROOT_DIR/apps/ios/build-sim" \
         "$ROOT_DIR/apps/ios/build-release"
}
trap cleanup_bundles EXIT

cd "$ROOT_DIR/apps/desktop"
npm run tauri build -- --bundles app,dmg

APP_BUNDLE="$ROOT_DIR/target/release/bundle/macos/Prometheus.app"
DMG_SRC="$(ls -1 "$ROOT_DIR/target/release/bundle/dmg/"*.dmg | head -n 1)"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$OUT_DIR/Prometheus-${TAG}-macos-arm64.app.zip"
cp "$DMG_SRC" "$OUT_DIR/Prometheus-${TAG}-macos-arm64.dmg"
(
  cd "$OUT_DIR"
  shasum -a 256 "Prometheus-${TAG}-macos-arm64.app.zip" "Prometheus-${TAG}-macos-arm64.dmg" > SHA256SUMS.txt
)

echo "[build-macos-release] Packaged sanitized assets -> $OUT_DIR"
ls -lh "$OUT_DIR"
cat "$OUT_DIR/SHA256SUMS.txt"
