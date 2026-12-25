#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

CARGO_H="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_H="${RUSTUP_HOME:-$HOME/.rustup}"
export RUSTFLAGS="--remap-path-prefix=$ROOT_DIR=/src --remap-path-prefix=$HOME=/home/builder --remap-path-prefix=$CARGO_H=/cargo --remap-path-prefix=$RUSTUP_H=/rustup -C debuginfo=0 -C strip=symbols"
export CFLAGS="-ffile-prefix-map=$ROOT_DIR=/src -ffile-prefix-map=$HOME=/home/builder"
export CXXFLAGS="-ffile-prefix-map=$ROOT_DIR=/src -ffile-prefix-map=$HOME=/home/builder"
export CARGO_PROFILE_RELEASE_DEBUG=false
export CARGO_PROFILE_RELEASE_OPT_LEVEL=s
export CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

# Ensure `aws-lc-sys` / `ring` C/ASM compilers pick the right Apple SDK per target
IOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SIM_SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"

echo "[build-ios] Building core-ios (release) for aarch64-apple-ios..."
SDKROOT="$IOS_SDK" \
  CC_aarch64_apple_ios="$(xcrun --sdk iphoneos -f clang)" \
  AR_aarch64_apple_ios="$(xcrun --sdk iphoneos -f ar)" \
  CFLAGS_aarch64_apple_ios="-isysroot $IOS_SDK -miphoneos-version-min=$IPHONEOS_DEPLOYMENT_TARGET -ffile-prefix-map=$ROOT_DIR=/src -ffile-prefix-map=$HOME=/home/builder" \
  cargo build --release -p core-ios --target aarch64-apple-ios

echo "[build-ios] Building core-ios (release) for aarch64-apple-ios-sim..."
SDKROOT="$SIM_SDK" \
  CC_aarch64_apple_ios_sim="$(xcrun --sdk iphonesimulator -f clang)" \
  AR_aarch64_apple_ios_sim="$(xcrun --sdk iphonesimulator -f ar)" \
  CFLAGS_aarch64_apple_ios_sim="-isysroot $SIM_SDK -mios-simulator-version-min=$IPHONEOS_DEPLOYMENT_TARGET -ffile-prefix-map=$ROOT_DIR=/src -ffile-prefix-map=$HOME=/home/builder" \
  cargo build --release -p core-ios --target aarch64-apple-ios-sim

OUT_DIR="$ROOT_DIR/apps/ios/Frameworks"
XCFRAMEWORK="$OUT_DIR/PrometheusCore.xcframework"
mkdir -p "$OUT_DIR"
rm -rf "$XCFRAMEWORK"

echo "[build-ios] Packaging PrometheusCore.xcframework..."
xcodebuild -create-xcframework \
  -library "$ROOT_DIR/target/aarch64-apple-ios/release/libprometheus_ios.a" \
  -headers "$ROOT_DIR/crates/core-ios/include" \
  -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libprometheus_ios.a" \
  -headers "$ROOT_DIR/crates/core-ios/include" \
  -output "$XCFRAMEWORK"

ls -lh "$ROOT_DIR/target/aarch64-apple-ios/release/libprometheus_ios.a" \
       "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libprometheus_ios.a"
echo "[build-ios] Done -> $XCFRAMEWORK"
