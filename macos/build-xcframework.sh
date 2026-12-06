#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/macos/Frameworks"

(cd "${ROOT_DIR}/rust" && cargo build --release --locked --lib --target aarch64-apple-darwin)
rm -rf "${OUT_DIR}/JimmyProofTunnel.xcframework"
mkdir -p "${OUT_DIR}"

xcodebuild -create-xcframework \
  -library "${ROOT_DIR}/rust/target/aarch64-apple-darwin/release/libjimmyproof.a" \
  -headers "${ROOT_DIR}/rust/include" \
  -output "${OUT_DIR}/JimmyProofTunnel.xcframework"
