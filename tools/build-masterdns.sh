#!/usr/bin/env bash
# Local helper for the MasterDNS binaries — the Actions workflow
# (.github/workflows/masterdns-binary.yml) is the authoritative build; this
# script exists so a laptop can reproduce the exact same binary without
# reading YAML. Not used on the VPS (no toolchain builds there — standing rule).
set -euo pipefail

PIN="${1:-74385bc9854d4f4aab9cb7d78dc8c90de75860bd}"
NDK="${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# StormDNS (iampedii fork of MasterDnsVPN, branch feat/whitedns-android-client)
# — schema carries the split upload/download duplication, channels, pools and
# the ping watchdog. See the workflow header for the session-compatibility
# proof against stock MasterDnsVPN servers.
git clone --depth 1 https://github.com/iampedii/StormDNS.git "$work/src"
cd "$work/src"
git fetch --depth 1 origin "$PIN"
git checkout -q FETCH_HEAD
test "$(git rev-parse HEAD)" = "$PIN"

build() {
  local ABI="$1" GOARCH="$2" GOARM="${3:-}"
  local OUT="$PWD/../out/$ABI/libstormdns.so"
  mkdir -p "$(dirname "$OUT")"
  echo "==> $ABI ($GOARCH)"
  # android/arm needs external (cgo) linking — Go's internal linker refuses
  # that pair. arm64 stays CGO-free; arm goes through the NDK clang.
  if [ "$GOARCH" = "arm" ]; then
    env GOOS=android GOARCH="$GOARCH" GOARM="$GOARM" CGO_ENABLED=1 \
      CC="$TOOLCHAIN/armv7a-linux-androideabi24-clang" \
      go build -trimpath -buildmode=pie \
        -ldflags "-s -w -extldflags '-Wl,-z,max-page-size=16384 -Wl,-z,relro -Wl,-z,now'" \
        -o "$OUT" ./cmd/client
  else
    env GOOS=android GOARCH="$GOARCH" CGO_ENABLED=0 \
      go build -trimpath -buildmode=pie \
        -ldflags "-s -w -extldflags '-Wl,-z,max-page-size=16384 -Wl,-z,relro -Wl,-z,now'" \
        -o "$OUT" ./cmd/client
  fi
  "$TOOLCHAIN/llvm-strip" --strip-unneeded "$OUT" || true
  test -s "$OUT"
}

build arm64-v8a   arm64
build armeabi-v7a arm 7

echo "Done:"
ls -la "$PWD/../out"/*/libstormdns.so
