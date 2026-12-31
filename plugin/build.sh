#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PLUGIN_DIR="$ROOT_DIR/plugin"
BUILD_ROOT="$ROOT_DIR/build/plugin"
BUNDLE_OUT="$ROOT_DIR/build/VoiceKeyASRPlugin.bundle"

TYPEWHISPER_APP="${TYPEWHISPER_APP:-/Applications/TypeWhisper.app}"
HOST_FRAMEWORK_DIR="$TYPEWHISPER_APP/Contents/Frameworks"
HOST_SDK_BIN="$HOST_FRAMEWORK_DIR/TypeWhisperPluginSDK.framework/Versions/A/TypeWhisperPluginSDK"
TW_SDK_TAG="${TW_SDK_TAG:-v1.9.2}"
ARCH="${ARCH:-arm64}"
MIN_MACOS="${MIN_MACOS:-14.0}"

if [[ ! -f "$HOST_SDK_BIN" ]]; then
    echo "ERROR: TypeWhisperPluginSDK.framework not found at $HOST_SDK_BIN" >&2
    echo "Set TYPEWHISPER_APP=/path/to/TypeWhisper.app and retry." >&2
    exit 1
fi

SDKROOT="${SDKROOT:-$(xcrun --show-sdk-path)}"
# On CLT-only installs where MacOSX27.sdk requires Xcode's SwiftUIMacros plugin for @State,
# prefer MacOSX26.sdk if present and Xcode is not selected.
if [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk" && "$SDKROOT" == *CommandLineTools*MacOSX*.sdk ]]; then
    SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk"
fi
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

mkdir -p "$BUILD_ROOT/opus_obj" "$BUILD_ROOT/mbedtls_obj" "$BUILD_ROOT/core_obj" "$BUILD_ROOT/sdk/src"

# 1. Build vendored libopus.a (Apple Clang)
if [[ ! -f "$BUILD_ROOT/libopus.a" ]]; then
    echo "[1/5] Building libopus.a ($ARCH, macOS $MIN_MACOS)..."
    OPUS_CFLAGS=(
        -O2 -w -arch "$ARCH" -mmacosx-version-min="$MIN_MACOS" -isysroot "$SDKROOT"
        -DOPUS_BUILD -DHAVE_LRINTF -DHAVE_LRINT -DVAR_ARRAYS -DFLOATING_POINT
        -DPACKAGE_VERSION=\"1.5.2\"
        -I"$ROOT_DIR/third_party/opus/include"
        -I"$ROOT_DIR/third_party/opus/celt"
        -I"$ROOT_DIR/third_party/opus/silk"
        -I"$ROOT_DIR/third_party/opus/silk/float"
        -I"$ROOT_DIR/third_party/opus/src"
    )
    printf '%s\0' \
        "$ROOT_DIR"/third_party/opus/src/*.c \
        "$ROOT_DIR"/third_party/opus/celt/*.c \
        "$ROOT_DIR"/third_party/opus/silk/*.c \
        "$ROOT_DIR"/third_party/opus/silk/float/*.c \
        | xargs -0 -P "$JOBS" -I{} bash -c '
            src="$1"; shift
            out="'"$BUILD_ROOT"'/opus_obj/$(basename "${src%.c}.o")"
            clang -c "$@" "$src" -o "$out"
        ' _ {} "${OPUS_CFLAGS[@]}"
    ar rcs "$BUILD_ROOT/libopus.a" "$BUILD_ROOT"/opus_obj/*.o
else
    echo "[1/5] Using cached libopus.a"
fi

# 2. Build vendored libmbedtls.a (Apple Clang)
if [[ ! -f "$BUILD_ROOT/libmbedtls.a" ]]; then
    echo "[2/5] Building libmbedtls.a ($ARCH, macOS $MIN_MACOS)..."
    MBEDTLS_CFLAGS=(
        -O2 -w -arch "$ARCH" -mmacosx-version-min="$MIN_MACOS" -isysroot "$SDKROOT"
        -DMBEDTLS_USER_CONFIG_FILE=\"mbedtls_user_config.h\"
        -I"$ROOT_DIR/src"
        -I"$ROOT_DIR/third_party/mbedtls/include"
        -I"$ROOT_DIR/third_party/mbedtls/library"
    )
    printf '%s\0' "$ROOT_DIR"/third_party/mbedtls/library/*.c \
        | xargs -0 -P "$JOBS" -I{} bash -c '
            src="$1"; shift
            out="'"$BUILD_ROOT"'/mbedtls_obj/$(basename "${src%.c}.o")"
            clang -c "$@" "$src" -o "$out"
        ' _ {} "${MBEDTLS_CFLAGS[@]}"
    ar rcs "$BUILD_ROOT/libmbedtls.a" "$BUILD_ROOT"/mbedtls_obj/*.o
else
    echo "[2/5] Using cached libmbedtls.a"
fi

# 3. Build VoiceKey C++23 core + C ABI (libvkcore.a)
echo "[3/5] Building libvkcore.a ($ARCH, C++23)..."
CORE_SRCS=(
    "$ROOT_DIR/src/util.cpp"
    "$ROOT_DIR/src/pb.cpp"
    "$ROOT_DIR/src/json.cpp"
    "$ROOT_DIR/src/crypto.cpp"
    "$ROOT_DIR/src/net.cpp"
    "$ROOT_DIR/src/opus.cpp"
    "$ROOT_DIR/src/audio.cpp"
    "$ROOT_DIR/src/wetype.cpp"
    "$ROOT_DIR/src/qwen.cpp"
    "$ROOT_DIR/src/doubao.cpp"
    "$ROOT_DIR/src/ifly.cpp"
    "$ROOT_DIR/src/baidu.cpp"
    "$ROOT_DIR/src/sogou.cpp"
    "$ROOT_DIR/src/vk_capi.cpp"
)
CORE_CXXFLAGS=(
    -O2 -std=c++23 -Wall -Wextra -arch "$ARCH" -mmacosx-version-min="$MIN_MACOS" -isysroot "$SDKROOT"
    -DMBEDTLS_USER_CONFIG_FILE=\"mbedtls_user_config.h\"
    -I"$ROOT_DIR/src"
    -isystem "$ROOT_DIR/third_party/opus/include"
    -isystem "$ROOT_DIR/third_party/mbedtls/include"
)
rm -f "$BUILD_ROOT"/core_obj/*.o "$BUILD_ROOT/libvkcore.a"
printf '%s\0' "${CORE_SRCS[@]}" \
    | xargs -0 -P "$JOBS" -I{} bash -c '
        src="$1"; shift
        out="'"$BUILD_ROOT"'/core_obj/$(basename "${src%.cpp}.o")"
        clang++ -c "$@" "$src" -o "$out"
    ' _ {} "${CORE_CXXFLAGS[@]}"
ar rcs "$BUILD_ROOT/libvkcore.a" "$BUILD_ROOT"/core_obj/*.o

# 4. Fetch & emit TypeWhisperPluginSDK.swiftmodule matching host version
SDK_MODULE="$BUILD_ROOT/sdk/TypeWhisperPluginSDK.swiftmodule"
SDK_STAMP="$BUILD_ROOT/sdk/.tag-$TW_SDK_TAG"
if [[ ! -f "$SDK_MODULE" || ! -f "$SDK_STAMP" ]]; then
    echo "[4/5] Fetching TypeWhisperPluginSDK ($TW_SDK_TAG) and emitting swiftmodule..."
    rm -rf "$BUILD_ROOT/sdk"
    mkdir -p "$BUILD_ROOT/sdk/src"

    python3 - "$TW_SDK_TAG" "$BUILD_ROOT/sdk/src" <<'PY'
import json, sys, urllib.request
from pathlib import Path

tag, out_dir = sys.argv[1], Path(sys.argv[2])
api_url = f"https://api.github.com/repos/TypeWhisper/typewhisper-mac/contents/TypeWhisperPluginSDK/Sources/TypeWhisperPluginSDK?ref={tag}"
req = urllib.request.Request(api_url, headers={"User-Agent": "voicekey-asr-plugin-builder"})
with urllib.request.urlopen(req, timeout=30) as resp:
    entries = json.load(resp)

swift_entries = [e for e in entries if e.get("name", "").endswith(".swift")]
if not swift_entries:
    raise SystemExit("No Swift files found in TypeWhisperPluginSDK")

for entry in swift_entries:
    dest = out_dir / entry["name"]
    dreq = urllib.request.Request(entry["download_url"], headers={"User-Agent": "voicekey-asr-plugin-builder"})
    with urllib.request.urlopen(dreq, timeout=30) as r:
        dest.write_bytes(r.read())
print(f"Downloaded {len(swift_entries)} TypeWhisperPluginSDK Swift files ({tag})")
PY

    swiftc \
        -emit-module \
        -emit-module-path "$SDK_MODULE" \
        -parse-as-library \
        -module-name TypeWhisperPluginSDK \
        -target "${ARCH}-apple-macosx${MIN_MACOS}" \
        -sdk "$SDKROOT" \
        -O \
        "$BUILD_ROOT"/sdk/src/*.swift
    touch "$SDK_STAMP"
else
    echo "[4/5] Using cached TypeWhisperPluginSDK.swiftmodule ($TW_SDK_TAG)"
fi

# 5. Compile Swift plugin & assemble macOS .bundle
echo "[5/5] Compiling and bundling VoiceKeyASRPlugin.bundle..."
swiftc \
    -c \
    -O \
    -parse-as-library \
    -module-name VoiceKeyASRPlugin \
    -target "${ARCH}-apple-macosx${MIN_MACOS}" \
    -sdk "$SDKROOT" \
    -I "$BUILD_ROOT/sdk" \
    -I "$PLUGIN_DIR/CVoiceKey" \
    "$PLUGIN_DIR/VoiceKeyASRPlugin/VoiceKeyASRPlugin.swift" \
    -o "$BUILD_ROOT/VoiceKeyASRPlugin.o"

rm -rf "$BUNDLE_OUT"
mkdir -p "$BUNDLE_OUT/Contents/MacOS" "$BUNDLE_OUT/Contents/Resources"

clang++ \
    -bundle \
    -arch "$ARCH" \
    -mmacosx-version-min="$MIN_MACOS" \
    -isysroot "$SDKROOT" \
    -o "$BUNDLE_OUT/Contents/MacOS/VoiceKeyASRPlugin" \
    "$BUILD_ROOT/VoiceKeyASRPlugin.o" \
    "$BUILD_ROOT/libvkcore.a" \
    "$BUILD_ROOT/libopus.a" \
    "$BUILD_ROOT/libmbedtls.a" \
    -F "$HOST_FRAMEWORK_DIR" \
    -framework TypeWhisperPluginSDK \
    -framework AppKit \
    -framework SwiftUI \
    -framework Foundation \
    -L/usr/lib/swift \
    -Wl,-rpath,/usr/lib/swift

cp "$PLUGIN_DIR/VoiceKeyASRPlugin/Info.plist" "$BUNDLE_OUT/Contents/Info.plist"
cp "$PLUGIN_DIR/VoiceKeyASRPlugin/manifest.json" "$BUNDLE_OUT/Contents/Resources/manifest.json"

codesign --force --sign - "$BUNDLE_OUT"

# Verify every undefined TypeWhisperPluginSDK symbol resolves against the installed host framework
python3 - "$BUNDLE_OUT/Contents/MacOS/VoiceKeyASRPlugin" "$HOST_SDK_BIN" <<'PY'
import subprocess, sys

plugin_bin, host_sdk = sys.argv[1], sys.argv[2]
undef = set(subprocess.check_output(["nm", "-u", plugin_bin], text=True).splitlines())
sdk_needed = {s.strip() for s in undef if "20TypeWhisperPluginSDK" in s}

defined_raw = subprocess.check_output(["nm", "-gU", host_sdk], text=True).splitlines()
defined = set()
for line in defined_raw:
    parts = line.split()
    if parts:
        defined.add(parts[-1])

missing = sorted(sdk_needed - defined)
if missing:
    print("ERROR: Missing TypeWhisperPluginSDK symbols in host framework:", file=sys.stderr)
    for m in missing:
        print("  ", m, file=sys.stderr)
    sys.exit(1)
print(f"ABI check passed: all {len(sdk_needed)} TypeWhisperPluginSDK symbols resolved in host framework.")
PY

echo "Built: $BUNDLE_OUT"
