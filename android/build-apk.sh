#!/usr/bin/env bash
# 构建 文析助手 Rust 版 Android APK（纯 Rust：eframe/egui + android-activity NativeActivity）
#
# 需要：
#   - Rust 目标 aarch64-linux-android（rustup target add aarch64-linux-android）
#   - Android NDK（提供 Android sysroot 的 libc/crt 对象）
#   - Android SDK build-tools（aapt2 / zipalign / apksigner）与 android.jar
#   - JDK（keytool 生成调试签名）
#
# 用法：android/build-apk.sh [输出 APK 路径]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
NDK="${ANDROID_NDK_HOME:-${NDK_HOME:-/opt/android-ndk-r27c}}"
BUILD_TOOLS="${BUILD_TOOLS:-$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)}"
PLATFORM_JAR="${PLATFORM_JAR:-$(ls -d "$SDK"/platforms/android-* | sort -V | tail -1)/android.jar}"
APKSIGNER="${APKSIGNER:-$BUILD_TOOLS/apksigner}"
KEYSTORE="${KEYSTORE:-$ROOT/android/debug.keystore}"
OUT="${1:-$ROOT/target/wenxi-android.apk}"

HOST_ARCH="$(uname -m)"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
SYSROOT="$TOOLCHAIN/sysroot"
API=24
TARGET=aarch64-linux-android

echo "== NDK: $NDK"
echo "== SDK build-tools: $BUILD_TOOLS"
echo "== platform jar: $PLATFORM_JAR"
echo "== host arch: $HOST_ARCH"

if [ ! -d "$SYSROOT/usr/lib/$TARGET/$API" ]; then
    echo "错误：找不到 Android NDK sysroot ($SYSROOT/usr/lib/$TARGET/$API)" >&2
    exit 1
fi

export ANDROID_NDK_HOME="$NDK"

if [ "$HOST_ARCH" = "x86_64" ]; then
    # CI / 常规 x86_64 主机：NDK 自带的 clang 可以直接运行。
    if [ -z "${AAPT2:-}" ]; then AAPT2="$BUILD_TOOLS/aapt2"; fi
    if [ -z "${ZIPALIGN:-}" ]; then ZIPALIGN="$BUILD_TOOLS/zipalign"; fi
    export CC_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android$API-clang"
    export CXX_aarch64_linux_android="$TOOLCHAIN/bin/aarch64-linux-android$API-clang++"
    export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android$API-clang"
else
    # aarch64 Linux（手机 proot）：NDK 只提供 x86_64 的 clang，用 Rust 自带的
    # aarch64 rust-lld 作为链接器，配合 NDK sysroot 完成链接；C 代码通过 qemu
    # 运行 NDK 的 x86_64 clang。
    if [ -z "${AAPT2:-}" ]; then
        if [ -x /opt/aapt2-override/aapt2 ]; then
            AAPT2=/opt/aapt2-override/aapt2
        else
            AAPT2="$ROOT/android/aapt2"
        fi
    fi
    if [ -z "${ZIPALIGN:-}" ]; then ZIPALIGN="$ROOT/android/zipalign"; fi
    RUST_LLD="${RUST_LLD:-$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld}"
    echo "== rust-lld: $RUST_LLD"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$RUST_LLD"
    CLANG_VER="$(ls "$TOOLCHAIN/lib/clang" | head -1)"
    CLANG_RUNTIME="$TOOLCHAIN/lib/clang/$CLANG_VER/lib/linux/aarch64"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C linker-flavor=ld.lld -C link-arg=--sysroot=$SYSROOT -C link-arg=-L$SYSROOT/usr/lib/$TARGET/$API -C link-arg=-L$SYSROOT/usr/lib/$TARGET -C link-arg=-L$CLANG_RUNTIME"
    export CC_aarch64_linux_android="$ROOT/android/ndk-clang --target=$TARGET$API"
    export CXX_aarch64_linux_android="$ROOT/android/ndk-clang++ --target=$TARGET$API"
    export AR_aarch64_linux_android="$ROOT/android/ndk-ar"
fi

echo "== cargo build (release, $TARGET)"
cargo build --release --target "$TARGET" -p wenxi-android

SO="$ROOT/target/$TARGET/release/libwenxi_android.so"
if [ ! -f "$SO" ]; then
    echo "错误：未生成 $SO" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== aapt2 link"
"$AAPT2" link \
    -o "$WORK/base.apk" \
    -I "$PLATFORM_JAR" \
    --manifest "$ROOT/android/AndroidManifest.xml" \
    --min-sdk-version "$API" \
    --target-sdk-version 33

echo "== package native library"
mkdir -p "$WORK/lib/arm64-v8a"
cp "$SO" "$WORK/lib/arm64-v8a/libwenxi_android.so"
python3 - "$WORK/base.apk" "$WORK/lib/arm64-v8a/libwenxi_android.so" <<'PYEOF'
import sys, zipfile
apk, so = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, "a", compression=zipfile.ZIP_STORED) as z:
    z.write(so, "lib/arm64-v8a/libwenxi_android.so")
PYEOF

echo "== zipalign"
"$ZIPALIGN" -f -p 4 "$WORK/base.apk" "$WORK/aligned.apk"

if [ ! -f "$KEYSTORE" ]; then
    echo "== generate debug keystore"
    keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
        -alias androiddebugkey -dname "CN=Android Debug,O=Android,C=US" \
        -keyalg RSA -keysize 2048 -validity 10000 >/dev/null
fi

echo "== apksigner"
mkdir -p "$(dirname "$OUT")"
"$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
    --out "$OUT" "$WORK/aligned.apk"
"$APKSIGNER" verify --print-certs "$OUT" >/dev/null

echo "== done: $OUT"
ls -lh "$OUT"
