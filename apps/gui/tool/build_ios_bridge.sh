#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GUI_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(CDPATH= cd -- "$GUI_DIR/../.." && pwd)
PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export PATH

run_with_env() {
    if command -v mise >/dev/null 2>&1; then
        mise exec -- "$@"
    else
        "$@"
    fi
}

cd "$REPO_ROOT"
run_with_env node "$GUI_DIR/tool/generate_icons.mjs"

# Xcode exports SDKROOT for iphoneos/iphonesimulator, which breaks host build scripts
# and proc-macros if left set when Cargo invokes host cc/rustc.
unset SDKROOT

CARGO_PROFILE="debug"
CARGO_PROFILE_FLAG=""
case "${CONFIGURATION:-Debug}" in
    Debug) ;;
    *)
        CARGO_PROFILE="release"
        CARGO_PROFILE_FLAG="--release"
        ;;
esac

TARGETS=""
add_target() {
    case " $TARGETS " in
        *" $1 "*) ;;
        *) TARGETS="${TARGETS:+$TARGETS }$1" ;;
    esac
}

PLATFORM="${PLATFORM_NAME:-iphoneos}"
for arch in ${ARCHS:-arm64}; do
    case "$PLATFORM:$arch" in
        iphoneos:arm64|iphoneos:arm64e)
            add_target "aarch64-apple-ios"
            ;;
        iphonesimulator:arm64|iphonesimulator:arm64e)
            add_target "aarch64-apple-ios-sim"
            ;;
        iphonesimulator:x86_64)
            add_target "x86_64-apple-ios"
            ;;
        *)
            echo "Unsupported iOS target combination: PLATFORM_NAME=$PLATFORM ARCH=$arch" >&2
            exit 1
            ;;
    esac
done

CARGO_TARGET_ROOT="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
LIBS=""
for target in $TARGETS; do
    if [ -n "$CARGO_PROFILE_FLAG" ]; then
        run_with_env cargo build -p gui-bridge --locked --lib --target "$target" "$CARGO_PROFILE_FLAG"
    else
        run_with_env cargo build -p gui-bridge --locked --lib --target "$target"
    fi
    LIBS="${LIBS:+$LIBS }$CARGO_TARGET_ROOT/$target/$CARGO_PROFILE/libgui_bridge.a"
done

OUT_DIR="${SRCROOT:-$GUI_DIR/ios}/Flutter/ephemeral"
OUT_LIB="$OUT_DIR/libgui_bridge.a"
mkdir -p "$OUT_DIR"
# shellcheck disable=SC2086
lipo -create $LIBS -output "$OUT_LIB"
