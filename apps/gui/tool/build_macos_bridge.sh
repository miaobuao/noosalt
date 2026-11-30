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

# Ensure Cargo/cc resolves macOS SDK headers inside Xcode Run Script phases,
# where XcodeDefault.xctoolchain/usr/bin/cc precedes /usr/bin/cc on PATH.
unset IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET WATCHOS_DEPLOYMENT_TARGET
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export SDKROOT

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

ARCH_LIST="${ARCHS:-$(uname -m)}"
for arch in $ARCH_LIST; do
    case "$arch" in
        arm64|aarch64)
            add_target "aarch64-apple-darwin"
            ;;
        x86_64)
            add_target "x86_64-apple-darwin"
            ;;
        *)
            echo "Unsupported macOS architecture: $arch" >&2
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
    LIBS="${LIBS:+$LIBS }$CARGO_TARGET_ROOT/$target/$CARGO_PROFILE/libgui_bridge.dylib"
done

FRAMEWORKS_DIR="${TARGET_BUILD_DIR:?TARGET_BUILD_DIR must be set}/${FRAMEWORKS_FOLDER_PATH:?FRAMEWORKS_FOLDER_PATH must be set}"
OUT_LIB="$FRAMEWORKS_DIR/libgui_bridge.dylib"
mkdir -p "$FRAMEWORKS_DIR"
# shellcheck disable=SC2086
lipo -create $LIBS -output "$OUT_LIB"
install_name_tool -id "@rpath/libgui_bridge.dylib" "$OUT_LIB"

SIGN_IDENTITY="${EXPANDED_CODE_SIGN_IDENTITY:-${CODE_SIGN_IDENTITY:--}}"
if [ -z "$SIGN_IDENTITY" ] || [ "$SIGN_IDENTITY" = "-" ]; then
    codesign --force --sign - --timestamp=none "$OUT_LIB"
else
    if [ "${ENABLE_HARDENED_RUNTIME:-NO}" = "YES" ]; then
        codesign --force --sign "$SIGN_IDENTITY" --options runtime --timestamp "$OUT_LIB"
    else
        codesign --force --sign "$SIGN_IDENTITY" --timestamp "$OUT_LIB"
    fi
fi
