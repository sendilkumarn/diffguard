#!/bin/sh
set -eu

VERSION="${VERSION:-0.5.0}"
ARCH="${ARCH:-$(uname -m)}"
BINARY="${BINARY:-target/release/diffguard}"
OUT_DIR="${OUT_DIR:-dist}"
IDENTIFIER="${IDENTIFIER:-io.github.sendilkumarn.diffguard}"
INSTALL_LOCATION="${INSTALL_LOCATION:-/usr/local/bin}"

if [ ! -x "$BINARY" ]; then
    echo "diffguard: binary not found or not executable at '$BINARY'" >&2
    exit 1
fi

if ! command -v pkgbuild >/dev/null 2>&1; then
    echo "diffguard: 'pkgbuild' is required (macOS only)" >&2
    exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE"
install -m 755 "$BINARY" "$STAGE/diffguard"

mkdir -p "$OUT_DIR"
OUT_PKG="${OUT_DIR}/diffguard-${VERSION}-macos-${ARCH}.pkg"

if [ -n "${SIGN_IDENTITY:-}" ]; then
    pkgbuild \
        --root "$STAGE" \
        --identifier "$IDENTIFIER" \
        --version "$VERSION" \
        --install-location "$INSTALL_LOCATION" \
        --sign "$SIGN_IDENTITY" \
        "$OUT_PKG"
else
    pkgbuild \
        --root "$STAGE" \
        --identifier "$IDENTIFIER" \
        --version "$VERSION" \
        --install-location "$INSTALL_LOCATION" \
        "$OUT_PKG"
fi

echo "Built $OUT_PKG"
