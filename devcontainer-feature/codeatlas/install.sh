#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-latest}"
REPO="${REPO:-MarMV/codeatlas}"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64)  TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/codeatlas-${TARGET}.tar.gz"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/codeatlas-${TARGET}.tar.gz"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Installing codeatlas (${VERSION}, ${TARGET}) from ${URL}..."
curl -fsSL "$URL" -o "${TMP_DIR}/codeatlas.tar.gz"
tar -xzf "${TMP_DIR}/codeatlas.tar.gz" -C "$TMP_DIR"
BIN_PATH="$(find "$TMP_DIR" -type f -name codeatlas | head -n 1)"
install -m 0755 "$BIN_PATH" /usr/local/bin/codeatlas
codeatlas --version
