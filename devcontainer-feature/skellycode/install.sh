#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-latest}"
REPO="${REPO:-MarMv-nodev/SkellyCode}"
VERIFY_COSIGN="${VERIFY_COSIGN:-false}"
COSIGN_IDENTITY_REGEXP="${COSIGN_IDENTITY_REGEXP:-https://github.com/${REPO}/}"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64)  TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

TARBALL="skellycode-${TARGET}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
URL="${BASE_URL}/${TARBALL}"
SUMS_URL="${BASE_URL}/SHA256SUMS"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Installing skellycode (${VERSION}, ${TARGET}) from ${URL}..."
curl -fsSL --proto '=https' "$URL" -o "${TMP_DIR}/${TARBALL}"
curl -fsSL --proto '=https' "$SUMS_URL" -o "${TMP_DIR}/SHA256SUMS"

if [ "$VERIFY_COSIGN" = "true" ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    echo "VERIFY_COSIGN=true but 'cosign' is not installed" >&2
    exit 1
  fi
  curl -fsSL --proto '=https' "${SUMS_URL}.bundle" -o "${TMP_DIR}/SHA256SUMS.bundle"
  cosign verify-blob \
    --bundle "${TMP_DIR}/SHA256SUMS.bundle" \
    --certificate-identity-regexp "${COSIGN_IDENTITY_REGEXP}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "${TMP_DIR}/SHA256SUMS"
fi

EXPECTED_LINE="$(grep -E "([[:space:]]|\*\.?/)${TARBALL}$" "${TMP_DIR}/SHA256SUMS" | head -n 1 || true)"
if [ -z "$EXPECTED_LINE" ]; then
  echo "Checksum entry for ${TARBALL} missing from SHA256SUMS" >&2
  exit 1
fi
EXPECTED_HASH="$(printf '%s\n' "$EXPECTED_LINE" | awk '{print $1}')"
(cd "$TMP_DIR" && printf '%s  %s\n' "$EXPECTED_HASH" "$TARBALL" | sha256sum -c -)

tar -xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR"
BIN_PATH="$(find "$TMP_DIR" -type f -name skellycode | head -n 1)"
install -m 0755 "$BIN_PATH" /usr/local/bin/skellycode
skellycode --version
