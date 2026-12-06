#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-latest}"
REPO="${REPO:-MarMv-nodev/SkellyCode}"
VERIFY_COSIGN="${VERIFYCOSIGN:-${VERIFY_COSIGN:-false}}"
ARCH="$(uname -m)"

if ! [[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "Invalid REPO format: $REPO" >&2
  exit 1
fi
if ! [[ "$VERSION" =~ ^(latest|v[0-9A-Za-z._-]+)$ ]]; then
  echo "Invalid VERSION format: $VERSION" >&2
  exit 1
fi

REPO_ESC="$(printf '%s' "$REPO" | sed 's/[.[\*^$()+?{|]/\\&/g')"
COSIGN_IDENTITY_REGEXP="${COSIGN_IDENTITY_REGEXP:-^https://github\.com/${REPO_ESC}/\.github/workflows/release\.yml@refs/tags/v.*$}"

case "$ARCH" in
  x86_64) TARGET="x86_64-unknown-linux-musl" ;;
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
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "$URL" -o "${TMP_DIR}/${TARBALL}"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "$SUMS_URL" -o "${TMP_DIR}/SHA256SUMS"

if [ "$VERIFY_COSIGN" = "true" ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    echo "VERIFY_COSIGN=true but 'cosign' is not installed" >&2
    exit 1
  fi
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "${SUMS_URL}.bundle" -o "${TMP_DIR}/SHA256SUMS.bundle"
  cosign verify-blob \
    --bundle "${TMP_DIR}/SHA256SUMS.bundle" \
    --certificate-identity-regexp "${COSIGN_IDENTITY_REGEXP}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "${TMP_DIR}/SHA256SUMS"
fi

EXPECTED_HASH="$(awk -v f="$TARBALL" '$2 == f || $2 == "*"f || $2 == "./"f { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if ! [[ "$EXPECTED_HASH" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Valid SHA-256 entry for ${TARBALL} missing from SHA256SUMS" >&2
  exit 1
fi
(cd "$TMP_DIR" && printf '%s  %s\n' "$EXPECTED_HASH" "$TARBALL" | sha256sum -c -)

tar --no-same-owner --no-same-permissions -xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR"
BIN_PATH="$(find "$TMP_DIR" -type f -name skellycode | head -n 1)"
install -m 0755 "$BIN_PATH" /usr/local/bin/skellycode
skellycode --version
