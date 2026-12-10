#!/usr/bin/env bash
set -euo pipefail

# OpsKu Agent systemd installer (observe-only default, zero inbound ports)
# Mode 1 (GitHub Release with mandatory SHA256SUMS.txt verification):
#   sudo ./install-agent.sh --release <v0.1.0> <core_http_url> <enrollment_token> [repo]
# Mode 2 (Local binary):
#   sudo ./install-agent.sh <binary_path> <core_http_url> <enrollment_token> [expected_sha256]

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root (sudo)" >&2
  exit 1
fi

TMP_DIR=""
cleanup() { [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"; }
trap cleanup EXIT

if [ "${1:-}" = "--release" ]; then
  TAG="${2:?release tag required (e.g. v0.1.0)}"
  CORE_URL="${3:?core http url required}"
  TOKEN="${4:?enrollment token required}"
  REPO="${5:-busyra-tech/opsku}"

  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) ASSET="opsku-agent-linux-x86_64" ;;
    aarch64|arm64) ASSET="opsku-agent-linux-aarch64" ;;
    *) echo "ERROR: unsupported architecture '$ARCH' (build from source with cargo build --release -p opsku-agent)" >&2; exit 1 ;;
  esac

  TMP_DIR="$(mktemp -d /tmp/opsku-install.XXXXXX)"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

  EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f {print $1}' "${TMP_DIR}/SHA256SUMS.txt")"
  if [ -z "$EXPECTED_SHA" ]; then
    echo "ERROR: $ASSET not listed in SHA256SUMS.txt" >&2
    exit 1
  fi
  BIN_SRC="${TMP_DIR}/${ASSET}"
else
  BIN_SRC="${1:?binary path required}"
  CORE_URL="${2:?core http url required}"
  TOKEN="${3:?enrollment token required}"
  EXPECTED_SHA="${4:-}"
fi

if [ -n "$EXPECTED_SHA" ]; then
  ACTUAL_SHA="$(sha256sum "$BIN_SRC" | awk '{print $1}')"
  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "ERROR: SHA-256 mismatch (expected $EXPECTED_SHA, got $ACTUAL_SHA)" >&2
    exit 1
  fi
fi

install -m 0755 "$BIN_SRC" /usr/local/bin/opsku-agent
mkdir -p /etc/opsku-agent /var/lib/opsku-agent
chmod 0700 /etc/opsku-agent /var/lib/opsku-agent

/usr/local/bin/opsku-agent enroll "$CORE_URL" "$TOKEN" /etc/opsku-agent/agent.toml /var/lib/opsku-agent
chmod 0600 /etc/opsku-agent/agent.toml

cat > /etc/systemd/system/opsku-agent.service <<'UNIT'
[Unit]
Description=OpsKu Outbound Server Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/opsku-agent /etc/opsku-agent/agent.toml
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now opsku-agent.service
systemctl is-active --quiet opsku-agent.service
echo "opsku-agent installed and active (capabilities: observe only; edit /etc/opsku-agent/agent.toml to opt in)."
