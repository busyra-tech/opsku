#!/usr/bin/env bash
set -euo pipefail

# OpsKu Agent systemd installer (observe-only default, zero inbound ports)
# Usage: sudo ./install-agent.sh <binary_path> <core_http_url> <enrollment_token> [expected_sha256]

BIN_SRC="${1:?binary path required}"
CORE_URL="${2:?core http url required}"
TOKEN="${3:?enrollment token required}"
EXPECTED_SHA="${4:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root (sudo)" >&2
  exit 1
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
