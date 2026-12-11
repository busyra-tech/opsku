# OpsKu

**Security-first, hybrid (non-Docker + Docker) Rust server control plane & outbound agent.**

Built in Rust (Edition 2024, Apache-2.0) to close operational and security gaps in multi-server fleet tools:

- **Single-binary Core (`opsku-core`):** native SQLite (default, zero MongoDB) with embedded Web UI and authenticated Prometheus `/metrics`.
- **Fail-Closed Defaults:** refuses to boot on missing/placeholder secrets; defaults to `127.0.0.1` loopback bind unless explicitly opted in.
- **Zero-Inbound Outbound Agent (`opsku-agent`):** Ed25519 keypair generated locally (`0600`), challenge-response WS auth, works natively behind NAT VPS / CGNAT / private VPCs.
- **Scoped Capabilities:** `observe` (default), `ops`, `deploy`, and `shell` (**OFF by default**, cannot be escalated remotely by Core).
- **Hybrid Runtime:** auto-detects `systemd`, Docker, `nftables`, and `cloudflared` — works identically on bare-metal/non-Docker VPS and Docker hosts.
- **Production Guardrails:** Compose Security Linter (blocks `0.0.0.0` DB ports, `privileged: true`, default secrets), per-node deploy concurrency lock (`1/server`), healthcheck-gated auto-rollback, `env=prod` approval gate, Safe Pull cooldown + Trivy scan gate, TTL-scoped `nftables` IP whitelist, verified backups (`gzip -t` + SHA-256 + S3/R2 SigV4 + pre-restore snapshot), and multiplexed Web PTY Terminal + live logs.
- **Official MCP Server (`opsku-mcp`):** expose guarded OpsKu tools to AI coding agents (Hermes, Antigravity, T3 Code, Claude Code) without handing out raw root SSH.

---

## Quick Start

### 1. Run `opsku-core` (Docker — 1 Container, No External DB)

```bash
docker run -d --name opsku-core \
  -p 127.0.0.1:8090:8090 \
  -v opsku_data:/data \
  -e OPSKU_SIGNING_KEY="$(openssl rand -hex 32)" \
  -e OPSKU_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  ghcr.io/busyra-tech/opsku-core:latest
```

Open `http://127.0.0.1:8090` and issue a 10-minute enrollment token.

### 2. Install `opsku-agent` on a Linux VPS

```bash
curl -fsSL https://github.com/busyra-tech/opsku/releases/download/v0.1.3/install-agent.sh -o install-agent.sh
sudo bash install-agent.sh --release v0.1.3 https://your-opsku-core.example <ENROLLMENT_TOKEN>
```

Edit `/etc/opsku-agent/agent.toml` on the VPS to opt into additional capabilities (`ops`, `deploy`, `shell`).

### 3. Connect AI Agents via MCP (`opsku-mcp`)

```json
{
  "mcpServers": {
    "opsku": {
      "command": "opsku-mcp",
      "env": {
        "OPSKU_CORE_URL": "http://127.0.0.1:8090",
        "OPSKU_ADMIN_TOKEN": "YOUR_ADMIN_TOKEN"
      }
    }
  }
}
```

---

## Workspace Crates

| Crate | Role |
|---|---|
| `crates/opsku-protocol` | Wire envelopes, Ed25519 challenge-response, Compose Security Linter, `nftables` renderer |
| `crates/opsku-agent` | Outbound hybrid server agent, PTY/log multiplexer, S3/R2 SigV4 backup & restore |
| `crates/opsku-core` | Single-binary Axum + SQLite control plane, scheduler, Prometheus `/metrics`, embedded UI |
| `crates/opsku-mcp` | Official JSON-RPC 2.0 stdio MCP server for AI coding agents |

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [`docs/SPEC.md`](docs/SPEC.md) for full architecture and VPSku integration contracts.
