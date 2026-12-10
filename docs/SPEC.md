# OpsKu Technical Specification (`v0.1.0-draft`)

> **One-liner:** Security-first, hybrid (non-Docker + Docker) Rust server control plane & outbound agent — open-source (Apache-2.0), zero MongoDB, and natively embeddable as the agent engine for **VPSku**.

---

## 1. Problem Statement & Differentiation vs. Komodo v2

Based on audited Komodo v2 (`v2.3.4`) architecture and open community issues (2026), **OpsKu** targets six concrete gaps without duplicating Komodo's entire surface area:

| # | Gap in Komodo v2 | OpsKu Design Requirement |
|---|---|---|
| 1 | Requires MongoDB (3 containers, ~250 MB RAM) or non-native FerretDB | **Single-binary Core** with native **SQLite (default)** and **PostgreSQL (optional)** via `sqlx 0.8`. |
| 2 | Permissive defaults (Issue #1676: default secrets booted & `0.0.0.0:9120` exposed) + full `docker.sock` access | **Fail-closed startup** (refuse boot on default/weak secrets), default bind `127.0.0.1`, and **scoped agent capabilities** (`observe`, `ops`, `deploy`, `shell`). |
| 3 | Docker/Compose/Swarm only; blind to bare-metal / non-Docker VPS | **Hybrid Agent** with runtime capability auto-discovery: always manages host telemetry, `systemd`, logs, cron, firewall; enables Docker/Compose module only when `docker.sock` is present & permitted. |
| 4 | No verified DB/volume backup or temporary DB access controls | Built-in **Backup Runner** (`pg_dump`, `mysqldump`, tar + `gzip -t` + SHA-256 + S3/R2 upload) and **TTL-scoped Firewall Whitelist** (`nftables`/`ufw`). |
| 5 | Parallel batch deploys without concurrency cap (#1672), no self-update rollback (#1669), no prod approval gate | **Per-server deploy concurrency limit (default `1`)**, dry-run diff + **approval gate** on `env=prod`, and **healthcheck-gated auto-rollback** for both stacks and agent self-updates. |
| 6 | No reverse proxy/tunnel management & minimal metrics export | Optional **Cloudflare Tunnel / Caddy route adapter**, native **Prometheus `/metrics`**, and Telegram/Webhook alerts. |

---

## 2. Architecture: 1 Workspace, 2 Distributions (Open-Core)

OpsKu uses a single **Rust Edition 2024** Cargo workspace aligned with `vpsku-api` (`axum 0.8`, `sqlx 0.8`, `tokio 1`, `serde`, `uuid`, `chrono`, `sha2`, `sysinfo 0.33`).

```text
opsku/
├── Cargo.toml                  # Workspace root (Edition 2024, Apache-2.0)
├── docs/
│   └── SPEC.md                 # This specification
├── crates/
│   ├── opsku-protocol/         # Shared wire types, Ed25519 auth, capabilities, error codes
│   ├── opsku-agent/            # Static binary (x86_64/arm64 musl, ~8–12 MB) for every VPS
│   └── opsku-core/             # Standalone OSS control plane (Axum + SQLite/Postgres + UI)
└── scripts/
    └── install-agent.sh        # Checksum-verified systemd installer
```

### Dual Consumption Model
1. **Standalone Open-Source (`opsku-core` + `opsku-agent`):**
   - Self-hosted single binary or 1 Docker container.
   - SQLite embedded (`opsku.db`, WAL mode) by default; `DATABASE_URL=postgres://...` switches seamlessly to PostgreSQL.
2. **VPSku Engine Integration (`vpsku-api` + `opsku-agent`):**
   - `vpsku-api` imports `opsku-protocol` as a Cargo crate dependency and mounts `GET /api/v1/agent/ws` (enabling `axum` feature `ws`).
   - Reuses the exact same `opsku-agent` binary, Ed25519 handshake, telemetry stream, and RPC commands.
   - Adds VPSku-only layers on top: multi-tenant `user_id` ownership, Busyra ID SSO, billing/NAT VPS provisioning, and `vps_operations` idempotency tracking.

---

## 3. Security Model & Non-Negotiable Invariants

1. **Outbound-Only Transport:**
   - `opsku-agent` initiates `wss://<core>/api/v1/agent/ws`.
   - **Zero inbound ports** required on target VPS (works natively behind NAT VPS, CGNAT, and VPCs).
   - Reconnect uses exponential backoff (`1s → 30s`) with jitter.
2. **Zero-Passkey Ed25519 Enrollment & Auth:**
   - Core issues a single-use **enrollment token** (`ttl = 10 min`, stored as SHA-256 hash).
   - On first start, `opsku-agent` generates an **Ed25519 keypair** locally (`/var/lib/opsku-agent/identity.key`, mode `0600`). Private key **never leaves the VPS**.
   - Agent calls `POST /api/v1/agent/enroll` with `{ enrollment_token, public_key_b64, hostname, os_info }`; Core binds `public_key` to `agent_id` and invalidates the token.
   - Every WebSocket connect performs **Challenge-Response**:
     1. Core sends `auth.challenge` (`32-byte` random nonce + `server_time_unix`).
     2. Agent replies `auth.prove` with `ed25519_sign(nonce || agent_id || server_time_unix)`.
     3. Core verifies signature against stored `public_key` and rejects replays (`|skew| > 30s`).
3. **Fail-Closed Startup (Core & Agent):**
   - Core refuses to start if `OPSKU_SIGNING_KEY` is missing, `< 32 bytes`, or matches any placeholder/example value.
   - Core binds `127.0.0.1:8090` by default; binding `0.0.0.0` requires explicit `OPSKU_ALLOW_PUBLIC_BIND=true` (and logs a warning if TLS/reverse-proxy header trust is unconfigured).
   - Agent enforces workspace path boundaries (canonicalize paths, reject `..`, symlink escapes, and `/etc/shadow` or SSH private keys).
4. **Scoped Capabilities (Least Privilege):**
   - Configured locally on the VPS in `/etc/opsku-agent/agent.toml` (Core **cannot** escalate capabilities remotely):
     - `observe` *(default ON)*: host metrics, `systemd` list/status, read-only Docker inspect & logs, disk/network stats.
     - `ops` *(opt-in)*: `systemd` start/stop/restart, cron read/apply, backup runner, TTL firewall rules.
     - `deploy` *(opt-in)*: Docker container actions, Compose `up/down/pull`, healthcheck rollback.
     - `shell` *(default OFF)*: interactive PTY (`portable-pty`) session.
5. **Production Guardrails:**
   - Servers tagged `env = "prod"` enforce:
     - `dry_run = true` preview before destructive mutations (`compose.down`, `container.remove`, `fw.apply`, `svc.stop`).
     - Mandatory `approval_id` (signed short-lived confirmation token from an authorized actor) for destructive RPCs.
     - Immutable `audit_logs` record written for every mutating RPC (`actor`, `idempotency_key`, `before_hash`, `after_hash`, `result`).

---

## 4. Wire Protocol (`opsku-protocol` v1)

Transport: WebSocket text frames (JSON in v1; versioned via `v: 1` for forward compatibility). Maximum frame size: `1 MiB` (streaming payloads chunked to `32 KiB`).

### 4.1 Envelope Structure
```json
{
  "v": 1,
  "kind": "req | res | event | stream",
  "id": "uuid-v4",
  "ts": "2026-12-10T01:00:00Z",
  "type": "namespace.action",
  "payload": {}
}
```

### 4.2 Frame Types
- **`req` (Core → Agent):** structured command with `idempotency_key`, `actor`, `timeout_ms`, optional `dry_run`, optional `approval_id`.
- **`res` (Agent → Core):** correlates to `req.id` with `ok: bool`, `data` or `error: { code, message, retryable }`.
- **`event` (Agent → Core):** asynchronous telemetry & state updates:
  - `agent.hello`: `{ agent_version, hostname, os, arch, capabilities: [...], detected_modules: ["systemd","docker","nftables","cloudflared"] }`
  - `metrics.tick` *(every 5s–15s)*: `{ cpu_pct, load_avg, mem_used_mb, mem_total_mb, disks: [{ mount, used_gb, total_gb }], net_rx_bps, net_tx_bps, uptime_sec }`
  - `docker.state`: `{ containers: [{ id, name, image, state, health, ports }] }`
  - `job.progress`: `{ op_id, step, status, summary }`
- **`stream` (Bidirectional, multiplexed by `channel_id`):**
  - `term.open` / `term.data` / `term.resize` / `term.close` (base64 PTY bytes; never blocks RPC or heartbeat).
  - `logs.subscribe` / `logs.chunk` / `logs.unsubscribe` (journald / Docker container logs).

### 4.3 Core RPC Surface (Phase 1–3)
| RPC Method | Required Capability | Phase | Notes |
|---|---|---|---|
| `sys.snapshot` | `observe` | 1 | Full host inventory (OS, kernel, units, mounts, listening ports) |
| `svc.list` / `svc.action` | `observe` / `ops` | 1 | `systemd` start/stop/restart/reload with post-action active check |
| `docker.list` / `docker.action` | `observe` / `deploy` | 1 | List/start/stop/restart containers (only if Docker module detected) |
| `term.open` | `shell` | 1 | Opens PTY channel with idle timeout & audit session ID |
| `docker.compose_apply` | `deploy` | 2 | Concurrency-locked (`1/server`), dry-run diff, healthcheck wait + auto-rollback |
| `backup.run` | `ops` | 2 | `pg_dump` / `mysqldump` / dir tar → `gzip -t` + SHA-256 → optional S3/R2 |
| `agent.self_update` | `ops` | 2 | Download release binary + verify SHA-256 → atomic swap → rollback if healthcheck fails |
| `fw.allow_temp` / `fw.revoke` | `ops` | 3 | `nftables` source-IP whitelist with automatic TTL expiry timer |
| `edge.route_sync` | `ops` | 3 | Declarative Cloudflare Tunnel / Caddy route sync |

### 4.4 Standardized Error Codes
`UNAUTHORIZED`, `CAPABILITY_DENIED`, `APPROVAL_REQUIRED`, `CONCURRENCY_BUSY`, `MODULE_UNAVAILABLE`, `VALIDATION_FAILED`, `EXECUTION_TIMEOUT`, `ROLLBACK_TRIGGERED`, `INTERNAL_ERROR`.

---

## 5. Data Model & VPSku Integration Contract

### 5.1 Standalone `opsku-core` Tables (SQLite / PostgreSQL)
- `nodes` (`id`, `name`, `env` [`dev|staging|prod`], `public_key`, `capabilities_json`, `detected_modules_json`, `agent_version`, `status`, `last_seen_at`, `created_at`)
- `enrollment_tokens` (`id`, `node_id`, `token_hash`, `expires_at`, `used_at`)
- `operations` (`id`, `node_id`, `actor_id`, `method`, `idempotency_key` UNIQUE, `dry_run`, `approval_id`, `status`, `request_json`, `result_json`, `created_at`, `finished_at`)
- `stacks` (`id`, `node_id`, `name`, `compose_path`, `repo_url`, `branch`, `max_concurrency`, `healthcheck_url`, `last_good_digest`, `updated_at`)
- `backup_jobs` & `backup_runs` (`id`, `node_id`, `engine`, `schedule_cron`, `retention_days`, `s3_bucket`, `last_sha256`, `verified_gzip`, `status`)
- `temp_firewall_rules` (`id`, `node_id`, `port`, `source_cidrs_json`, `expires_at`, `revoked_at`)
- `audit_logs` (`id`, `actor_id`, `node_id`, `action`, `resource_type`, `resource_id`, `metadata_json`, `created_at`)

### 5.2 VPSku Integration (`apps/api/migrations/0009_vps_agents.sql`)
Zero breaking changes to existing `vps_instances`, `vps_operations`, or `activity_logs`:
```sql
CREATE TABLE vps_agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vps_instance_id UUID NOT NULL UNIQUE REFERENCES vps_instances(id) ON DELETE CASCADE,
    public_key_ed25519 TEXT NULL,
    enrollment_token_hash TEXT NULL,
    enrollment_expires_at TIMESTAMPTZ NULL,
    capabilities JSONB NOT NULL DEFAULT '["observe"]'::jsonb,
    detected_modules JSONB NOT NULL DEFAULT '[]'::jsonb,
    agent_version VARCHAR(32) NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending', -- pending | online | offline | revoked
    last_seen_at TIMESTAMPTZ NULL,
    last_metrics JSONB NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_vps_agents_status ON vps_agents (status, last_seen_at);
```
- **Ownership enforcement:** Every REST/WS route in `vpsku-api` checks `vps_instances.user_id == auth_user.id` (or `role == admin`) before forwarding any `req`/`stream` to `vps_agents`.
- **Operation reuse:** Mutating agent RPCs insert into existing `vps_operations` (using `idempotency_key`) and `activity_logs`.
- **NAT VPS unlock:** Users who buy cheap NAT VPS on VPSku get instant live telemetry, web terminal, `systemd` & Docker management via outbound `opsku-agent` without needing dedicated IPv4 port forwarding.

---

## 6. 3-Phase Roadmap & Definition of Done

### Phase 1 — Foundation, Hybrid Agent & Fail-Closed Core *(Target: MVP)*
- **Deliverables:**
  1. Cargo workspace (`opsku-protocol`, `opsku-agent`, `opsku-core`) with CI (`fmt`, `clippy`, `test`, musl release builds).
  2. Fail-closed Core config loader + SQLite default / Postgres optional migrations.
  3. Ed25519 enrollment + challenge-response outbound WS + heartbeat/reconnect.
  4. Agent modules: `metrics` (`sysinfo`), `systemd` (`list`/`action`), optional `docker` (`bollard` list/logs/action), opt-in PTY (`portable-pty`).
  5. Minimal REST + WS API + 1-command `install-agent.sh`.
- **DoD:**
  - Core refuses boot with default/missing secrets (unit + integration test).
  - Agent enrolls and reconnects cleanly across Core restarts without opening any inbound port.
  - Non-Docker VPS reports metrics & manages `systemd` with 0 Docker errors; Docker VPS auto-exposes container list/logs.
  - `shell` capability denied when disabled in `agent.toml`.

### Phase 2 — Production Guardrails, Safe Deploys & Verified Backups
- **Deliverables:**
  1. `docker.compose_apply` with per-node lock (concurrency = 1), pre-flight `compose config` validation, dry-run diff, and automatic rollback if container healthcheck fails within timeout.
  2. `env=prod` approval gate for destructive actions + immutable audit trail.
  3. `backup.run` for PostgreSQL/MySQL/volumes with mandatory `gzip -t` + SHA-256 verification + S3/R2 upload + retention pruning.
  4. `agent.self_update` with SHA-256 signature verification and automatic systemd rollback on failed startup.
- **DoD:**
  - Simulated broken image deploy rolls back automatically to `last_good_digest` and emits `ROLLBACK_TRIGGERED`.
  - Concurrent deploy requests to the same node queue or return `CONCURRENCY_BUSY` cleanly.
  - Backup job fails visibly if `gzip -t` or checksum verification fails.

### Phase 3 — Edge, Firewall TTL, Observability & VPSku Bridge
- **Deliverables:**
  1. `fw.allow_temp` / `fw.revoke` (`nftables` prerouting whitelist with auto-expiry timer, persisted via systemd).
  2. `edge.route_sync` (Cloudflare Tunnel / Caddy config generator + reload validation).
  3. Prometheus `/metrics` exporter + Telegram/Webhook alert rules (disk/RAM/container unhealthy/node offline).
  4. `vpsku-api` integration (`0009_vps_agents.sql`, `GET /api/v1/agent/ws`, UI Agent tab in `apps/web`).
- **DoD:**
  - Temporary IP whitelist allows office IP, denies other public IPs, and auto-revokes on TTL expiry.
  - Live `opsku-agent` connects to `vpsku-api` on a NAT/private VPS and streams metrics + terminal inside VPSku web UI.
