# OpsKu

Security-first, hybrid (non-Docker + Docker) Rust server control plane and outbound agent.

- **Single-binary Core** (`opsku-core`): native SQLite (default) / PostgreSQL (planned toggle), zero MongoDB, fail-closed startup.
- **Outbound Hybrid Agent** (`opsku-agent`): Ed25519 identity, zero inbound ports, scoped capabilities (`observe`, `ops`, `deploy`, `shell` opt-in), auto-detects `systemd`, Docker, `nftables`, `cloudflared`.
- **Shared Protocol** (`opsku-protocol`): embeddable directly into Rust backends such as `vpsku-api`.

See `docs/SPEC.md` for architecture, wire protocol v1, and roadmap.

## Quick Verify

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
