CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    env TEXT NOT NULL DEFAULT 'dev',
    public_key_ed25519 TEXT NULL,
    capabilities_json TEXT NOT NULL DEFAULT '["observe"]',
    detected_modules_json TEXT NOT NULL DEFAULT '[]',
    agent_version TEXT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    last_seen_at TEXT NULL,
    last_metrics_json TEXT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    actor TEXT NOT NULL,
    node_id TEXT NULL,
    action TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
