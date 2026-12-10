CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    method TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    dry_run INTEGER NOT NULL DEFAULT 0,
    approval_id TEXT NULL,
    status TEXT NOT NULL,
    result_json TEXT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_ops_node_created ON operations(node_id, created_at);
