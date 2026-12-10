"""Explicit rotation adapter instances and Key bindings."""
from __future__ import annotations

from keyrotator.models import Migration


FORWARD_SQL = """
CREATE TABLE IF NOT EXISTS rotation_adapters (
    adapter_id TEXT PRIMARY KEY,
    adapter_name TEXT NOT NULL UNIQUE,
    provider_preset TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('ready', 'degraded', 'disabled')),
    credential_service TEXT NOT NULL UNIQUE,
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_verified_at TEXT,
    last_error_code TEXT
);

CREATE TABLE IF NOT EXISTS key_rotation_bindings (
    key_id TEXT PRIMARY KEY REFERENCES keys(key_id) ON DELETE CASCADE,
    adapter_id TEXT NOT NULL
        REFERENCES rotation_adapters(adapter_id) ON DELETE RESTRICT,
    mode TEXT NOT NULL CHECK (mode IN ('automatic', 'manual')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    verified_at TEXT NOT NULL,
    last_error_code TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rotation_adapters_preset
    ON rotation_adapters(provider_preset);
CREATE INDEX IF NOT EXISTS idx_key_rotation_bindings_adapter
    ON key_rotation_bindings(adapter_id);
"""


ROLLBACK_SQL = """
DROP INDEX IF EXISTS idx_key_rotation_bindings_adapter;
DROP INDEX IF EXISTS idx_rotation_adapters_preset;
DROP TABLE IF EXISTS key_rotation_bindings;
DROP TABLE IF EXISTS rotation_adapters;
"""


INITIAL_MIGRATION = Migration(
    version=6,
    name="006_rotation_adapters",
    forward_sql=FORWARD_SQL,
    rollback_sql=ROLLBACK_SQL,
)
