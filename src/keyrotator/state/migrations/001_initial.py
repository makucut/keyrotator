from __future__ import annotations

from keyrotator.models import Migration


FORWARD_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    checksum TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS keys (
    key_id TEXT PRIMARY KEY,
    key_name TEXT NOT NULL UNIQUE,
    provider_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    lifecycle_state TEXT NOT NULL DEFAULT 'active',
    active_version INTEGER,
    storage_service TEXT,
    created_at TEXT NOT NULL,
    rotated_at TEXT,
    next_due TEXT,
    rotation_capability TEXT NOT NULL DEFAULT 'manual',
    metadata_json TEXT NOT NULL DEFAULT '{}'
        CHECK (json_valid(metadata_json))
);

CREATE TABLE IF NOT EXISTS key_bindings (
    binding_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL REFERENCES keys(key_id) ON DELETE CASCADE,
    binding_type TEXT NOT NULL,
    target_name TEXT NOT NULL,
    env_var TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    UNIQUE (key_id, binding_type, target_name, env_var)
);

CREATE TABLE IF NOT EXISTS key_scope_memberships (
    key_id TEXT NOT NULL REFERENCES keys(key_id) ON DELETE CASCADE,
    scope_type TEXT NOT NULL,
    scope_value TEXT NOT NULL,
    PRIMARY KEY (key_id, scope_type, scope_value)
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    credential_salt TEXT NOT NULL,
    credential_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    rotated_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_policy_rules (
    policy_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    scope_type TEXT NOT NULL,
    scope_value TEXT NOT NULL,
    allowed_actions TEXT NOT NULL CHECK (json_valid(allowed_actions)),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS human_sessions (
    session_hash TEXT PRIMARY KEY,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS handoff_codes (
    code_id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    key_id TEXT NOT NULL REFERENCES keys(key_id) ON DELETE RESTRICT,
    issuer_type TEXT NOT NULL,
    issuer_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS rotation_versions (
    key_id TEXT NOT NULL REFERENCES keys(key_id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    provider_resource_id TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verified_at TEXT,
    activated_at TEXT,
    retired_at TEXT,
    rollback_until TEXT,
    PRIMARY KEY (key_id, version)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    key_id TEXT,
    code_id TEXT,
    result TEXT NOT NULL,
    reason_code TEXT,
    request_id TEXT,
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json))
);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE IF NOT EXISTS sync_targets (
    target_id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    host_key_fingerprint TEXT,
    last_sync_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

CREATE TABLE IF NOT EXISTS legacy_grants (
    grant_id TEXT PRIMARY KEY,
    agent_name TEXT,
    profile TEXT,
    providers_json TEXT NOT NULL CHECK (json_valid(providers_json)),
    allowed_commands_json TEXT NOT NULL CHECK (json_valid(allowed_commands_json)),
    created_at TEXT,
    expires_at TEXT,
    revoked_at TEXT,
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json))
);

CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_keys_provider ON keys(provider_id);
CREATE INDEX IF NOT EXISTS idx_keys_enabled ON keys(enabled);
CREATE INDEX IF NOT EXISTS idx_key_bindings_key ON key_bindings(key_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_occurred
    ON audit_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_key ON audit_events(key_id);
CREATE INDEX IF NOT EXISTS idx_rotation_versions_state
    ON rotation_versions(state);
"""


ROLLBACK_SQL = """
DROP TRIGGER IF EXISTS audit_events_no_update;
DROP TRIGGER IF EXISTS audit_events_no_delete;
DROP INDEX IF EXISTS idx_rotation_versions_state;
DROP INDEX IF EXISTS idx_audit_events_key;
DROP INDEX IF EXISTS idx_audit_events_occurred;
DROP INDEX IF EXISTS idx_key_bindings_key;
DROP INDEX IF EXISTS idx_keys_enabled;
DROP INDEX IF EXISTS idx_keys_provider;
DROP TABLE IF EXISTS operations;
DROP TABLE IF EXISTS legacy_grants;
DROP TABLE IF EXISTS sync_targets;
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS rotation_versions;
DROP TABLE IF EXISTS handoff_codes;
DROP TABLE IF EXISTS human_sessions;
DROP TABLE IF EXISTS agent_policy_rules;
DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS key_scope_memberships;
DROP TABLE IF EXISTS key_bindings;
DROP TABLE IF EXISTS keys;
DROP TABLE IF EXISTS schema_migrations;
"""


INITIAL_MIGRATION = Migration(
    version=1,
    name="001_initial",
    forward_sql=FORWARD_SQL,
    rollback_sql=ROLLBACK_SQL,
)
