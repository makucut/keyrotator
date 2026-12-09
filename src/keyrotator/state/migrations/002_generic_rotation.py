"""Generic rotation plan and idempotency metadata."""
from __future__ import annotations

from keyrotator.models import Migration


FORWARD_SQL = """
CREATE TABLE IF NOT EXISTS rotation_plans (
    plan_digest TEXT PRIMARY KEY,
    key_id TEXT NOT NULL REFERENCES keys(key_id) ON DELETE CASCADE,
    key_name TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    backend_name TEXT NOT NULL,
    backend_kind TEXT NOT NULL,
    mode TEXT NOT NULL,
    rollback_kind TEXT NOT NULL,
    active_version INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    plan_json TEXT NOT NULL CHECK (json_valid(plan_json))
);

CREATE TABLE IF NOT EXISTS rotation_idempotency (
    idempotency_id TEXT PRIMARY KEY,
    plan_digest TEXT NOT NULL
        REFERENCES rotation_plans(plan_digest) ON DELETE RESTRICT,
    key_id TEXT NOT NULL REFERENCES keys(key_id) ON DELETE CASCADE,
    result_json TEXT NOT NULL CHECK (json_valid(result_json)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rotation_plans_key
    ON rotation_plans(key_id);
CREATE INDEX IF NOT EXISTS idx_rotation_plans_expires
    ON rotation_plans(expires_at);
CREATE INDEX IF NOT EXISTS idx_rotation_idempotency_plan
    ON rotation_idempotency(plan_digest);
"""


ROLLBACK_SQL = """
DROP INDEX IF EXISTS idx_rotation_idempotency_plan;
DROP INDEX IF EXISTS idx_rotation_plans_expires;
DROP INDEX IF EXISTS idx_rotation_plans_key;
DROP TABLE IF EXISTS rotation_idempotency;
DROP TABLE IF EXISTS rotation_plans;
"""


INITIAL_MIGRATION = Migration(
    version=2,
    name="002_generic_rotation",
    forward_sql=FORWARD_SQL,
    rollback_sql=ROLLBACK_SQL,
)
