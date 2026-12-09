"""Short-lived receive codes for pending Agent registrations."""
from __future__ import annotations

from keyrotator.models import Migration


FORWARD_SQL = """
CREATE TABLE IF NOT EXISTS agent_enrollments (
    enrollment_id TEXT PRIMARY KEY,
    receive_code_hash TEXT NOT NULL UNIQUE,
    agent_name TEXT NOT NULL,
    scope_type TEXT NOT NULL,
    scope_value TEXT NOT NULL,
    allowed_actions_json TEXT NOT NULL CHECK (json_valid(allowed_actions_json)),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    revoked_at TEXT,
    redeemed_agent_id TEXT
        REFERENCES agents(agent_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_enrollments_name
    ON agent_enrollments(agent_name);
CREATE INDEX IF NOT EXISTS idx_agent_enrollments_expiry
    ON agent_enrollments(expires_at);
"""


ROLLBACK_SQL = """
DROP INDEX IF EXISTS idx_agent_enrollments_expiry;
DROP INDEX IF EXISTS idx_agent_enrollments_name;
DROP TABLE IF EXISTS agent_enrollments;
"""


INITIAL_MIGRATION = Migration(
    version=4,
    name="004_agent_enrollments",
    forward_sql=FORWARD_SQL,
    rollback_sql=ROLLBACK_SQL,
)
