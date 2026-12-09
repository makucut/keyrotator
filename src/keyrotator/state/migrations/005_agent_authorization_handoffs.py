"""One-time authorization handoff codes for existing Agents."""
from __future__ import annotations

from keyrotator.models import Migration


FORWARD_SQL = """
CREATE TABLE IF NOT EXISTS agent_authorization_codes (
    code_id TEXT PRIMARY KEY,
    receive_code_hash TEXT NOT NULL UNIQUE,
    enrollment_id TEXT
        REFERENCES agent_enrollments(enrollment_id) ON DELETE CASCADE,
    agent_id TEXT
        REFERENCES agents(agent_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    revoked_at TEXT,
    CHECK (
        (enrollment_id IS NULL) != (agent_id IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_agent_authorization_codes_enrollment
    ON agent_authorization_codes(enrollment_id);
CREATE INDEX IF NOT EXISTS idx_agent_authorization_codes_agent
    ON agent_authorization_codes(agent_id);
CREATE INDEX IF NOT EXISTS idx_agent_authorization_codes_expiry
    ON agent_authorization_codes(expires_at);
"""


ROLLBACK_SQL = """
DROP INDEX IF EXISTS idx_agent_authorization_codes_expiry;
DROP INDEX IF EXISTS idx_agent_authorization_codes_agent;
DROP INDEX IF EXISTS idx_agent_authorization_codes_enrollment;
DROP TABLE IF EXISTS agent_authorization_codes;
"""


INITIAL_MIGRATION = Migration(
    version=5,
    name="005_agent_authorization_handoffs",
    forward_sql=FORWARD_SQL,
    rollback_sql=ROLLBACK_SQL,
)
