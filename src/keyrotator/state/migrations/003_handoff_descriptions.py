"""Store optional operator descriptions separately from handoff codes."""
from __future__ import annotations

from keyrotator.models import Migration


FORWARD_SQL = """
CREATE TABLE IF NOT EXISTS handoff_code_descriptions (
    code_id TEXT PRIMARY KEY
        REFERENCES handoff_codes(code_id) ON DELETE CASCADE,
    description TEXT NOT NULL DEFAULT ''
);
"""


ROLLBACK_SQL = """
DROP TABLE IF EXISTS handoff_code_descriptions;
"""


INITIAL_MIGRATION = Migration(
    version=3,
    name="003_handoff_descriptions",
    forward_sql=FORWARD_SQL,
    rollback_sql=ROLLBACK_SQL,
)
