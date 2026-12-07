from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from makucut_keys.state import StateStore


class StateStoreTests(unittest.TestCase):
    def test_records_non_secret_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "state.db"
            store = StateStore(path)
            record_id = store.record(
                "backup",
                "success",
                {"profiles": ["cn", "local", "intl"]},
            )
            records = store.recent(1)
            mode = path.stat().st_mode & 0o777
        self.assertGreater(record_id, 0)
        self.assertEqual(records[0]["action"], "backup")
        self.assertEqual(records[0]["status"], "success")
        self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()

