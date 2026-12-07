from __future__ import annotations

import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from makucut_keys.coverage import _age_days, _presence_profiles


class CoverageTests(unittest.TestCase):
    def test_age_days_counts_whole_days(self) -> None:
        now = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
        self.assertEqual(_age_days("2026-12-03T12:00:00Z", now), 3)
        self.assertEqual(_age_days("2026-12-06T00:00:00Z", now), 0)
        self.assertIsNone(_age_days(None, now))

    def test_presence_profiles_reports_each_profile_without_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".env.cn").write_text("OPS_ADMIN_TOKEN=present\n", encoding="utf-8")
            (root / ".env.intl").write_text("OTHER=1\n", encoding="utf-8")
            asset = {
                "env_var": "OPS_ADMIN_TOKEN",
                "profiles": ["cn", "intl"],
            }
            with patch("makucut_keys.coverage.makucut_root", return_value=root):
                result = _presence_profiles(asset, datetime.now(UTC))
        self.assertTrue(result[0]["present"])
        self.assertFalse(result[1]["present"])
        self.assertIn("env_last_modified_at", result[0])

