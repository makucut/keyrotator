from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from makucut_keys.envfile import read_key_status, read_value, replace_value


class EnvFileTests(unittest.TestCase):
    def test_detects_comments_empty_and_quoted_values(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / ".env.test"
            path.write_text(
                "\n".join(
                    [
                        "SET_ONE=value",
                        "SET_TWO=value # inline comment",
                        'SET_THREE="quoted"',
                        "EMPTY_ONE=",
                        "EMPTY_TWO= # comment only",
                        "# COMMENTED=value",
                    ]
                ),
                encoding="utf-8",
            )
            status = read_key_status(
                path,
                [
                    "SET_ONE",
                    "SET_TWO",
                    "SET_THREE",
                    "EMPTY_ONE",
                    "EMPTY_TWO",
                    "COMMENTED",
                    "ABSENT",
                ],
            )
        self.assertTrue(status["SET_ONE"])
        self.assertTrue(status["SET_TWO"])
        self.assertTrue(status["SET_THREE"])
        self.assertFalse(status["EMPTY_ONE"])
        self.assertFalse(status["EMPTY_TWO"])
        self.assertFalse(status["COMMENTED"])
        self.assertFalse(status["ABSENT"])

    def test_replace_value_preserves_backup_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / ".env.intl"
            path.write_text("A=1\nTOKEN=old\nB=2\n", encoding="utf-8")
            path.chmod(0o600)
            backup = replace_value(path, "TOKEN", "new")
            self.assertEqual(read_value(path, "TOKEN"), "new")
            self.assertIn("TOKEN=old", backup.read_text(encoding="utf-8"))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()

