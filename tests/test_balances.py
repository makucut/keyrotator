from __future__ import annotations

import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from makucut_keys.balances import (
    BalanceRateLimited,
    BalanceContext,
    _fetch_balances,
    get_balances,
    refresh_balances,
)


def fake_rows() -> dict:
    return {
        "fetched_at": "2026-12-06T00:00:00+00:00",
        "refresh_after": "2026-12-06T00:30:00+00:00",
        "rows": [{"id": "deepseek", "amount": 1}],
    }


def make_context(now: datetime) -> BalanceContext:
    secrets = {
        ("intl", "CLOUDFLARE_ACCOUNT_ID"): "cf-account",
        ("intl", "GOOGLE_CLOUD_PROJECT"): "gcp-project",
        ("cn", "DEEPSEEK_API_KEY"): "deepseek-key",
    }
    return BalanceContext(
        now=now,
        http_json=lambda url, *, token: {},
        aliyun_json=lambda command: {"data": {}},
        read_secret=lambda profile, env_var: secrets[(profile, env_var)],
        read_keychain=lambda service: "secret",
        read_keychain_account=lambda service: "access-key",
        ve_json=lambda arguments: {"Result": {"List": []}},
        bq_json=lambda project, table, period: [],
    )


class BalanceFetchTests(unittest.TestCase):
    def test_cloudflare_credits_are_reported_from_keychain_token(self) -> None:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        context = make_context(now)

        def http_json(url: str, *, token: str) -> dict:
            if "/billing/credits" in url:
                self.assertEqual(token, "secret")
                return {
                    "result": {
                        "confirmed_balance_cents": 1234,
                        "has_record": True,
                    }
                }
            return {
                "balance_infos": [{"total_balance": "1", "currency": "CNY"}]
            }

        context.http_json = http_json
        rows = {row["id"]: row for row in _fetch_balances(context)["rows"]}
        self.assertEqual(rows["cloudflare-account"]["amount"], "12.34")
        self.assertEqual(rows["cloudflare-account"]["status"], "ok")

    def test_volces_ark_reports_permission_scope(self) -> None:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        context = make_context(now)

        def ve_json(arguments: list[str]) -> dict:
            raise RuntimeError("volces billing access denied")

        context.ve_json = ve_json
        rows = {row["id"]: row for row in _fetch_balances(context)["rows"]}
        self.assertEqual(rows["volces-ark"]["status"], "requires_scope")
        self.assertIn("只读权限", rows["volces-ark"]["detail"])

    def test_volces_ark_sums_discounted_monthly_cost(self) -> None:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        context = make_context(now)
        context.ve_json = lambda arguments: {
            "Result": {
                "List": [
                    {"DiscountBillAmount": "12.50", "Currency": "CNY"},
                    {"DiscountBillAmount": "1.64", "Currency": "CNY"},
                ]
            }
        }
        rows = {row["id"]: row for row in _fetch_balances(context)["rows"]}
        self.assertEqual(rows["volces-ark"]["amount"], "14.14")
        self.assertEqual(rows["volces-ark"]["currency"], "CNY")

    def test_gemini_reports_missing_bigquery_export(self) -> None:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        context = make_context(now)

        def bq_json(project: str, table: str, period: str) -> list:
            raise RuntimeError("missing billing export table")

        context.bq_json = bq_json
        rows = {row["id"]: row for row in _fetch_balances(context)["rows"]}
        self.assertEqual(rows["gemini"]["status"], "requires_setup")

    def test_gemini_reports_monthly_billed_amount(self) -> None:
        now = datetime(2026, 12, 6, tzinfo=UTC)
        context = make_context(now)
        context.bq_json = lambda project, table, period: [
            {"spend": "2.345678", "currency": "USD"}
        ]
        rows = {row["id"]: row for row in _fetch_balances(context)["rows"]}
        self.assertEqual(rows["gemini"]["amount"], "2.345678")
        self.assertEqual(rows["gemini"]["status"], "ok")


class BalanceCacheTests(unittest.TestCase):
    def test_first_read_fetches_and_caches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cache.json"
            now = datetime.now(UTC)
            with patch("makucut_keys.balances.BALANCE_CACHE_PATH", path):
                with (
                    patch("makucut_keys.balances._context", return_value=object()),
                    patch("makucut_keys.balances._fetch_balances", return_value=fake_rows()),
                ):
                    result = get_balances(now)
                    self.assertTrue(path.is_file())
                self.assertEqual(result["rows"], fake_rows()["rows"])

    def test_refresh_is_rate_limited_for_thirty_minutes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cache.json"
            now = datetime.now(UTC)
            path.write_text(
                '{'
                '"fetched_at":"' + now.isoformat() + '",'
                '"refresh_after":"' + (now + timedelta(minutes=30)).isoformat() + '",'
                '"rows":[]'
                '}',
                encoding="utf-8",
            )
            with patch("makucut_keys.balances.BALANCE_CACHE_PATH", path):
                with self.assertRaises(BalanceRateLimited) as context:
                    refresh_balances(now)
        self.assertEqual(context.exception.retry_after, 1800)

    def test_stale_cache_refresh_fetches_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cache.json"
            now = datetime.now(UTC)
            stale = datetime.now(UTC) - timedelta(minutes=31)
            path.write_text(
                '{'
                '"fetched_at":"' + stale.isoformat() + '",'
                '"refresh_after":"' + (stale + timedelta(minutes=30)).isoformat() + '",'
                '"rows":[]'
                '}',
                encoding="utf-8",
            )
            with (
                patch("makucut_keys.balances.BALANCE_CACHE_PATH", path),
                patch("makucut_keys.balances._fetch_balances", return_value=fake_rows()) as fetch,
            ):
                result = refresh_balances(now)
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(result["rows"], fake_rows()["rows"])
