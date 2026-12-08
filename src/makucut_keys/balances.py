from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from keyrotator.paths import cache_dir, ensure_private_directory

from .config import makucut_root
from .envfile import read_value
from .keychain import KeychainClient


BALANCE_CACHE_PATH = cache_dir() / "balance-cache.json"
BALANCE_CACHE_SECONDS = 30 * 60
OPENROUTER_MANAGEMENT_SERVICE = (
    "io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY"
)
CLOUDFLARE_BILLING_SERVICE = "io.keyrotator.cloudflare.billing-credits"
VOLCENGINE_KEYCHAIN_SERVICE = "io.keyrotator.volcengine"
GCP_BILLING_DATASET = os.environ.get("KEYROTATOR_GCP_BILLING_DATASET", "keyrotator_billing")
GCP_BILLING_PROJECT = os.environ.get("KEYROTATOR_GCP_BILLING_PROJECT", "keyrotator-billing")


class BalanceRateLimited(RuntimeError):
    def __init__(self, retry_after: int) -> None:
        super().__init__(f"balance refresh allowed in {retry_after} seconds")
        self.retry_after = retry_after


@dataclass
class BalanceContext:
    now: datetime
    http_json: Callable[..., dict[str, Any]]
    aliyun_json: Callable[..., dict[str, Any]]
    read_secret: Callable[[str, str], str]
    read_keychain: Callable[[str], str]
    read_keychain_account: Callable[[str], str]
    ve_json: Callable[[list[str]], dict[str, Any]]
    bq_json: Callable[[str, str, str], list[dict[str, Any]]]


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _http_json(url: str, *, token: str) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            value = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"provider returned HTTP {error.code}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"provider request failed: {error.reason}") from error
    if not isinstance(value, dict):
        raise RuntimeError("provider returned invalid JSON")
    return value


def _aliyun_json(command: list[str]) -> dict[str, Any]:
    result = subprocess.run(
        ["aliyun", *command, "--force"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "aliyun command failed")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("aliyun returned invalid JSON")
    return value


def _read_secret(profile: str, env_var: str) -> str:
    return read_value(makucut_root() / f".env.{profile}", env_var)


def _read_keychain(service: str) -> str:
    return KeychainClient().get_password(service)


def _read_keychain_account(service: str) -> str:
    result = subprocess.run(
        ["security", "find-generic-password", "-s", service],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode != 0:
        raise RuntimeError("keychain credential is missing")
    for line in result.stdout.splitlines():
        if '"acct"<blob>=' not in line:
            continue
        value = line.split("=", 1)[1].strip()
        if value.startswith("0x"):
            value = value.split(maxsplit=1)[-1]
        if value.startswith('"') and value.endswith('"'):
            return value[1:-1]
        return value
    raise RuntimeError("keychain credential account is missing")


def _ve_json(arguments: list[str]) -> dict[str, Any]:
    access_key = _read_keychain_account(VOLCENGINE_KEYCHAIN_SERVICE)
    secret_key = _read_keychain(VOLCENGINE_KEYCHAIN_SERVICE)
    profile = "makucut-keyrotator-balance"
    configured = subprocess.run(
        [
            "ve", "configure", "set", "--profile", profile,
            "--mode", "ak", "--region", "cn-beijing",
            "--access-key", access_key, "--secret-key", secret_key,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if configured.returncode != 0:
        raise RuntimeError("volces billing identity could not be prepared")
    try:
        result = subprocess.run(
            ["ve", "billing", *arguments, "--profile", profile,
             "--region", "cn-beijing", "--output", "json"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        subprocess.run(
            ["ve", "configure", "delete", "--profile", profile],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    if result.returncode != 0:
        message = f"{result.stdout}\n{result.stderr}"
        if "AccessDenied" in message or "not authorized" in message.lower():
            raise RuntimeError("volces billing access denied")
        raise RuntimeError("volces billing command failed")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("volces billing returned invalid JSON")
    return value


def _bq_json(project: str, table: str, period: str) -> list[dict[str, Any]]:
    query = f"""
    SELECT
      CAST(SUM(IFNULL(cost, 0) + IFNULL((
        SELECT SUM(IFNULL(credit.amount, 0))
        FROM UNNEST(credits) AS credit
      ), 0)) AS STRING) AS spend,
      ANY_VALUE(currency) AS currency
    FROM `{project}.{GCP_BILLING_DATASET}.{table}`
    WHERE invoice.month = '{period}'
    """.strip()
    result = subprocess.run(
        ["bq", f"--project_id={project}", "query",
         "--use_legacy_sql=false", "--format=json", query],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        message = f"{result.stdout}\n{result.stderr}"
        if "Not found" in message:
            raise RuntimeError("missing billing export table")
        raise RuntimeError("google cloud billing query failed")
    value = json.loads(result.stdout)
    if not isinstance(value, list):
        raise RuntimeError("google cloud billing returned invalid JSON")
    return value


def _context(now: datetime) -> BalanceContext:
    return BalanceContext(
        now=now,
        http_json=_http_json,
        aliyun_json=_aliyun_json,
        read_secret=_read_secret,
        read_keychain=_read_keychain,
        read_keychain_account=_read_keychain_account,
        ve_json=_ve_json,
        bq_json=_bq_json,
    )


def _month_bounds(now: datetime) -> tuple[str, str]:
    month = now.strftime("%Y%m")
    return month, month


def _fetch_balances(context: BalanceContext) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []

    try:
        account_id = context.read_secret("intl", "CLOUDFLARE_ACCOUNT_ID")
        token = context.read_keychain(CLOUDFLARE_BILLING_SERVICE)
        result = context.http_json(
            f"https://api.cloudflare.com/client/v4/accounts/{account_id}/billing/credits",
            token=token,
        )
        credits = result.get("result", {})
        cents = credits.get("confirmed_balance_cents")
        if not isinstance(cents, (int, float)):
            raise RuntimeError("provider omitted credit balance")
        rows.append({
            "id": "cloudflare-account",
            "provider": "Cloudflare",
            "metric": "account_credits",
            "status": "ok",
            "amount": str(Decimal(str(cents)) / 100),
            "currency": "USD",
            "detail": "无 Credits 记录" if not credits.get("has_record") else "账户 Credits",
        })
    except (OSError, KeyError, RuntimeError, ValueError) as error:
        rows.append({
            "id": "cloudflare-account",
            "provider": "Cloudflare",
            "metric": "account_credits",
            "status": "unavailable",
            "detail": str(error)[:240],
        })

    period = context.now.strftime("%Y-%m")
    try:
        result = context.ve_json([
            "ListBillOverviewByProd",
            "--BillPeriod", period,
            "--Product", '["Ark"]',
            "--Limit", "100",
            "--IgnoreZero", "1",
            "--NeedRecordNum", "1",
        ])
        items = result.get("Result", {}).get("List", [])
        total = sum(
            (Decimal(str(item.get("DiscountBillAmount", "0"))) for item in items),
            Decimal("0"),
        )
        currency = items[0].get("Currency", "CNY") if items else "CNY"
        rows.append({
            "id": "volces-ark",
            "provider": "火山方舟 Ark",
            "metric": "current_month_spend",
            "status": "ok",
            "amount": str(total),
            "currency": currency,
            "detail": "本月 Ark 折后消费",
        })
    except (OSError, InvalidOperation, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        if "access denied" in str(error).lower():
            detail = "当前 IAM 身份缺少 Billing 只读权限。"
            status = "requires_scope"
        else:
            detail = str(error)[:240]
            status = "unavailable"
        rows.append({
            "id": "volces-ark",
            "provider": "火山方舟 Ark",
            "metric": "current_month_spend",
            "status": status,
            "detail": detail,
        })

    try:
        secret = context.read_secret("cn", "DEEPSEEK_API_KEY")
        result = context.http_json(
            "https://api.deepseek.com/user/balance",
            token=secret,
        )
        infos = result.get("balance_infos", [])
        balance_info = infos[0] if isinstance(infos, list) and infos else {}
        rows.append({
            "id": "deepseek",
            "provider": "DeepSeek",
            "metric": "balance",
            "status": "ok",
            "amount": balance_info.get("total_balance"),
            "currency": balance_info.get("currency", "CNY"),
            "detail": "可用余额",
        })
    except (OSError, RuntimeError, ValueError) as error:
        rows.append({
            "id": "deepseek",
            "provider": "DeepSeek",
            "metric": "balance",
            "status": "unavailable",
            "detail": str(error)[:240],
        })

    try:
        secret = context.read_keychain(OPENROUTER_MANAGEMENT_SERVICE)
        result = context.http_json(
            "https://openrouter.ai/api/v1/credits",
            token=secret,
        )
        data = result.get("data", {})
        total = data.get("total_credits")
        used = data.get("total_usage")
        if isinstance(total, (int, float)) and isinstance(used, (int, float)):
            rows.append({
                "id": "openrouter",
                "provider": "OpenRouter",
                "metric": "remaining_credits",
                "status": "ok",
                "amount": round(total - used, 6),
                "currency": "USD",
                "detail": f"总额 {total}，已用 {used}",
            })
        else:
            raise RuntimeError("provider omitted credit totals")
    except (OSError, RuntimeError, ValueError) as error:
        rows.append({
            "id": "openrouter",
            "provider": "OpenRouter",
            "metric": "remaining_credits",
            "status": "unavailable",
            "detail": str(error)[:240],
        })

    try:
        start, end = _month_bounds(context.now)
        result = context.aliyun_json([
            "modelstudio",
            "GetBillingOverview",
            "--region",
            "cn-beijing",
            "--granularity",
            "MONTH",
            "--topNum",
            "20",
            "--zeroFilter",
            "true",
            "--locale",
            "zh-CN",
            "--groupBy",
            '[{"code":"CHARGE_TYPE"}]',
            "--timePeriod",
            json.dumps({"start": start, "end": end}),
        ])
        data = result.get("data", {})
        rows.append({
            "id": "dashscope",
            "provider": "阿里云百炼 DashScope",
            "metric": "current_month_spend",
            "status": "ok",
            "amount": data.get("totalAmount"),
            "currency": data.get("currency", "CNY"),
            "detail": "本月已出账金额",
        })
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        rows.append({
            "id": "dashscope",
            "provider": "阿里云百炼 DashScope",
            "metric": "current_month_spend",
            "status": "unavailable",
            "detail": str(error)[:240],
        })

    try:
        project = GCP_BILLING_PROJECT
        month = context.now.strftime("%Y%m")
        rows_data: list[dict[str, Any]] | None = None
        last_error: RuntimeError | None = None
        for table in (
            "gcp_billing_export_v1_0120A2_0A60BB_4421F2",
            "gcp_billing_export_resource_v1_0120A2_0A60BB_4421F2",
        ):
            try:
                rows_data = context.bq_json(project, table, month)
                break
            except RuntimeError as error:
                last_error = error
                if "missing billing export table" not in str(error):
                    raise
        if rows_data is None or not rows_data:
            raise last_error or RuntimeError("billing export returned no rows")
        row = rows_data[0]
        rows.append({
            "id": "gemini",
            "provider": "Google Gemini",
            "metric": "current_month_spend",
            "status": "ok",
            "amount": row.get("spend"),
            "currency": row.get("currency", "USD"),
            "detail": "本月已出账金额",
        })
    except (OSError, KeyError, RuntimeError, ValueError) as error:
        if "missing billing export table" in str(error):
            detail = "BigQuery Billing Export 尚未配置。"
            status = "requires_setup"
        else:
            detail = str(error)[:240]
            status = "unavailable"
        rows.append({
            "id": "gemini",
            "provider": "Google Gemini",
            "metric": "current_month_spend",
            "status": status,
            "detail": detail,
        })

    rows.extend([
        {
            "id": "tokenhub",
            "provider": "腾讯 TokenHub MaaS",
            "metric": "balance",
            "status": "unsupported",
            "detail": "当前接口未发现公开余额查询。",
        },
        {
            "id": "minimax",
            "provider": "MiniMax",
            "metric": "balance",
            "status": "unsupported",
            "detail": "当前 CLI/API 未发现稳定余额查询端点。",
        },
        {
            "id": "supabase",
            "provider": "Supabase",
            "metric": "project_balance",
            "status": "unsupported",
            "detail": "当前未配置 Management API token。",
        },
        {
            "id": "creem",
            "provider": "Creem",
            "metric": "merchant_balance",
            "status": "unsupported",
            "detail": "当前凭据未确认商户余额端点。",
        },
    ])

    return {
        "fetched_at": context.now.isoformat(),
        "refresh_after": (context.now + timedelta(seconds=BALANCE_CACHE_SECONDS)).isoformat(),
        "rows": rows,
    }


def _load_cache(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _cache_age(cached: dict[str, Any], now: datetime) -> timedelta:
    fetched = datetime.fromisoformat(str(cached.get("fetched_at")))
    return now - fetched


def _write_cache(path: Path, payload: dict[str, Any]) -> None:
    ensure_private_directory(path.parent)
    fd, temporary = tempfile.mkstemp(prefix=path.name, dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.chmod(temporary, 0o600)
        Path(temporary).replace(path)
    except Exception:
        Path(temporary).unlink(missing_ok=True)
        raise


def _with_cache_state(payload: dict[str, Any], now: datetime) -> dict[str, Any]:
    fetched = datetime.fromisoformat(payload["fetched_at"])
    age_seconds = int(max(0, (now - fetched).total_seconds()))
    fresh = age_seconds < BALANCE_CACHE_SECONDS
    retry_after = max(0, BALANCE_CACHE_SECONDS - age_seconds)
    return {
        **payload,
        "cache": {
            "ttl_seconds": BALANCE_CACHE_SECONDS,
            "fresh": fresh,
            "stale": not fresh,
            "age_seconds": age_seconds,
            "seconds_until_refresh": retry_after,
        },
    }


def get_balances(now: datetime | None = None) -> dict[str, Any]:
    current = now or _now_utc()
    cached = _load_cache(BALANCE_CACHE_PATH)
    if cached:
        return _with_cache_state(cached, current)
    payload = _fetch_balances(_context(current))
    _write_cache(BALANCE_CACHE_PATH, payload)
    return _with_cache_state(payload, current)


def refresh_balances(now: datetime | None = None) -> dict[str, Any]:
    current = now or _now_utc()
    cached = _load_cache(BALANCE_CACHE_PATH)
    if cached and _cache_age(cached, current) < timedelta(seconds=BALANCE_CACHE_SECONDS):
        retry_after = BALANCE_CACHE_SECONDS - int(_cache_age(cached, current).total_seconds())
        raise BalanceRateLimited(max(0, retry_after))
    payload = _fetch_balances(_context(current))
    _write_cache(BALANCE_CACHE_PATH, payload)
    return _with_cache_state(payload, current)
