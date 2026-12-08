from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from keyrotator.paths import (
    cache_dir,
    config_dir,
    ensure_private_directory,
)
from keyrotator.resources import (
    ASSET_REGISTRY_RESOURCE,
    read_resource_text,
)

from .config import makucut_root
from .envfile import read_key_status


ASSET_REGISTRY_PATH = config_dir() / "asset-registry.json"
COVERAGE_CACHE_PATH = cache_dir() / "coverage-cache.json"
COVERAGE_CACHE_SECONDS = 300


class CoverageCollectionError(RuntimeError):
    pass


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _date_only(value: str | None) -> str | None:
    parsed = _parse_datetime(value)
    return parsed.date().isoformat() if parsed else None


def _run_json_command(
    command: list[str],
    *,
    extract_array: bool = False,
    timeout: int = 30,
) -> Any:
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise CoverageCollectionError(
            result.stderr.strip() or result.stdout.strip() or "command failed"
        )
    text = result.stdout.strip()
    if extract_array:
        start = text.find("[")
        if start < 0:
            raise CoverageCollectionError("command did not return an array")
        return json.loads(text[start:])
    return json.loads(text)


def _cloudflare_tokens() -> list[dict[str, Any]]:
    raw = _run_json_command(
        ["cf", "user", "tokens", "list"],
        extract_array=True,
    )
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _gcloud_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
    kind = inventory.get("type")
    if kind == "api_keys":
        rows = _run_json_command([
            "gcloud",
            "services",
            "api-keys",
            "list",
            "--project",
            str(inventory.get("project", "")),
            "--format=json",
        ])
        prefix = str(inventory.get("match_prefix", ""))
        matches = [
            row for row in rows
            if isinstance(row, dict)
            and str(row.get("displayName", "")).startswith(prefix)
        ]
        if len(matches) == 1:
            row = matches[0]
            return {
                "created_at": row.get("createTime"),
                "updated_at": row.get("updateTime"),
                "display_name": row.get("displayName"),
            }
        return {"matched": len(matches), "rows": rows}
    if kind == "service_account_keys":
        rows = _run_json_command([
            "gcloud",
            "iam",
            "service-accounts",
            "keys",
            "list",
            "--iam-account",
            str(inventory.get("iam_account", "")),
            "--project",
            str(inventory.get("project", "")),
            "--format=json",
        ])
        if isinstance(rows, list) and len(rows) == 1:
            row = rows[0]
            return {
                "created_at": row.get("validAfterTime"),
                "expires_at": row.get("validBeforeTime"),
                "key_type": row.get("keyType"),
            }
        return {"matched": len(rows) if isinstance(rows, list) else 0, "rows": rows}
    raise CoverageCollectionError("unknown inventory type")


def _presence_profiles(asset: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    env_var = asset.get("env_var")
    profiles = asset.get("profiles", [])
    if not env_var or not profiles:
        return []
    root = makucut_root()
    result = []
    for profile in profiles:
        env_file = root / f".env.{profile}"
        present = bool(read_key_status(env_file, [str(env_var)]).get(str(env_var)))
        modified = None
        if env_file.is_file():
            modified = datetime.fromtimestamp(
                env_file.stat().st_mtime,
                UTC,
            ).isoformat()
        result.append({
            "profile": profile,
            "present": present,
            "env_last_modified_at": modified,
        })
    return result


def _age_days(created_at: str | None, now: datetime) -> int | None:
    parsed = _parse_datetime(created_at)
    if not parsed:
        return None
    return max(0, (now - parsed).days)


def _collect_assets(now: datetime) -> dict[str, Any]:
    if ASSET_REGISTRY_PATH.is_file():
        registry_text = ASSET_REGISTRY_PATH.read_text(encoding="utf-8")
    else:
        registry_text = read_resource_text(ASSET_REGISTRY_RESOURCE)
    registry = json.loads(registry_text)
    try:
        cf_tokens = _cloudflare_tokens()
    except (CoverageCollectionError, OSError, subprocess.TimeoutExpired) as error:
        cf_tokens = []
        cf_error = str(error)[:300]
    else:
        cf_error = None

    rows = []
    tracking_since = str(registry.get("tracking_since") or now.date().isoformat())
    tracking_days = max(0, (now.date() - date.fromisoformat(tracking_since)).days)
    for raw in registry.get("assets", []):
        item = dict(raw)
        coverage = str(item.get("coverage", "not_covered"))
        created_at = None
        updated_at = None
        last_used_at = None
        expires_at = None
        evidence_status = "unavailable"

        if coverage == "auto" and str(item.get("provider", "")).startswith("Cloudflare"):
            names = set(item.get("match_names", []))
            matches = [
                token for token in cf_tokens
                if str(token.get("name")) in names
            ]
            if len(matches) == 1:
                token = matches[0]
                created_at = token.get("issued_on")
                updated_at = token.get("modified_on")
                last_used_at = token.get("last_used_on")
                expires_at = token.get("expires_on")
                evidence_status = "ok"
            else:
                evidence_status = f"matched {len(matches)}"
        elif coverage == "auto" and item.get("provider") == "Google Cloud":
            inventories = item.get("inventory", [])
            evidence_parts = []
            created_values = []
            for inventory in inventories:
                if not isinstance(inventory, dict):
                    continue
                try:
                    evidence = _gcloud_inventory(inventory)
                except (
                    CoverageCollectionError,
                    OSError,
                    subprocess.TimeoutExpired,
                ) as error:
                    evidence_parts.append({"status": "unavailable", "error": str(error)[:200]})
                else:
                    evidence_parts.append(evidence)
                    created = evidence.get("created_at")
                    if created:
                        created_values.append(created)
            if evidence_parts:
                evidence_status = "ok" if all(
                    part.get("status") != "unavailable" for part in evidence_parts
                ) else "partial"
                item["evidence_details"] = evidence_parts
            if created_values:
                created_at = max(created_values)

        presence = _presence_profiles(item, now)
        age_days = _age_days(created_at, now)
        if coverage == "auto":
            evidence_status = "ok" if created_at else "unavailable"
        elif coverage == "presence":
            present_values = [entry.get("present") is True for entry in presence]
            evidence_status = (
                "unknown" if not present_values
                else "ok" if all(present_values)
                else "partial" if any(present_values)
                else "missing"
            )
        else:
            evidence_status = "not_applicable" if coverage in {"not_covered", "special"} else "unavailable"
        rows.append({
            **item,
            "coverage_status": coverage,
            "created_at": created_at,
            "updated_at": updated_at,
            "last_used_at": last_used_at,
            "expires_at": expires_at,
            "age_days": age_days,
            "tracked_days": tracking_days,
            "tracking_since": tracking_since,
            "presence": presence,
            "evidence_status": evidence_status,
        })

    counts = {
        "total": len(rows),
        "auto": sum(1 for row in rows if row["coverage_status"] == "auto"),
        "presence": sum(1 for row in rows if row["coverage_status"] == "presence"),
        "not_covered": sum(1 for row in rows if row["coverage_status"] == "not_covered"),
        "special": sum(1 for row in rows if row["coverage_status"] == "special"),
    }
    return {
        "collected_at": now.isoformat(),
        "tracking_since": tracking_since,
        "counts": counts,
        "assets": rows,
        "collector_errors": [cf_error] if cf_error else [],
    }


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


def get_assets(now: datetime | None = None, *, force: bool = False) -> dict[str, Any]:
    current = now or _now_utc()
    if not force and COVERAGE_CACHE_PATH.is_file():
        try:
            cached = json.loads(COVERAGE_CACHE_PATH.read_text(encoding="utf-8"))
            collected = _parse_datetime(cached.get("collected_at"))
            if collected and current - collected <= timedelta(seconds=COVERAGE_CACHE_SECONDS):
                return {
                    **cached,
                    "cache": {"fresh": True, "age_seconds": int((current - collected).total_seconds())},
                }
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    payload = _collect_assets(current)
    _write_cache(COVERAGE_CACHE_PATH, payload)
    return {**payload, "cache": {"fresh": True, "age_seconds": 0}}
