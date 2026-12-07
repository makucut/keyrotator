from __future__ import annotations

import json
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    return datetime.fromisoformat(value).date()


def load_registry(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def enrich_registry(
    registry: dict[str, Any],
    today: date | None = None,
) -> dict[str, Any]:
    current = today or date.today()
    rotation_days = int(registry.get("rotation_days", 30))
    keys: list[dict[str, Any]] = []

    for raw in registry.get("keys", []):
        item = dict(raw)
        item["enabled"] = bool(raw.get("enabled", True))
        last_rotated = _parse_date(item.get("last_rotated"))
        next_due = _parse_date(item.get("next_due"))
        age_days = (current - last_rotated).days if last_rotated else None
        days_left = (next_due - current).days if next_due else None

        lifecycle = item.get("lifecycle", "active")
        if lifecycle == "personal":
            status = "personal"
        elif last_rotated is None:
            status = "unknown"
        elif days_left is None:
            status = "ok"
        elif days_left < 0:
            status = "overdue"
        elif days_left <= 7:
            status = "due_soon"
        else:
            status = "ok"

        automation = item.get("automation")
        rotation_status = status
        if not item["enabled"]:
            rotation_status = "disabled"
        item.update(
            {
                "age_days": age_days,
                "days_left": days_left,
                "rotation_status": rotation_status,
                "can_rotate": automation == "deepseek_site",
            }
        )
        keys.append(item)

    counts = {
        "total": len(keys),
        "disabled": sum(1 for item in keys if not item["enabled"]),
        "overdue": sum(
            1
            for item in keys
            if item["enabled"] and item["rotation_status"] == "overdue"
        ),
        "due_soon": sum(
            1
            for item in keys
            if item["enabled"] and item["rotation_status"] == "due_soon"
        ),
        "unknown": sum(
            1
            for item in keys
            if item["enabled"] and item["rotation_status"] == "unknown"
        ),
        "personal": sum(
            1
            for item in keys
            if item["enabled"] and item["rotation_status"] == "personal"
        ),
        "ok": sum(
            1
            for item in keys
            if item["enabled"] and item["rotation_status"] == "ok"
        ),
    }
    return {
        "version": registry.get("version", 1),
        "rotation_days": rotation_days,
        "generated_on": current.isoformat(),
        "counts": counts,
        "keys": keys,
    }


def mark_rotated(path: Path, key_id: str, today: date | None = None) -> None:
    registry = load_registry(path)
    current = today or date.today()
    rotation_days = int(registry.get("rotation_days", 30))
    for item in registry.get("keys", []):
        if item.get("id") != key_id:
            continue
        item["last_rotated"] = current.isoformat()
        item["next_due"] = (current + timedelta(days=rotation_days)).isoformat()
        break
    else:
        raise KeyError(key_id)
    path.write_text(
        json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def set_channel_enabled(path: Path, key_id: str, enabled: bool) -> None:
    registry = load_registry(path)
    for item in registry.get("keys", []):
        if item.get("id") != key_id:
            continue
        item["enabled"] = bool(enabled)
        path.write_text(
            json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return
    for item in registry.get("extra_keys", []):
        if item.get("id") != key_id:
            continue
        item["enabled"] = bool(enabled)
        path.write_text(
            json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return
    raise KeyError(key_id)


def register_extra_key(path: Path, record: dict[str, Any]) -> dict[str, Any]:
    registry = load_registry(path)
    required = ("id", "provider", "label", "env_var", "profiles")
    missing = [name for name in required if not record.get(name)]
    if missing:
        raise ValueError("missing fields: " + ", ".join(missing))
    key_id = str(record["id"])
    known_ids = {
        str(item.get("id")) for item in registry.get("keys", [])
    } | {
        str(item.get("id")) for item in registry.get("extra_keys", [])
    }
    if key_id in known_ids:
        raise ValueError(f"key id already exists: {key_id}")

    profiles = record.get("profiles")
    if not isinstance(profiles, list) or not profiles or not all(
        isinstance(profile, str) and profile for profile in profiles
    ):
        raise ValueError("profiles must be a nonempty list")

    item = {
        "id": key_id,
        "provider": str(record["provider"]),
        "label": str(record["label"]),
        "env_var": str(record["env_var"]),
        "profiles": [str(profile) for profile in profiles],
        "enabled": bool(record.get("enabled", False)),
        "console_url": str(record.get("console_url", "")),
        "action_hint": str(record.get("action_hint", "")),
    }
    registry.setdefault("extra_keys", []).append(item)
    path.write_text(
        json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return item


def set_extra_enabled(path: Path, key_id: str, enabled: bool) -> None:
    registry = load_registry(path)
    for item in registry.get("extra_keys", []):
        if item.get("id") != key_id:
            continue
        item["enabled"] = bool(enabled)
        path.write_text(
            json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return
    raise KeyError(key_id)


def enrich_extra_keys(registry: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for raw in registry.get("extra_keys", []):
        item = dict(raw)
        item["enabled"] = bool(item.get("enabled", False))
        item["status"] = "enabled" if item["enabled"] else "reserved"
        result.append(item)
    return result

