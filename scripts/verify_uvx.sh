#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE_DIR="$(mktemp -d)"
DOCTOR_HOME=""
cleanup() {
  rm -rf "$CACHE_DIR"
  if [[ -n "$DOCTOR_HOME" ]]; then
    rm -rf "$DOCTOR_HOME"
  fi
}
trap cleanup EXIT

export UV_CACHE_DIR="$CACHE_DIR"

expected_version="$(
  python3 - "$ROOT/pyproject.toml" <<'PY'
import sys
import tomllib

with open(sys.argv[1], "rb") as handle:
    print(tomllib.load(handle)["project"]["version"])
PY
)"
version="$(uvx --from "$ROOT" keyrotator --version)"
if [[ "$version" != "keyrotator $expected_version" ]]; then
  printf 'unexpected version: %s\n' "$version" >&2
  exit 1
fi
printf '%s\n' "$version"

help="$(uvx --from "$ROOT" keyrotator --help)"
printf '%s\n' "$help" | grep -q 'contract'
printf '%s\n' "$help" | grep -q 'rotate'
printf '%s\n' 'help_contract_rotate=ok'

makucut_root="${MAKUCUT_KEYS_ROOT:-$ROOT/../makucut-keys}"
if [[ -f "$makucut_root/pyproject.toml" ]]; then
  DOCTOR_HOME="$(mktemp -d)"
  HOME="$DOCTOR_HOME" \
    uvx --from "$makucut_root" --with "$ROOT" \
    makucut-keys doctor --json >"$DOCTOR_HOME/doctor.json"
  python3 - "$DOCTOR_HOME/doctor.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    payload = json.load(handle)
checks = {
    str(check.get("name")): check
    for check in payload.get("checks", [])
    if isinstance(check, dict)
}
check = checks.get("keyrotator-cli")
if not check or check.get("status") != "ok":
    raise SystemExit("keyrotator-cli doctor check failed")
print("combined_keyrotator_cli=ok")
PY
else
  printf 'combined_check=skipped (MAKUCUT_KEYS_ROOT not found)\n'
fi
