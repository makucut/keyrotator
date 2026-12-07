#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

if [[ -n "${MAKUCUT_PYTHON:-}" ]]; then
  exec "$MAKUCUT_PYTHON" "$ROOT/scripts/bootstrap.py" "$@"
fi

for candidate in python3.15 python3.14 python3.13 python3.12 python3.11 python3; do
  if command -v "$candidate" >/dev/null 2>&1 &&
    "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    exec "$candidate" "$ROOT/scripts/bootstrap.py" "$@"
  fi
done

printf 'Python 3.11 or newer is required\n' >&2
exit 1
