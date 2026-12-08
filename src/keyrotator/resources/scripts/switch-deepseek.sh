#!/usr/bin/env bash
set -euo pipefail

MAKUCUT_ROOT="${MAKUCUT_ROOT:-~/makucut}"
ACTIVE_SERVICE="io.keyrotator.makucut.deepseek.active"
STANDBY_SERVICE="io.keyrotator.makucut.deepseek.standby"
DRY_RUN=0

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

active="$(security find-generic-password -s "$ACTIVE_SERVICE" -w)"
standby="$(security find-generic-password -s "$STANDBY_SERVICE" -w)"

[[ -n "$active" && -n "$standby" ]] || {
  printf 'active and standby keys are required\n' >&2
  exit 1
}

[[ "$active" != "$standby" ]] || {
  printf 'active and standby keys must differ\n' >&2
  exit 1
}

probe_key() {
  local key="$1"
  curl -fsS -H "Authorization: Bearer $key" https://api.deepseek.com/models |
    jq -e '(.data | length) > 0' >/dev/null
}

probe_key "$standby"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf 'deepseek_switch_dry_run_ok\n'
  exit 0
fi

timestamp="$(date +%Y%m%d%H%M%S)"
cn_file="${MAKUCUT_ROOT}/.env.cn"
cn_backup="${cn_file}.pre-deepseek-rotate-${timestamp}"
RETIRED_SERVICE="io.keyrotator.makucut.deepseek.retired.${timestamp}"

cp -p "$cn_file" "$cn_backup"

restore_envs() {
  local rc=$?
  if [[ "$rc" -ne 0 ]]; then
    cp -p "$cn_backup" "$cn_file"
    printf 'deepseek_switch_failed_env_restored\n' >&2
  fi
}
trap restore_envs EXIT

replace_key() {
  local file="$1"
  local tmp_file
  tmp_file="$(mktemp)"
  chmod 600 "$tmp_file"
  NEW_TOKEN="$standby" awk '
    BEGIN { done=0 }
    /^DEEPSEEK_API_KEY=/ {
      print "DEEPSEEK_API_KEY=" ENVIRON["NEW_TOKEN"]
      done=1
      next
    }
    { print }
    END {
      if (!done) {
        print "DEEPSEEK_API_KEY=" ENVIRON["NEW_TOKEN"]
      }
    }
  ' "$file" > "$tmp_file"
  chmod 600 "$tmp_file"
  mv "$tmp_file" "$file"
}

replace_key "$cn_file"

[[ "$(grep -m1 '^DEEPSEEK_API_KEY=' "$cn_file" | cut -d= -f2-)" == "$standby" ]]
probe_key "$standby"

standby_hex="$(printf '%s' "$standby" | xxd -p -c 999)"
active_hex="$(printf '%s' "$active" | xxd -p -c 999)"

printf 'add-generic-password -U -a "makucut" -s "%s" -l "Makucut DeepSeek Active" -j "Active DeepSeek key for cn/local" -X "%s"\n' \
  "$ACTIVE_SERVICE" "$standby_hex" | security -i >/dev/null
printf 'add-generic-password -U -a "makucut" -s "%s" -l "Makucut DeepSeek Retired %s" -j "Revoke manually in DeepSeek dashboard" -X "%s"\n' \
  "$RETIRED_SERVICE" "$timestamp" "$active_hex" | security -i >/dev/null

security delete-generic-password -s "$STANDBY_SERVICE" >/dev/null
printf '' > "$cn_backup"
chmod 600 "$cn_backup"

trap - EXIT
printf 'deepseek_switch_complete retired_service=%s\n' "$RETIRED_SERVICE"
