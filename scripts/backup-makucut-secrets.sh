#!/usr/bin/env bash
set -euo pipefail

MAKUCUT_ROOT="${MAKUCUT_ROOT:-~/makucut}"
DRY_RUN=0

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

profiles=(cn local intl)

secrets=(
  DEEPSEEK_API_KEY
  DASHSCOPE_API_KEY
  VOLCES_API_KEY
  TOKENHUB_API_KEY
  TENCENT_API_KEY
  MINIMAX_API_KEY
  OPENROUTER_API_KEY
  GEMINI_API_KEY
  CLOUDFLARE_AI_API_TOKEN
)

read_env_value() {
  local file="$1"
  local key="$2"
  local value
  value="$(awk -F= -v wanted="$key" '
    BEGIN { found=0 }
    /^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=/ {
      key=$1
      gsub(/[[:space:]]/, "", key)
      if (key == wanted && !found) {
        value=substr($0, index($0, "=") + 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
        print value
        found=1
        exit
      }
    }
  ' "$file")"

  if [[ "$value" == \"* ]]; then
    value="${value#\"}"
    value="${value%%\"*}"
  elif [[ "$value" == \'* ]]; then
    value="${value#\'}"
    value="${value%%\'*}"
  else
    value="${value%%[[:space:]]#*}"
  fi
  printf '%s' "$value" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

for profile in "${profiles[@]}"; do
  env_file="${MAKUCUT_ROOT}/.env.${profile}"
  if [[ ! -f "$env_file" ]]; then
    printf 'skip missing env for profile=%s\n' "$profile"
    continue
  fi

  for key in "${secrets[@]}"; do
    value="$(read_env_value "$env_file" "$key")"
    if [[ -z "$value" ]]; then
      continue
    fi

    service="io.keyrotator.makucut.${profile}.${key}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf 'would_backup profile=%s key=%s\n' "$profile" "$key"
      continue
    fi

    hex="$(printf '%s' "$value" | xxd -p -c 999)"
    printf 'add-generic-password -U -a "makucut" -s "%s" -l "Makucut %s %s" -j "Recovery copy for .env.%s" -X "%s"\n' \
      "$service" "$profile" "$key" "$profile" "$hex" | security -i >/dev/null

    stored="$(security find-generic-password -s "$service" -w)"
    if [[ "$stored" != "$value" ]]; then
      printf 'verification failed profile=%s key=%s\n' "$profile" "$key" >&2
      exit 1
    fi
    printf 'backed_up profile=%s key=%s\n' "$profile" "$key"
  done
done
