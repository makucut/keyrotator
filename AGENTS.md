# Agent Instructions

This project manages API keys that incur usage costs. Agents must follow these rules.

## Key Access Rules

1. Always run `makucut-keys inventory --json` first to see what keys are available.
2. Never read `.env.*`, run `security find-generic-password -w`, or use `cat`/`grep` on key files.
3. Never ask the user to paste a key value into chat.
4. If you need a key, ask the user to run `makucut-keys grant --agent <agent-name> --profile <profile> --providers <provider> --ttl 2h`.
5. Only use keys through `makucut-keys exec --grant-id <id> --provider <provider> -- <command>`.
6. If output contains a suspected key value, stop immediately and report.
7. Revoke grants when done: `makucut-keys revoke --grant-id <id>`.

## Project Layout

- `src/makucut_keys/` — Python source
- `tests/` — unittest tests
- `skills/keyrotator-secrets/` — Agent skill source
- `rotation-registry.json` — managed key metadata (gitignored)
- `config/local.env` — personal settings (gitignored)
- `docs/` — architecture decisions, operations, status

## Verification

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Cross-Machine Sync

```bash
./bin/makucut-keys sync <ssh-host> --dry-run   # preview
./bin/makucut-keys sync <ssh-host>             # execute
```

## Security

- Dashboard has no plaintext key endpoint (`/api/secret` must never exist).
- Audit logs record metadata only, never key values.
- Test files must not contain real key values.
