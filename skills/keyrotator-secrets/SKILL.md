---
name: keyrotator-secrets
description: Access Makucut managed API keys only through keyrotator exec; never read or copy key values.
---

# keyrotator secret access

You must use Makucut Key Rotator for every managed API key. The CLI is the only access boundary.

## 1. Discover managed keys

Run:

```bash
makucut-keys inventory --json
```

Use this to confirm key id, provider, profile, environment variable name, rotation status, and availability. It never returns a key value.

For one provider:

```bash
makucut-keys which --provider openrouter --profile intl --json
```

## 2. Never retrieve a value

Do not:

- read `~/.makucut/.env`, `.env.cn`, `.env.local`, or `.env.intl`;
- run `security find-generic-password` or `security -w`;
- run `cat`, `grep`, `awk`, `sed`, `tee`, or base64 against a key file or Keychain value;
- ask the user to paste a key into chat;
- echo, print, log, commit, screenshot, or copy a key value;
- put a key value in a prompt, test fixture, command history, or issue.

Do not assume a key is absent merely because you cannot read its value. Use `inventory` or `which` first.

## 3. Request temporary authorization

If you do not have a grant, you **must** ask the human to run:

```bash
makucut-keys grant --agent opencode --profile intl --providers openrouter --ttl 2h
```

Scope the grant to the smallest profile and provider set. If a command whitelist is required, the human may add `--allow-command /path/to/executable`.

Revoke it when work is complete:

```bash
makucut-keys revoke --grant-id <grant-id>
```

## 4. Execute with an injected key

Only run commands through `exec` with a valid `--grant-id`:

```bash
makucut-keys exec --grant-id <grant-id> --profile intl --provider openrouter -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'
```

Use `sh -c` when the child command must expand the injected environment variable. `exec` reads the value from macOS Keychain, sets only the registered environment variable for the child process, scans the child output for that value, and records a no-secret audit event.

## 5. Stop on suspected exposure

If output, a command, a diff, an error, or a prompt appears to contain a key value:

1. stop immediately;
2. do not copy, repeat, save, or transmit the value;
3. report that a possible secret appeared and where it came from;
4. ask the user to rotate the key through the normal keyrotator workflow.

## 6. Stored production keys

Cloud Run production secrets belong to GCP Secret Manager. Do not read or export production service secrets from a local machine. This skill covers managed local API keys only.

## 7. Human-only commands

Only the human may run these commands. Agents must never execute them:

- `grant` / `revoke` — creating or revoking authorization requires human consent
- `sync` — cross-machine key transfer is an operator action
- `backup` — Keychain backup is an operator action
- `standby-swap` / rotation commands — key rotation requires human approval

Agents may run: `inventory`, `which`, `exec` (with an existing grant), and `audit tail`.


## 8. Cross-machine sync (human only)

To sync Keychain entries between two Macs over SSH:

```bash
makucut-keys sync --host user@other-mac
```

- Default direction: auto, using registry dates (newer wins).
- Force push local to remote: `--direction push`.
- Force pull remote to local: `--direction pull`.
- Preview without writing: `--dry-run`.

The remote machine only needs macOS `security` (built-in). It does not need the keyrotator project installed.
