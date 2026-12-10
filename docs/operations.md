# Operations

## Local Verification

Run tests with Python 3.13 and resource warnings treated as errors:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
```

Build artifacts:

```bash
uv build --out-dir dist --no-create-gitignore
```

Before release, run built-wheel tests and the external-directory `uvx` smoke:

```bash
scripts/verify_uvx.sh
```

## Launch

From a checkout:

```bash
uvx --from . keyrotator --version
uvx --from . keyrotator --help
```

For a pinned release, use the exact package version:

```bash
uvx --from 'keyrotator==0.6.0' keyrotator --version
```

For frequent use:

```bash
uv tool install 'keyrotator==0.6.0'
keyrotator --version
```

See [deployment.md](deployment.md) for the combined `makucut-keys` command.

## Operator Page

Start the loopback human surface:

```bash
uvx --from "$HOME/keyrotator" keyrotator operator serve --open
```

The page binds to `127.0.0.1:8766` and requires a local human session before
writes. A Provider preset and management credential create an adapter instance.
Each management credential is written only to its per-instance Keychain item
and is never returned by the page. Key add/edit requires an explicit adapter
choice before automatic rotation is enabled. The page supports metadata
inventory, write-only key intake, due dates, standby key activation, OpenRouter
plan/apply, and described handoff codes. The detailed Chinese workflow is in
[operator-quickstart-cn.md](operator-quickstart-cn.md).

Enable process-local due scanning explicitly:

```bash
keyrotator operator serve --auto-rotate \
  --auto-rotate-interval-seconds 300
```

The first scan starts immediately. Automatic failures preserve the active Key
and move the affected binding to manual mode. Manual due Keys produce reminders
only.

## Database Migration

Inspect and preview first:

```bash
keyrotator migrate inspect --json
keyrotator migrate paths --dry-run --json
```

Apply and rollback require a human session. Back up the database before apply
and retain the returned rollback reference. Use the installed command or
`uvx --from . keyrotator ...`; do not import migration modules from another
checkout.

## Human Authentication

Privileged operations use a local human session:

```bash
keyrotator auth login
keyrotator auth status
keyrotator auth logout
```

Session tokens are supplied through the documented protected channel or
environment input. Never place a token in normal argv or task records.

## Key Import

Version `0.5.0` introduced authenticated write-only key intake:

```bash
keyrotator keys import \
  --provider <provider> \
  --name <key-name> \
  --key-stdin \
  --env-var <ENV_VAR>
```

The command performs local human authentication first, then reads the key value
from hidden terminal input or protected stdin. It reuses the operator page's
validation, Keychain write, conflict rollback, and audit path. The key value is
never accepted in argv and is never returned in command output.

Delete a local record only after explicit confirmation:

```bash
keyrotator keys delete \
  --key <selector> \
  --confirm-delete
```

The command requires local human authentication, removes the local record and
known Keychain versions, and never calls a Provider revoke or delete endpoint.

## Agent Access

The normal operator sequence:

1. A human registers the Agent and stores a narrow policy scope.
2. The Agent uses its fixed credential through protected stdin or FD.
3. The Agent discovers metadata with `inventory` or `which`.
4. The Agent uses `exec` when a child process can consume the key.
5. Direct `get` is reserved for a consumer that needs content in memory.
6. A human or authorized Agent may issue a single-key handoff code.

Example metadata discovery:

```bash
keyrotator inventory --json --credential-fd <credential-fd>
keyrotator which --key <selector> --json --credential-fd <credential-fd>
```

Example secure execution:

```bash
keyrotator exec \
  --key <selector> \
  --credential-fd <credential-fd> \
  -- <command-that-consumes-the-injected-environment>
```

Never pass credentials, session tokens, handoff codes, or key values in argv.

## Handoff Codes

Issue a code to a dedicated protected FD:

```bash
keyrotator access issue --key <selector> --code-fd <code-fd>
```

The recipient supplies only the code through protected stdin:

```bash
keyrotator get --code-stdin
keyrotator exec --code-stdin -- <command>
```

Inspect or revoke metadata:

```bash
keyrotator access list --json
keyrotator access inspect <code-id> --json
keyrotator access revoke <code-id> --json
```

Codes are reusable until expiry or revocation and never select another key.

## Generic Rotation

Discover the additive profile:

```bash
keyrotator contract describe \
  --profile generic-integration.v1 \
  --json
```

Create a metadata-only plan:

```bash
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key <selector> \
  --backend generic-fixture \
  --credential-fd <credential-fd> \
  --json
```

Apply requires the exact plan digest and a protected idempotency input:

```bash
keyrotator rotate apply \
  --profile generic-integration.v1 \
  --key <selector> \
  --backend generic-fixture \
  --credential-fd <credential-fd> \
  --plan-digest <plan-digest> \
  --idempotency-fd <idempotency-fd> \
  --json
```

### OpenRouter

The `openrouter` CLI backend uses the official Management API. Configure
`KEYROTATOR_OPENROUTER_MANAGEMENT_KEY` through protected environment injection
before running the CLI command. The operator page uses the selected adapter
instance's Keychain credential instead. Do not place either credential in argv
or persist it in a shell script.

```bash
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <credential-fd> \
  --json

keyrotator rotate apply \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --plan-digest <plan-digest> \
  --idempotency-fd <idempotency-fd> \
  --credential-fd <credential-fd> \
  --json
```

The adapter copies workspace, limit, limit reset, and BYOK limit behavior from
the active key. It verifies the replacement, stores it in Keychain before the
local active version changes, and deletes the previous Provider key after the
local commit. A cleanup failure returns `cleanup_state: pending`. See
[providers/openrouter.md](providers/openrouter.md).

`generic-fixture` remains a network-free test backend.

## Audit

Audit is metadata-only and requires the documented authorization surface:

```bash
keyrotator audit tail --limit 20 --json
```

Purging audit records requires a human session and the documented confirmation
inputs. Never put key content, handoff codes, or credentials into audit
metadata.

## Removed Makucut Surface

Removed deployment command names return
`MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` with exit `69`. Use the installed
`makucut-keys` package for manifests, target registries, sinks, and deployment
orchestration. keyrotator does not execute those workflows.

## Release Boundary

Publication, push, deployment, and global installation require explicit human
authorization. Pin reviewed versions, retain the previous wheel for rollback,
and do not mix release changes with unrelated product behavior.
