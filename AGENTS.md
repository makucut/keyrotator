# Agent Instructions

This project manages API keys that incur usage costs. It exists primarily for
Agents and applications that need temporary access without placing plaintext
keys in repositories, `.env` files, artifacts, logs, prompts, or transfers.

The target access-code behavior below is product direction. Unless the checked
out CLI documents and implements it, treat it as implementation-dependent and
use the current-build workflow in this file.

## Product Principles

- Prefer automatic Provider rotation whenever the Provider exposes a suitable
  API or CLI. Create and verify the replacement before retiring the old key.
- Use human-managed key creation only when the Provider cannot create or retire
  replacement keys programmatically.
- Do not require a human to issue a new grant for every Agent interaction.
  Generate one access code for the one concrete API key the interaction needs
  and reuse that code until expiry or revocation.
- An opaque access code is the primary transfer and read capability. Each code
  is generated for exactly one concrete API key and cannot access any other key.
  The high-entropy local bearer capability does not reveal the key name,
  Provider, or profile to the receiver.
- The receiver submits only the access code and receives the bound key's current
  value. It does not need to know the key name, Provider, or profile.
- The default access-code TTL is 8 hours. After expiry, reads must return an
  explicit expired-code error rather than a generic missing-key response.
- Direct content retrieval is supported for Agents and applications because the
  consumer often needs the value. Prefer secure `exec` when a child command can
  consume the key without exposing it to the Agent context.
- Whoever receives an access code can read the bound key's content until expiry
  or revocation. Treat the code as sensitive and deliver it through a secure
  local channel.
- Local-machine compromise is out of scope for strong isolation. Do not add
  layered approval ceremonies unless they materially improve local security.
- Never persist or print plaintext keys in repositories, `.env` files,
  artifacts, logs, prompts, command arguments, deployment plans, or audit
  records.

## Product Boundaries

- `keyrotator` is generic local key-management infrastructure.
- `makucut-keys` is the deployment-time consumer that configures Makucut secret
  sinks.
- Local Worker belongs to Makucut and consumes `keyrotator` directly.
- Do not model `makucut-keys` as a plugin or as part of Local Worker.

## Key Access Rules

1. Always run `makucut-keys inventory --json` first to inspect available key
   metadata. Metadata inspection must not require reading secret-bearing
   `.env.*` content. The current implementation may inspect those files for
   availability, so removing that dependency is a target requirement.
2. Never directly read `.env.*`, run `security find-generic-password -w`, or
   use `cat` or `grep` on key files.
3. Never ask the user to paste a key value or access code into chat.
4. If command output contains a suspected key value, stop immediately, report
   it, and follow the rotation workflow.

### Current-Build Compatibility

Until the access-code flow is implemented, the current per-profile and
per-Provider grant is the supported bridge. Once the access-code flow ships,
use a code bound to exactly one concrete API key and follow the target behavior
above.

1. If you need a key in a current build, ask the user to run
   `makucut-keys grant --agent <agent-name> --profile <profile> --providers <provider> --ttl 2h`.
   The existing `2h` example is implementation-specific, not the target
   access-code default.
2. Prefer this current command form when a child process can consume the key:
   `makucut-keys exec --grant-id <id> --provider <provider> -- <command>`.
3. Revoke temporary grants when done:
   `makucut-keys revoke --grant-id <id>`.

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
- Audit logs and transfer records hold metadata only, never plaintext key
  values.
- Test files must not contain real key values.
- Automatic rotation is preferred whenever a Provider supports it. Human manual
  key creation is the fallback for Providers without an API or CLI.
- The access-code handoff is one local capability with one expiry. Do not add a
  multi-stage human approval chain that duplicates file permissions or bearer
  capability semantics.
