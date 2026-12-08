# Agent Instructions

This project manages API keys that incur usage costs. It exists primarily for
Agents and applications that need access without persisting plaintext keys in
repositories, `.env` files, artifacts, logs, prompts, or transfers.

The target authorization and handoff behavior below is product direction.
Unless the checked-out CLI documents and implements it, treat those command
forms as implementation-dependent and use the current-build workflow in this
file.

## Product Principles

- Prefer automatic Provider rotation whenever the Provider exposes a suitable
  API or CLI. Create and verify the replacement before retiring the old key.
- Require human-managed key creation in the Provider console only when the
  Provider cannot create and retire replacement keys programmatically.
- Do not require a human to approve every Agent interaction. Each Agent has a
  fixed credential with a long-lived authorization scope covering personal
  keys, model or Provider keys, project keys, or all keys. Keyrotator assigns
  the scope when it issues the credential and stores it as server-side policy.
  Normal requests carry only the credential and key selector.
- An Agent must never submit, choose, override, or widen its own scope. Only an
  authorized human or administrator may change `keyrotator` scope, and every
  scope change must be audited.
- Require local human authentication for sensitive vault operations. Direct key
  retrieval requires the Agent's fixed credential and permission from its
  policy scope.
- A key name is a selector. It identifies the key for a permitted operation but
  does not replace Agent authentication or policy authorization.
- A single-key handoff code is the opaque transfer capability for a concrete
  key. An authenticated human or an Agent authorized for that key may issue it.
  The code is bound to exactly one key and cannot access any other key.
- The handoff recipient supplies only the code and receives that key's current
  value. The recipient does not need the key name, Provider, or profile and
  does not enroll a second time.
- Handoff codes default to an 8-hour TTL and remain reusable until expiry or
  revocation. An expired code must return an explicit expired-code error rather
  than a generic missing-key response.
- Direct content retrieval is supported for Agents and applications because the
  consumer often needs the value. Prefer secure `exec` when a child command can
  consume the key without exposing it to the Agent context.
- A handoff code is a high-entropy local bearer capability. Whoever receives it
  can read the bound key's content until expiry or revocation. Treat the code
  as sensitive and deliver it through a secure local channel.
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
3. Never ask the user to paste a key value or handoff code into chat.
4. If command output contains a suspected key value, stop immediately, report
   it, and follow the rotation workflow.

### Current-Build Compatibility

Use the current per-profile and per-Provider grant only when the checked-out CLI
does not document the fixed Agent credential and single-key handoff interfaces.
This grant is a temporary implementation bridge. It is not the target product
model and must not be generalized into a human approval for every Agent
interaction. Once the checked-out CLI documents the target interfaces, use the
fixed Agent credential and a single-key handoff code.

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
- A handoff code grants access to exactly one concrete key. It defaults to 8
  hours, remains reusable until expiry or revocation, and must not grant access
  to another key.
- Do not add a multi-stage human approval chain that duplicates file
  permissions or bearer capability semantics.
