# keyrotator Goals

## Product Goal

Give local Agents and applications a policy-bound way to inspect metadata,
execute with a selected key, or retrieve key content without persisting
plaintext values in repositories, `.env` files, prompts, logs, or deployment
artifacts.

keyrotator is primarily Agent-facing local infrastructure. It is not a
deployment product and does not own the configuration of a downstream
consumer.

## In Scope

- Local key metadata and active-version state.
- Fixed Agent credentials and server-side policy scopes.
- Exact selectors for named, aliased, or identified keys.
- Single-key handoff codes with expiry and revocation.
- Protected `get`, output-safe `exec`, and metadata-only audit.
- Generic provider rotation plans, apply state, idempotency, and rollback
  metadata.
- A loopback-only local operator page for metadata, write-only key intake,
  due dates, standby values, and described handoff codes.
- The installed `keyrotator` CLI and its versioned JSON contract.

## Out Of Scope

- Makucut manifests, profiles, target registries, or deployment policy.
- Secret sink adapters and app or target reload behavior.
- Local Worker or cloud deployment orchestration.
- Reading production credential stores during ordinary development.
- Unattended due-key scheduling, cross-machine sync, or encrypted backup until
  a separately approved product task.

## Invariants

1. A selector never authenticates a caller or grants access.
2. An Agent cannot submit or widen its own scope.
3. Key content never enters argv, audit records, logs, task records, tests, or
   artifacts.
4. A handoff code is bound to exactly one key and cannot select another key.
5. Contract v1 stays frozen; additive behavior uses a reviewed profile.
6. Installed consumers use the installed CLI/JSON boundary, not source imports
   or `PYTHONPATH`.
7. Failed rotation leaves the last verified key usable and reports metadata-only
   failure.
8. Local-machine compromise remains outside strong isolation claims.

## Success Criteria

- Focused and full tests pass with resource warnings treated as errors.
- Installed-command tests exercise the built wheel from an external directory.
- The wheel owns only the `keyrotator` console entry.
- `makucut-keys` can discover and use the generic profile without importing
  keyrotator source.
- Release artifacts contain no secrets, generated caches, or cross-project
  runtime code.
