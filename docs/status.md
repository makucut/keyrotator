# Current status

Last updated: 2026-12-09

## Baseline

- Version: `0.2.1`
- Branch: local `main`
- Test baseline: 158 tests
- Contract v1: frozen
- Additive profile: `generic-integration.v1`, revision `2`
- Public package publication: not performed
- Remote push and deployment: not performed

## Implemented

- Fixed Agent credentials, server-side scope, exact selectors, single-key
  handoff codes, protected get/exec, and metadata-only audit.
- SQLite schema v2 with generic rotation plans and idempotency metadata.
- `contract describe --profile generic-integration.v1 --json`.
- Provider-agnostic `rotate plan/apply` with a synthetic backend.
- Installed-command contract tests and cross-project tests with `makucut-keys`.
- Source-only Makucut migration shim removed in `0.2.1`.

## Remaining work

- Real provider rotation adapters require separate design, authorization, and
  fake-transport coverage.
- Recovery, trusted-machine sync, dashboard, and release hardening remain
  separate product work.
- The keyrotator package has not been published.
- Release builds still need artifact hygiene review before publication.

## Boundaries

- `keyrotator` does not import `makucut_keys`.
- `makucut-keys` is consumed only through its installed CLI/JSON contract.
- Secrets, credentials, handoff codes, and session tokens never enter Git,
  task records, logs, fixtures, or command arguments.
