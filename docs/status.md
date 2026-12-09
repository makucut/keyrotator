# Current Status

Last updated: 2026-12-09

## Baseline

- Version: `0.2.1`
- Branch: `main`; synchronized with `origin/main`
- Test baseline: 158 tests
- Contract v1: frozen
- Additive profile: `generic-integration.v1`, revision `2`
- Public package publication: published to PyPI `0.2.1`
- Remote handoff state: synchronized with `origin/main`
- Reviewed source release: GitHub tag/release `v0.2.1`
- PyPI release: `keyrotator==0.2.1`

## Implemented

- Fixed Agent credentials, stored policy scopes, exact selectors, single-key
  handoff codes, protected `get`/`exec`, and metadata-only audit.
- SQLite schema migrations and generic rotation plan/apply state.
- `contract describe --profile generic-integration.v1 --json`.
- Provider-agnostic `rotate plan/apply` with synthetic backends.
- Installed-command contract tests and cross-project tests with
  `makucut-keys`.
- Generic project documentation, Skill sources, and package resources.
- Removal of the source-only Makucut migration shim.

## Remaining Work

- Real provider adapters require separate design, authorization, and fake
  transport coverage.
- Recovery, trusted-machine sync, dashboard, and release hardening remain
  separate product work.
- `scripts/verify_uvx.sh` covers local and combined `uvx` launch checks.
- The package is published on PyPI and GitHub; `uvx` can use the versioned
  PyPI package or the `v0.2.1` Git tag.
- See [CHANGELOG.md](../CHANGELOG.md) for release history and version rules.

## Boundaries

- keyrotator does not import `makucut_keys`.
- `makucut-keys` is consumed only through installed CLI/JSON contracts.
- Secrets, credentials, handoff codes, and session tokens never enter Git,
  task records, logs, fixtures, or command arguments.
