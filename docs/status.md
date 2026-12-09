# Current Status

Last updated: 2026-12-09

## Baseline

- Source candidate: `0.3.0`, not yet published
- Branch: `main`
- Test baseline: 167 tests
- Contract v1: frozen, legacy wording clarified 2026-12-09
- Additive profile: `generic-integration.v1`, revision `2`
- Public package publication: published to PyPI `0.2.1`
- Remote handoff state: `0.3.0` verification pending push
- Reviewed source release: GitHub tag/release `v0.2.1`
- PyPI release: `keyrotator==0.2.1`

## Implemented

- Fixed Agent credentials, stored policy scopes, exact selectors, single-key
  handoff codes, protected `get`/`exec`, and metadata-only audit.
- SQLite schema migrations and generic rotation plan/apply state.
- `contract describe --profile generic-integration.v1 --json`.
- Provider-agnostic `rotate plan/apply`.
- OpenRouter Management API adapter with fake-transport coverage,
  Keychain-backed replacement storage, and post-commit cleanup.
- Installed-command contract tests and cross-project tests with
  `makucut-keys`.
- Generic project documentation, Skill sources, and package resources.
- Removal of the source-only Makucut migration shim.

## Remaining Work

- OpenRouter live-account verification requires separate authorization.
- Additional Provider adapters require separate design and fake-transport
  coverage.
- Key-specific OpenRouter guardrail assignments are not copied automatically.
- Recovery, trusted-machine sync, dashboard, and release hardening remain
  separate product work.
- The approved Contract v1 legacy clarification is included in `0.3.0`.
- `scripts/verify_uvx.sh` covers local and combined `uvx` launch checks.
- The latest published package remains `0.2.1`; `0.3.0` has no release tag.
- See [CHANGELOG.md](../CHANGELOG.md) for release history and version rules.

## Boundaries

- keyrotator does not import `makucut_keys`.
- `makucut-keys` is consumed only through installed CLI/JSON contracts.
- Secrets, credentials, handoff codes, and session tokens never enter Git,
  task records, logs, fixtures, or command arguments.
