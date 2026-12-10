# Current Status

Last updated: 2026-12-10

## Baseline

- Released version: `0.5.0`
- Branch: `main`
- Current `main` test baseline: 209 tests
- Contract v1: frozen, legacy wording clarified 2026-12-09
- Additive profile: `generic-integration.v1`, revision `2`
- Public package publication: published to PyPI `0.5.0`
- Remote handoff state: synchronized with `origin/main`
- Reviewed source release: GitHub tag/release `v0.5.0`
- PyPI release: `keyrotator==0.5.0`

## Implemented

- Fixed Agent credentials, stored policy scopes, exact selectors, single-key
  handoff codes, protected `get`/`exec`, and metadata-only audit.
- SQLite schema migrations and generic rotation plan/apply state.
- `contract describe --profile generic-integration.v1 --json`.
- Provider-agnostic `rotate plan/apply`.
- OpenRouter Management API adapter with fake-transport coverage,
  Keychain-backed replacement storage, and post-commit cleanup.
- Explicit rotation adapter instances (`rotation_adapters`) and Key bindings
  (`key_rotation_bindings`). Adapter credentials are isolated per instance in
  Keychain, and Key add/edit validation uses a free read-only Provider call.
- OpenRouter remains the only registered real Provider preset. A Key without an
  explicit adapter binding stays in manual mode.
- Zero-cost live OpenRouter rotation and cleanup verified on 2026-12-09.
- A loopback-only Chinese operator page with local human authentication,
  metadata inventory, write-only key intake, provider expiry/status, standby
  key activation, OpenRouter rotation, and described handoff codes.
- Version `0.4.0` additions: stable operator address, write-only Keychain
  setup for the OpenRouter management key, named cross-Provider key groups,
  fixed-Agent group authorization, short-lived receive-code enrollment, and
  key metadata editing and on-demand Agent authorization handoff from the
  operator page.
- Version `0.5.0` adds authenticated `keys import` with protected stdin and
  verified tag-triggered GitHub/PyPI publication.
- Installed-command contract tests and cross-project tests with
  `makucut-keys`.
- Generic project documentation, Skill sources, and package resources.
- Removal of the source-only Makucut migration shim.

## Remaining Work

- Gemini, Cloudflare, Alibaba Model Studio, and Tencent TokenHub adapters
  require separate implementation and fake-transport coverage.
- Key-specific OpenRouter guardrail assignments are not copied automatically.
- Recovery, trusted-machine sync, unattended rotation scheduling, additional
  Provider adapters, and release hardening remain separate product work.
- Operator rotation is explicit and on-demand; due dates do not trigger
  Provider calls.
- The approved Contract v1 legacy clarification is included in `0.3.0`.
- `scripts/verify_uvx.sh` covers local and combined `uvx` launch checks.
- PyPI and GitHub release pins are aligned on `0.5.0`.
- See [CHANGELOG.md](../CHANGELOG.md) for release history and version rules.

## Boundaries

- keyrotator does not import `makucut_keys`.
- `makucut-keys` is consumed only through installed CLI/JSON contracts.
- Secrets, credentials, handoff codes, and session tokens never enter Git,
  task records, logs, fixtures, or command arguments.
