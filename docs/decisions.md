# Architecture Decisions

## ADR-001: Keep The Product Generic

keyrotator owns local key lifecycle and no-secret access. Makucut deployment
manifests, target registries, secret sinks, and deployment orchestration are
owned by the independent `makucut-keys` package.

Consequence: keyrotator must not add Makucut-specific commands, configuration
files, or source imports.

## ADR-002: Freeze Contract v1

Contract v1 defines existing command, JSON, identity-input, authorization, and
audit behavior. New capabilities use an explicit additive profile.

Consequence: `inventory` and `which` retain their raw v1 shapes. Additive
commands use their documented envelopes.

## ADR-003: Fixed Agent Credentials

Each Agent receives a fixed credential and a stored policy scope. Normal
requests carry only the credential and selector. An Agent cannot submit,
select, or widen its own scope.

Consequence: scope changes are human-authorized metadata mutations and are
audited.

## ADR-004: Single-Key Handoff Codes

A handoff code is an opaque bearer capability bound to one key. It does not
carry a provider, profile, project, or selector scope.

Consequence: redemption uses the code only. Expiry and revocation return stable
errors, and revoking a code does not rotate the key.

## ADR-005: Protected Input Channels

Credentials, session tokens, and handoff codes use protected stdin or dedicated
file descriptors. They are not accepted as ordinary argv values or printed in
metadata.

Consequence: examples use `<fd>` placeholders; release scripts must fail closed
when a protected channel is unavailable.

## ADR-006: Output-Safe Execution

`exec` injects only the selected key into a minimal child environment and scans
supported encodings of the value in output. Direct `get` remains an explicit
content-return path.

Consequence: tests include exact, base64, hex, URL-encoded, partial, and
cross-stream leak cases.

## ADR-007: Local macOS Trust Boundary

Secret storage and privileged human authentication use local macOS facilities.
Local-machine compromise is outside the strong-isolation claim.

Consequence: do not add approval ceremonies that duplicate file permissions or
bearer-capability semantics without a concrete security benefit.

## ADR-008: Installed CLI/JSON Boundary

Consumers build and invoke installed executables. They do not import
keyrotator source, read its database, or set `PYTHONPATH` to load another
checkout.

Consequence: cross-project tests build isolated wheels, remove `PYTHONPATH`,
and assert both installed package trees are isolated.

## ADR-009: `uvx` Is A Launcher, Not A Trust Boundary

`uvx` removes Python environment setup and lets a Skill start the installed
application from a pinned source. It does not isolate Keychain, human
authentication, state, or logs.

Consequence: use pinned versions or commits; use `uv tool install` for frequent
use; use `uvx --with` when two installed executables must coexist.

## ADR-010: Source-Only Compatibility Must Retire

The source-only Makucut migration shim is not part of the installed generic
product. If it exists in a checkout, it must not be reintroduced after the
removal gate and must never be represented as a supported cross-project Python
API.

Consequence: repository checks assert the shim is absent and the wheel has only
the `keyrotator` console entry.

## ADR-011: OpenRouter Management Credential Boundary

The OpenRouter adapter reads its account-management credential from
`KEYROTATOR_OPENROUTER_MANAGEMENT_KEY`. The target OpenRouter API key remains a
managed secret, while the management credential authorizes Provider-side
create and delete operations.

Consequence: the management credential never enters argv, SQLite, audit,
output, or task records. The replacement key is verified and stored in Keychain
before the local active version changes. A previous Provider key is deleted
after the local commit, with `cleanup_state: pending` used when cleanup fails.
