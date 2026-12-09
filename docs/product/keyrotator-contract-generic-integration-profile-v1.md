# keyrotator Generic Integration Profile v1

- Status: released in keyrotator 0.3.0; fake-transport checks pass
- Profile: `generic-integration.v1`
- Contract version: `1`
- Contract revision: `2`
- Owner: keyrotator

This document is an additive profile to the frozen
[keyrotator Contract v1](keyrotator-contract-v1.md). It does not amend,
reinterpret, remove, retype, or relax any Contract v1 rule. Existing v1 commands
remain available through all compatible releases. A consumer must negotiate this
profile explicitly through `contract describe`; absence of the profile means the
consumer remains on Contract v1.

## Profile identity

Every new-profile success document carries:

```json
{
  "contract_version": 1,
  "contract_revision": 2,
  "contract_profile": "generic-integration.v1"
}
```

- `contract_version` is the integer `1`.
- `contract_revision` is the integer `2`.
- `contract_profile` is the exact string `generic-integration.v1`.
- Unknown JSON fields in a success object may be ignored.
- A consumer must not infer this profile from a different revision or profile.
- Removing or changing the type or meaning of an existing Contract v1 field
  requires Contract v2, not this profile.

## Compatibility boundary

### Preserved Contract v1 commands

The following commands keep their current argv and JSON shapes:

```text
keyrotator inventory [--json]
keyrotator which --key SELECTOR [--json]
keyrotator get --key SELECTOR
keyrotator exec --key SELECTOR -- COMMAND [ARG...]
keyrotator access issue|list|inspect|revoke
keyrotator agents ...
keyrotator audit ...
keyrotator auth ...
keyrotator migrate ...
```

`inventory` and `which` intentionally do **not** use the new generic-integration
envelope. A consumer must use command-specific parsers:

- `inventory --json` continues to return the raw Contract v1 object containing
  `ok`, `keys`, `count`, and `secret_values`.
- `which --json` continues to return the raw Contract v1 object containing
  `ok`, `key`, and `secret_values`.
- Existing Contract v1 errors and exit codes remain unchanged.
- No `resolve` command is added. Selector metadata is obtained with `which`.
- `get` and `exec` continue to use `--key` and the existing protected credential,
  human-session, or handoff-code input channels.

### Credential and identity rules

All existing Contract v1 identity inputs remain valid:

- `KEYROTATOR_AGENT_CREDENTIAL`
- `--credential-stdin`
- `--credential-fd` with a dedicated non-terminal descriptor
- existing supported human-session input channels
- existing handoff-code input channels

Agents still cannot submit, choose, widen, or override scope. New sensitive flows
prefer `--credential-fd` or protected stdin. Secrets, credentials, session
tokens, handoff codes, key values, and plan digests that reveal key content must
not appear in argv, logs, command output, repository files, audit metadata, or
task records.

### Installed-command-only boundary

Consumers must invoke installed executables. Product integration must not use
cross-project Python imports, `PYTHONPATH` loading, or direct access to another
product's source tree, database, state file, Keychain, `.env.*`, or private
resources. CI may install two distributions into isolated environments and copy
synthetic fixture files into temporary directories.

## New envelope

Only the three new commands below use this envelope. It is not applied
retroactively to `inventory` or `which`.

Success envelope:

```json
{
  "schema_version": "1.0",
  "ok": true,
  "warnings": [],
  "error": null,
  "data": {}
}
```

Failure envelope:

```json
{
  "schema_version": "1.0",
  "ok": false,
  "warnings": [],
  "error": {
    "code": "PROFILE_UNSUPPORTED",
    "message": "the requested profile is unavailable",
    "retryable": false
  }
}
```

Rules:

- Top-level `schema_version` is the envelope schema version `"1.0"`.
- `ok` is boolean.
- `warnings` is an array of metadata-only strings or objects.
- A success has `error: null` and a `data` object.
- A failure has `ok: false`, no `data`, and an `error` object with stable `code`,
  human-readable `message`, and boolean `retryable`.
- The `data.profile` block repeats `contract_version`, `contract_revision`, and
  `contract_profile`.
- Output is UTF-8 JSON without trailing non-JSON diagnostics.
- Exit status remains `0` for success, `1` for runtime or authorization failure,
  and `2` for argument parsing failure.

## `contract describe`

### Argv

```text
keyrotator contract describe --profile generic-integration.v1 --json
```

### Success example

```json
{
  "schema_version": "1.0",
  "ok": true,
  "warnings": [],
  "error": null,
  "data": {
    "schema_version": "keyrotator.generic-integration.profile.v1",
    "profile": {
      "contract_version": 1,
      "contract_revision": 2,
      "contract_profile": "generic-integration.v1"
    },
    "capabilities": {
      "contract_describe": true,
      "inventory_v1": true,
      "which_v1": true,
      "protected_get_v1": true,
      "protected_exec_v1": true,
      "rotation_plan": true,
      "rotation_apply": true,
      "multi_key_exec": false,
      "metadata_inventory_reads_secret_files": false,
      "resolve": false
    },
    "schemas": {
      "contract-describe": "sha256:REDACTED",
      "inventory": "sha256:REDACTED",
      "which": "sha256:REDACTED",
      "rotation": "sha256:REDACTED"
    },
    "errors": {
      "PROFILE_UNSUPPORTED": 3,
      "AGENT_CREDENTIAL_INVALID": 3,
      "KEY_ACCESS_DENIED": 3,
      "MANUAL_ACTION_REQUIRED": 4,
      "STALE_PLAN": 4
    }
  }
}
```

Capability rules:

- Required true: `contract_describe`, `inventory_v1`, `which_v1`,
  `protected_get_v1`, `protected_exec_v1`, `rotation_plan`, and
  `rotation_apply`.
- Required false: `multi_key_exec`,
  `metadata_inventory_reads_secret_files`, and `resolve`.
- `schemas.which` advertises the existing Contract v1 `which` response schema.
- `schemas.resolve` is forbidden.
- Schema digest values have the form `sha256:<hex>` and describe the command
  schema, not key content.
- Unknown capabilities and schema names may be ignored.

## Generic rotation model

Rotation is provider-agnostic. A backend is an explicitly selected adapter that
keyrotator can execute. A backend name is metadata and must never contain a
credential, endpoint URL, account ID, host, token, or key value. Makucut
manifests, targets, sinks, and deployment policy remain outside keyrotator.

Two backend classes are registered:

- `generic-fixture` for network-free contract tests.
- `openrouter` for the OpenRouter Management API.

The operator page can store the OpenRouter management credential in macOS
Keychain. CLI-driven OpenRouter rotation keeps
`KEYROTATOR_OPENROUTER_MANAGEMENT_KEY` as its protected environment fallback.
Live Provider calls require separate human authorization and are excluded from
the default suite.

### Request inputs

`rotate plan` and `rotate apply` require a supported credential channel or
supported human-session channel. The fixed credential's stored policy must allow
the requested rotation action. A request carries only the exact selector, profile
metadata, backend reference, and operation parameters.

`--idempotency-stdin` or `--idempotency-fd` carries the caller-generated
idempotency token. It is an opaque correlation value and must not contain a
secret. Protected input is preferred so correlation identifiers do not enter
shell history or process listings.

## `rotate plan`

### Argv

```text
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key SELECTOR \
  --backend BACKEND_REF \
  (--credential-fd FD | --credential-stdin | --session-stdin) \
  --json
```

### Success example

```json
{
  "schema_version": "1.0",
  "ok": true,
  "warnings": [],
  "error": null,
  "data": {
    "schema_version": "keyrotator.generic-integration.rotation.v1",
    "profile": {
      "contract_version": 1,
      "contract_revision": 2,
      "contract_profile": "generic-integration.v1"
    },
    "key": {
      "key_id": "key-local-fixture",
      "key_name": "generic/local/example",
      "provider": "generic-fixture",
      "enabled": true,
      "available": true
    },
    "backend": {
      "name": "generic-fixture",
      "kind": "fake-local"
    },
    "mode": "automatic",
    "plan_digest": "sha256:REDACTED",
    "rollback_kind": "previous-key",
    "expires_at": "2026-12-09T00:00:00Z",
    "secret_values": "never_returned"
  }
}
```

Rules:

- The selector must resolve and authorize exactly one key.
- `mode` is `automatic` or `manual`.
- `plan_digest` is deterministic for the same non-secret plan inputs and has the
  form `sha256:<hex>`.
- `rollback_kind` is `previous-key`, `previous-value-state`, or `none`.
- `expires_at` is UTC ISO 8601.
- A manual provider response may return `mode: manual` and
  `reason_code: MANUAL_ACTION_REQUIRED`; it must not create or return key content.
- A plan does not call a real provider backend and does not return key content.

## `rotate apply`

### Argv

```text
keyrotator rotate apply \
  --profile generic-integration.v1 \
  --key SELECTOR \
  --backend BACKEND_REF \
  --plan-digest sha256:HEX \
  (--idempotency-fd FD | --idempotency-stdin) \
  (--credential-fd FD | --credential-stdin | --session-stdin) \
  --json
```

### Success example

```json
{
  "schema_version": "1.0",
  "ok": true,
  "warnings": [],
  "error": null,
  "data": {
    "schema_version": "keyrotator.generic-integration.rotation-result.v1",
    "profile": {
      "contract_version": 1,
      "contract_revision": 2,
      "contract_profile": "generic-integration.v1"
    },
    "key_id": "key-local-fixture",
    "key_name": "generic/local/example",
    "previous_key_id": "key-local-fixture-old",
    "next_key_id": "key-local-fixture-new",
    "backend": {
      "name": "generic-fixture",
      "kind": "fake-local"
    },
    "state": "completed",
    "plan_digest": "sha256:REDACTED",
    "idempotency_id": "REDACTED",
    "checkpoint_id": "checkpoint-local-fixture",
    "verified": true,
    "cleanup_state": "revoked",
    "rollback_kind": "previous-key",
    "rollback_ref": "rollback-local-fixture",
    "secret_values": "never_returned"
  }
}
```

Rules:

- Apply is bound to the exact `plan_digest` from a non-expired plan.
- `idempotency_id` must equal the protected request value.
- Repeating the same `idempotency_id` with the same plan returns the same
  metadata-only result.
- Repeating it with a different plan fails with `IDEMPOTENCY_CONFLICT`.
- A stale or changed plan fails with `STALE_PLAN`.
- `state` is `completed`, `partial-failed`, or `rolled-back`.
- `verified` is boolean; a failed verification returns a failure envelope.
- `checkpoint_id`, `rollback_ref`, key IDs, backend metadata, errors, and state
  are metadata only.
- `cleanup_state` is `revoked`, `pending`, or `not-required`. A pending cleanup
  means the local replacement is active and the previous Provider resource
  metadata remains available for follow-up.
- Key content is never returned, logged, stored in argv, or included in audit
  metadata.

## Profile and command errors

Existing Contract v1 errors remain unchanged. The profile may add these stable
identifiers:

| Code | Meaning | Exit |
| --- | --- | ---: |
| `PROFILE_UNSUPPORTED` | Requested profile or revision is unavailable | 3 |
| `PROFILE_MISMATCH` | Profile name, revision, or version combination is invalid | 3 |
| `BACKEND_UNAVAILABLE` | Selected backend is not registered or cannot start | 3 |
| `BACKEND_FAILED` | Backend completed without producing a valid safe result | 1 |
| `MANUAL_ACTION_REQUIRED` | Provider requires a human-managed replacement | 4 |
| `STALE_PLAN` | Plan is expired or its digest does not match apply | 4 |
| `IDEMPOTENCY_CONFLICT` | Same idempotency ID was used with a different plan | 4 |
| `ROTATION_FAILED` | Rotation could not complete safely | 1 |
| `ROTATION_VERIFY_FAILED` | Replacement could not be safely verified | 1 |

These are in addition to existing Contract v1 authorization, selector, input,
audit, and protected-output errors. New identifiers may be added additively.
Existing identifiers do not change meaning or exit code.

## Installed-command test boundary

Cross-project tests must build and install both distributions in isolated
environments, then invoke installed commands only. They must not import either
product source tree or set `PYTHONPATH` to make one product import the other.

Fixture ownership:

- keyrotator owns generic fixtures for profile discovery, inventory, `which`,
  generic rotation plan/apply, protected `get`/`exec`, authorization failures,
  unsupported profiles, backend failures, and envelope errors.
- makucut-keys owns Makucut manifests, target registries, profile mappings,
  sink behavior, deployment plan/apply/rollback, and Makucut legacy registry
  migration fixtures.
- All fixtures use synthetic placeholder values. No real key, provider, cloud,
  SSH, account, host, database, credential, handoff code, or session token is
  permitted.

## Legacy shim boundary

keyrotator may retain its current source-only legacy shim through keyrotator
`0.2.x` only for generic removed-command diagnostics and read-only non-secret
registry inspection. makucut-keys owns Makucut legacy registry parsing and
migration. Removal of the keyrotator registry shim requires installed makucut
migration coverage, no supported consumer dependency, explicit human approval,
and a separate release task.
