# keyrotator Contract v1

Status: frozen

This document defines the version 1 command, machine-readable output, access,
and audit contract for the generic `keyrotator` CLI. The product intent remains
defined by the [keyrotator product specification](keyrotator.md). Operational
procedures are documented in the [operations guide](../operations.md).

The contract is local to one operating-system user and one trusted host. It
does not claim protection from a compromised account, administrator, database,
Keychain, or operating-system process.

## Versioning

- `contract_version` is the integer `1`.
- A command or field marked frozen in this document remains available through
  all contract v1 compatible releases.
- Additive JSON fields may be introduced. Consumers must ignore fields they do
  not recognize.
- Existing fields may not change type or meaning, and required fields may not
  be removed, without a new contract version.
- Stable error identifiers do not change within contract v1. New identifiers
  may be added.
- The SQLite schema has its own migration version. The current schema is
  version 1. Contract version and schema version are separate numbers.

## Identity Inputs

### Human session

Privileged and administrative commands require a human session. The session
token may be supplied through `KEYROTATOR_HUMAN_SESSION_TOKEN` or through the
command-specific `--session-stdin` option. A token is never accepted as a
normal command argument.

Missing, invalid, expired, or revoked sessions return one of these stable
errors:

| Error | Meaning |
| --- | --- |
| `HUMAN_SESSION_REQUIRED` | No usable human session was supplied |
| `HUMAN_SESSION_INVALID` | The supplied session is not recognized |
| `HUMAN_SESSION_EXPIRED` | The session lifetime has elapsed |
| `HUMAN_SESSION_REVOKED` | The session was explicitly revoked |

### Agent credential

An Agent presents one fixed credential assigned by an authorized human. Input
channels are:

- the `KEYROTATOR_AGENT_CREDENTIAL` environment variable
- `--credential-stdin`
- `--credential-fd` with a dedicated non-terminal file descriptor

The credential is not accepted as an ordinary command argument. Credential
metadata, hashes, and plaintext values are not returned by inventory, policy,
audit, or status output.

An Agent credential is invalid unless its registered Agent is active. These
stable errors apply:

| Error | Meaning |
| --- | --- |
| `AGENT_CREDENTIAL_REQUIRED` | No Agent credential was supplied |
| `AGENT_CREDENTIAL_INVALID` | The supplied credential is not valid |
| `AGENT_CREDENTIAL_REVOKED` | The registered credential is revoked |
| `AUTH_REQUIRED` | The command requires an Agent credential or supported authentication input |

### Scope request prohibition

An Agent cannot submit, choose, override, or widen its own scope. Requests
containing `scope`, `scopes`, `scope_type`, `scope_value`, or
`allowed_actions` as Agent-controlled request fields fail with
`SCOPE_FIELD_FORBIDDEN`.

Authorization scope is assigned by an authorized human during Agent
registration or policy administration and stored as local policy. Agent
requests carry only the fixed credential, selector, and command input.

## Selectors

A selector identifies one managed key by canonical key name, stable key
identifier, or metadata alias. Selection is exact and must resolve uniquely.
An unknown selector fails with `KEY_NOT_AVAILABLE`. An unavailable key fails
with `KEY_UNAVAILABLE`.

A selector never authenticates a caller and never grants access. Direct
content access requires a valid Agent identity and policy permission, or an
authenticated human where the command permits it. A handoff code does not
accept a selector.

`keyrotator inventory --json` returns:

```json
{
  "ok": true,
  "keys": [],
  "count": 0,
  "secret_values": "never_returned"
}
```

Each key object is metadata-only and may include `key_id`, `key_name`,
`provider`, `enabled`, lifecycle state, bindings, rotation state, and
availability. It never includes stored content.

`keyrotator which --key <selector> --json` returns:

```json
{
  "ok": true,
  "key": {},
  "secret_values": "never_returned"
}
```

## Handoff Codes

`keyrotator access issue` creates one reusable opaque capability bound to
exactly one concrete key. The default lifetime is 8 hours. The command emits
code metadata in its normal output and writes the capability itself to the
dedicated file descriptor selected by `--code-fd`.

| Command | Contract |
| --- | --- |
| `access issue --key <selector> --code-fd <fd>` | Issue one exact-key code |
| `access list --json` | List metadata for permitted codes |
| `access inspect <code_id> --json` | Inspect one code without its value |
| `access revoke <code_id> --json` | Revoke one code |

The code is reusable until expiry or revocation. It resolves the bound key's
current active content after rotation. It cannot select or access another key.
The code value is never stored in audit metadata or returned by management
commands.

Stable redemption errors are:

| Error | Meaning |
| --- | --- |
| `ACCESS_CODE_INVALID` | The supplied capability is unknown |
| `ACCESS_CODE_EXPIRED` | The bound capability has expired |
| `ACCESS_CODE_REVOKED` | The capability was revoked |
| `ACCESS_CODE_KEY_UNAVAILABLE` | The bound key cannot provide content |
| `ACCESS_CODE_KEY_UNRESOLVED` | The local binding cannot resolve exactly one key |
| `ACCESS_CODE_INPUT_INVALID` | Protected code input is empty or malformed |

## Get And Exec

Direct access commands accept one or more key selectors:

```text
keyrotator get --key <selector>
keyrotator exec --key <selector> -- <command>
```

Direct access requires an Agent credential with the relevant policy action, or
a human session where supported. A handoff recipient supplies the code through
stdin:

```text
keyrotator get --code-stdin
keyrotator exec --code-stdin -- <command>
```

`get` writes selected content only to stdout. Diagnostics and non-terminal
warnings use stderr. `exec` passes selected content only through a minimal child
environment and scans captured output for exact and supported encoded forms of
the selected content.

Relevant stable errors include:

| Error | Meaning |
| --- | --- |
| `CHILD_COMMAND_REQUIRED` | `exec` received no child command |
| `KEY_ENV_BINDING_INVALID` | A key lacks one safe unique environment binding |
| `SECRET_READ_FAILED` | The selected current version could not be read |
| `ACCESS_COMMAND_FAILED` | An unclassified access-layer failure occurred |

If output contains a selected value, that stream is suppressed and the child
exit status is 126. Audit records use `result=failure`,
`reason_code=OUTPUT_SUPPRESSED`, and metadata that reports suppression counts or
stream names without recording the matched content.

## Audit Commands

### Tail

```text
keyrotator audit tail --limit <N> --json
```

`tail` requires a human session. `N` is an integer from 1 through 1000 and
defaults to 20. No Agent policy action currently grants access through the new
`keyrotator` path.

The JSON envelope is stable:

```json
{
  "ok": true,
  "events": [],
  "count": 0,
  "retention_days": 90
}
```

`count` equals the number of returned `events`. `retention_days` is 90 for
contract v1. Events are ordered newest first by `occurred_at`, then descending
insertion order.

Each event contains these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `event_id` | string | Stable local event identifier |
| `occurred_at` | string | UTC ISO 8601 timestamp |
| `actor_type` | string | Human, Agent, recipient, migration, or system actor class |
| `actor_id` | string | Non-secret actor identifier |
| `action` | string | Stable action name |
| `key_id` | string or null | Bound key identity |
| `code_id` | string or null | Bound handoff-code metadata identity |
| `result` | string | `success` or `failure` |
| `reason_code` | string or null | Stable result reason |
| `request_id` | string or null | Correlation identifier |
| `metadata` | object | Validated metadata-only details |

New contract-v1 actions use these stable names:

| Action family | Values |
| --- | --- |
| Authentication | `auth.login`, `auth.logout`, `auth.legacy-tty`, `auth.session.invalid`, `auth.session.expired`, `auth.session.revoked` |
| Agent lifecycle | `agents.register`, `agents.rotate`, `agents.revoke`, `agents.credential.verify` |
| Agent metadata | `agents.list`, `agents.show`, `agents.policy.show`, `agents.policy.set` |
| Handoff | `access.handoff.issue`, `access.handoff.list`, `access.handoff.inspect`, `access.handoff.redeem`, `access.handoff.revoke` |
| Direct consumption | `access.get`, `access.exec` |
| Audit maintenance | `audit.purge` |

Legacy operation and sync compatibility records retain their supplied action
name. Consumers must treat `action` as an opaque stable string and must not
infer authorization from a prefix. New `result` values written by contract-v1
paths are `success` and `failure`. Migrated legacy rows may retain their
original status string.

### Purge

```text
keyrotator audit purge --older-than-days 90 --yes --json
```

`purge` requires a human session and explicit `--yes`. The default and minimum
window is 90 days. Requests below the retention window fail with
`AUDIT_RETENTION_INVALID`.

Successful output is:

```json
{
  "ok": true,
  "deleted_count": 0,
  "older_than_days": 90,
  "cutoff": "2026-09-09T12:00:00+00:00",
  "retention_days": 90,
  "purge_event_id": "event-example"
}
```

The purge transaction deletes only events strictly older than the cutoff,
records one `audit.purge` event, and cannot delete that current event. Ordinary
updates and deletes remain rejected by SQLite triggers. The purge path removes
the no-delete trigger only inside its controlled transaction and restores it
before commit.

Audit command errors are:

| Error | Meaning |
| --- | --- |
| `AUDIT_LIMIT_INVALID` | Tail limit is outside 1 through 1000 |
| `AUDIT_RETENTION_INVALID` | Purge window is below the local retention policy |
| `AUDIT_CONFIRMATION_REQUIRED` | Purge confirmation flag is absent |
| `AUDIT_METADATA_INVALID` | A write contains prohibited or credential-like metadata |
| `AUDIT_METADATA_UNSAFE` | Stored legacy metadata fails the read-side contract |
| `AUDIT_COMMAND_FAILED` | An unclassified audit-layer failure occurred |

### Metadata-only rules

Audit writes pass one shared validator across authentication, scope, direct
access, handoff, exec, get, rotation compatibility, and sync compatibility
paths.

Fields that name content-bearing material are prohibited, including `secret`,
`value`, `credential`, `code`, `token`, `password`, provider API key fields,
handoff code fields, private-key fields, authorization headers, bearer values,
and cookies. The validator uses normalized names and nested-object traversal.

Identifiers such as `key_id`, `code_id`, `env_var`, `session_id`, and policy
`scope_value` are permitted. Operational fields such as `exit_code` and
`reason_code` are permitted when their values are metadata rather than
capability values.

String values that match known credential or handoff-code prefixes, private-key
markers, common provider credential forms, or a high-entropy opaque-token
heuristic are rejected. Validation errors identify only the metadata path and
error class. They do not echo the rejected field or value.

Read-side validation also applies. If a legacy row contains unsafe metadata,
`audit tail` fails closed with `AUDIT_METADATA_UNSAFE` rather than returning the
row.

### Local integrity boundary

The audit database is a local SQLite file. The no-update and no-delete triggers
guard normal application paths and accidental direct SQL operations. They do
not make the file tamper-evident or tamper-proof. The same operating-system
user can edit the file, schema, or triggers, replace the database, or bypass
SQLite entirely. Contract v1 makes no remote-attestation or non-repudiation
claim.

## Standard JSON Errors

Runtime and authorization failures for commands invoked with `--json` return
failures on stdout:

```json
{
  "ok": false,
  "error": "STABLE_ERROR_CODE",
  "message": "human-readable summary"
}
```

An error may include a `details` object containing metadata-only diagnostics.
It never includes a secret value, handoff code, Agent credential, human session
token, or matched secret-derived output.

Exit status is `0` for success, `1` for runtime or authorization failure, and
`2` for argument parsing failure. Argument parser diagnostics use stderr and
may include usage text. Consumers should branch on the stable error identifier
rather than the message text.

## Legacy Compatibility

The legacy `makucut-keys audit tail --json` command remains available during the
transition. It retains its legacy JSON array of operation records with `id`,
`action`, `status`, `started_at`, `finished_at`, and `metadata`. The new stable
envelope applies only to `keyrotator audit tail --json`.

Legacy operation writes still pass the shared metadata validator before they
are accepted. Contract v1 does not create a second plaintext or unvalidated
audit path.

The legacy grant path remains an implementation bridge while it is documented
by the installed CLI. It does not permit an Agent to submit or widen scope and
does not weaken the fixed-Agent model for commands that implement contract v1.
