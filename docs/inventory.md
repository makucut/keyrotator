# Metadata Inventory

This document describes the resources and state owned by keyrotator. It does
not enumerate secret values or consumer deployment targets.

## Product Surfaces

| Surface | Owner | Notes |
| --- | --- | --- |
| `keyrotator` console entry | keyrotator | Installed from the wheel |
| JSON contract envelopes | keyrotator | Contract v1 and additive profile |
| SQLite schema and migrations | keyrotator | Local metadata and access state |
| Agent credential records | keyrotator | Salt and verifier metadata only |
| Handoff code records | keyrotator | Hash and one-key binding metadata |
| Handoff descriptions | keyrotator | Optional non-secret recipient guidance, separate from code hashes |
| Audit events | keyrotator | Metadata-only, append-only |
| Rotation plan/apply records | keyrotator | Synthetic test backend plus OpenRouter adapter in the 0.3.0 source candidate |
| `makucut-keys` console entry | makucut-keys | Independent package |
| Makucut manifests and sinks | makucut-keys | Never imported by keyrotator |

## Installed Resources

The package includes:

- `keyrotator/resources/schema.json`
- `keyrotator/resources/skills/keyrotator-secrets/SKILL.md`
- `keyrotator/resources/operator/index.html`

Generated `__pycache__`, `.pyc`, build directories, local state, logs, and
local configuration are not product resources and must not be shipped.

## Runtime State

- Configuration is metadata-only and lives under the configured config
  directory.
- SQLite state contains key metadata, selectors, policy, access events, and
  rotation state. It must have private permissions.
- Secret content is read through the Keychain-backed access boundary, not from
  inventory responses or the database.
- Audit output is metadata-only and must never echo a key, credential, handoff
  code, or session token.

## Metadata Inspection

Use only the installed CLI:

```bash
keyrotator inventory --json
keyrotator which --key <selector> --json
keyrotator contract describe --profile generic-integration.v1 --json
```

Supply Agent credentials through protected channels. Do not inspect the
database, Keychain, source checkout, or consumer state directly.

## Artifact Ownership

The keyrotator wheel and sdist must not contain:

- `src/makucut_keys/`
- a `makucut-keys` console script
- Makucut manifests, target registries, sinks, or deployment policy
- generated Python caches
- real secrets or credentials
