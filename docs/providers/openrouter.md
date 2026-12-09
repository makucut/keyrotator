# OpenRouter Provider Rotation

Status: release-candidate implementation in keyrotator `0.3.0`

The first real Provider adapter uses the official
[OpenRouter Management API](https://openrouter.ai/docs/guides/overview/auth/management-api-keys).
It creates one replacement key, verifies that the replacement is a usable
OpenRouter API key, stores it in the local Keychain, advances the local active
version, and deletes the previous Provider key after the local commit.

## Credential Input

The adapter reads the OpenRouter Management API key from:

```text
KEYROTATOR_OPENROUTER_MANAGEMENT_KEY
```

The management key is read only inside the keyrotator process and is used as an
HTTP Authorization header. It is not accepted in argv, persisted in SQLite,
written to audit metadata, or included in command output. keyrotator does not
read `.env.*` files.

The management key determines the account and workspace scope. Use a key with
the narrowest scope and shortest expiration that can create and delete the
target API keys.

## Rotation Sequence

1. Read the active Provider resource hash from `rotation_versions`.
2. Read non-secret policy metadata for the active OpenRouter key.
3. Create a replacement in the same workspace with the existing key limit,
   limit reset, and BYOK limit behavior.
4. Call `GET /api/v1/key` with the replacement key to prove that it is usable
   and is not itself a management key.
5. Write the replacement value to the next versioned Keychain item.
6. Commit the new local active version and idempotency result.
7. Delete the previous Provider key and record cleanup metadata.

If creation, verification, or secure storage fails, the local active version
does not change and any newly created Provider resource is deleted on a
best-effort basis. If Provider cleanup fails after the local commit, rotation
returns `cleanup_state: pending` while retaining the previous resource metadata
for follow-up.

If the active key metadata cannot be read from OpenRouter, creation fails closed
before a replacement key is made. This prevents silently dropping an existing
workspace or spend-control policy.

## Covered Policy

The adapter copies these fields from the previous key when OpenRouter returns
them:

- `workspace_id`
- `limit`
- `limit_reset`
- `include_byok_in_limit`

## Current Limits

- Only OpenRouter is implemented as a real Provider adapter.
- Default tests use a fake HTTP transport and never call OpenRouter.
- A live account check requires explicit human authorization.
- Key-specific guardrail assignments and external-user attribution are not
  copied. Account or workspace guardrails that apply by scope continue to apply.
- Cleanup failure is metadata-only and does not expose either key value.
- The adapter does not read or print the existing Provider key value.

## Commands

```sh
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <agent-credential-fd> \
  --json

keyrotator rotate apply \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --plan-digest <plan-digest> \
  --idempotency-fd <idempotency-fd> \
  --credential-fd <agent-credential-fd> \
  --json
```

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest tests.test_openrouter_provider -v
```

Real Provider calls, publication, tagging, deployment, and global installation
remain blocked until separately authorized.
