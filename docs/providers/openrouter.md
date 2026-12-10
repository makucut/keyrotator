# OpenRouter Provider Rotation

Status: live-verified and shipped through keyrotator `0.5.0`

The first real Provider adapter uses the official
[OpenRouter Management API](https://openrouter.ai/docs/guides/overview/auth/management-api-keys).
It creates one replacement key, verifies that the replacement is a usable
OpenRouter API key, stores it in the local Keychain, advances the local active
version, and deletes the previous Provider key after the local commit.

Current `main` after `v0.5.0` adds explicit adapter instances. The operator page
creates an OpenRouter adapter from a management credential, then requires the
user to select it while adding or editing a Key. Each adapter instance has its
own Keychain service. Keys without a binding remain in manual mode.

## Credential Input

Page-driven rotation reads the selected adapter instance's Management API
credential from a protected Keychain item. CLI-driven rotation uses the
protected environment fallback:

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
- Repeating a live account check requires explicit human authorization.
- Key-specific guardrail assignments and external-user attribution are not
  copied. Account or workspace guardrails that apply by scope continue to apply.
- Cleanup failure is metadata-only and does not expose either key value.
- The adapter does not read or print the existing Provider key value.

## Live Verification

On 2026-12-09, one explicitly authorized zero-cost live check completed against
the locally configured OpenRouter account and workspace.

- A temporary old key with a `0` spend limit was created through the Management
  API.
- keyrotator created and verified a replacement, stored it in a temporary
  Keychain service, advanced a temporary local active version, and deleted the
  old Provider key.
- The replacement was verified with `GET /api/v1/key`, including a real
  workspace identifier and `is_management_key: false`.
- The replacement and temporary Keychain entry were then deleted. The account
  key count returned to its original value.
- No completion, embedding, image, audio, video, credits, or other billable
  inference endpoint was called.

The live check found and fixed three differences that synthetic tests had not
covered: OpenRouter returns `201` on key creation, the plaintext replacement is
returned in the top-level `key` field, and real Provider resource hashes must be
represented by fingerprints in plan and audit metadata.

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

Additional real Provider calls, publication, tagging, deployment, and global
installation remain blocked until separately authorized.
