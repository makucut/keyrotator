---
name: keyrotator-secrets
description: Use keyrotator fixed Agent credentials or single-key handoff codes for metadata inspection, secure exec, and exceptional direct retrieval without exposing plaintext keys.
---

# keyrotator secret access

Agents are the primary consumers of keyrotator. Use keyrotator as the only
access boundary for managed API keys.

The checked-out CLI may still implement temporary scoped grants while the fixed
Agent credential and single-key handoff-code model is being built. Read the
Current and Target sections separately. Run `makucut-keys --help` and the
relevant subcommand help before using an interface, and never treat a target
command as available until the current checkout documents it.

## Non-negotiable rules

- Start with `makucut-keys inventory --json` to inspect non-secret metadata.
  Inventory must not expose key content.
- Never read `.env.*`, provider key files, Keychain values, or keyrotator
  storage directly.
- Never use `security find-generic-password -w`, `cat`, `grep`, `awk`, `sed`,
  `tee`, base64, or similar commands to extract a key from protected storage.
- Never persist or print plaintext keys or access codes in repositories,
  `.env` files, build or deployment artifacts, logs, prompts, screenshots,
  command arguments, shell history, commits, chat, or task records.
- Pass key content only through keyrotator `exec`, an authenticated in-memory
  pipe, or a direct retrieval response to the consuming tool.
- Never ask a human to paste a key value or handoff code into agent chat.
- A key name is a selector. It does not authenticate an Agent or grant access.
- Stop immediately if output or a record appears to contain key content, a
  handoff code, or another credential.

## Target authorization model

### Fixed Agent credential

A human administrator enrolls each Agent with one fixed credential and assigns
its long-lived scope. keyrotator stores that scope as server-side policy.

The assigned scope may cover:

- a personal key set;
- a model or Provider family;
- a project; or
- all managed keys.

Normal requests submit only the Agent credential and the key selector. The
Agent must never submit, choose, override, claim, or widen its own scope. A
request that includes an Agent scope field must fail closed. Only an authorized
human or administrator may change scope, and every change must be audited.

Direct access is allowed only when the fixed credential is valid and the stored
scope permits the exact key and operation. Use the key name or another
documented metadata selector to identify that key after authentication.

The fixed Agent credential is reusable across requests. It does not require a
human grant for every interaction.

### Single-key handoff code

A handoff code is a separate, temporary capability for one concrete key. It is
for a recipient that should not need the key name, Provider, or profile.

The code's encoded value has no key, Provider, profile, domain, or project
scope. keyrotator binds the code record to exactly one key identity when it is
issued.

- An authenticated human or an Agent authorized for that exact key may issue
  the code.
- The recipient supplies only the code and receives that bound key's current
  active value.
- The recipient does not provide or learn the key name, Provider, or profile.
- The recipient does not need a second enrollment.
- The default TTL is eight hours.
- The code remains reusable until it expires or is revoked.
- Expiry and revocation are supported. Expired access returns an explicit
  expired-code error rather than a generic missing-key response.
- The code cannot access a different key, even when both keys belong to the
  same Provider, profile, project, or Agent scope.

A transferred handoff code is a high-entropy local bearer capability. Anyone
who obtains it can read or execute with the bound key until expiry or
revocation. The one-key binding limits onward access but does not protect that
key after the code is exposed.

Deliver codes only through a secure local channel. Do not print, commit, paste,
screenshot, log, place in a task record, or put a code in command arguments.
Revoking a code does not rotate the bound key.

## Consume a key

1. Run `makucut-keys inventory --json` before selecting a key.
2. Use `which` when you need one Provider/profile mapping.
3. For a registered Agent, send the fixed credential and the exact metadata
   selector through the documented interface. Do not send a scope.
4. Prefer `exec` whenever a child command can consume the key without exposing
   it to Agent context.
5. Direct content retrieval is allowed when a tool genuinely needs the value in
   memory. Keep the value ephemeral and out of records and diagnostics.
6. Use a handoff code only when the recipient should not know the key metadata.
   The recipient supplies only the code.

`exec` should receive a minimal child environment, inject only the selected key,
and prevent the key from appearing in ordinary output. Never pass key content
as a command-line argument.

The Target CLI must document the exact flags for direct and handoff access.
Until then, describe the intended behavior without inventing or running those
commands.

## Rotate keys

Prefer automatic Provider rotation whenever the Provider exposes a suitable
official API or CLI.

Automatic rotation must:

1. create the replacement;
2. store it in encrypted-at-rest keyrotator storage;
3. verify that the replacement works;
4. activate the replacement in the consuming path;
5. retain the previous key for a bounded rollback window; and
6. retire the previous key only after the replacement is verified.

A failed rotation must leave the last verified key usable and report a
metadata-only failure.

Human creation in the Provider console is a fallback only when the Provider
cannot create and retire replacement keys programmatically. Submit a manual
replacement through an authenticated keyrotator intake channel or secure
`exec` boundary. Never include the value in chat, a file, a command argument,
or a shell history.

If a key may have been exposed, stop the current operation, report the
non-secret location or event, revoke any exposed temporary capability, and
start the appropriate rotation workflow.

## Current build compatibility

The current checkout exposes `inventory`, `which`, `grant`, `revoke`, `exec`,
and metadata-only `audit tail`. It does not yet expose the Target fixed-Agent or
handoff-code commands. Do not emulate them with direct storage reads.

Use the current scoped-grant bridge only when the checked-out CLI does not
document a usable fixed-Agent or handoff-code path:

- A human, not the Agent, creates the temporary grant.
- Scope the grant to the smallest profile and Provider set.
- The grant is current-build behavior, not the target product model.
- Do not require a new grant for metadata-only inspection or for a request
  already authorized by a documented fixed credential.

Current-build grant example:

```bash
makucut-keys grant --agent opencode --profile intl \
  --providers openrouter --ttl 2h
```

Current-build execution example:

```bash
makucut-keys exec --grant-id <grant-id> --profile intl \
  --provider openrouter -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'
```

Revoke the temporary grant when the work no longer needs it:

```bash
makucut-keys revoke --grant-id <grant-id>
```

In the current build, `grant`, `revoke`, `sync`, `backup`, and rotation
operations require an interactive human or operator. Agents may run
`inventory`, `which`, `exec` with an existing grant, and `audit tail`. Follow
the current `--help` output whenever it is stricter or newer.

## Production secrets

Cloud Run production secrets belong to GCP Secret Manager. Do not read or
export production service secrets from a local machine. This skill covers
managed local API keys only.

## Offline local trust boundary

keyrotator protects against accidental plaintext persistence and limits each
Agent through its credential policy. A compromised local machine, operating
system account, administrator session, or Keychain can access material
available to that account. Strong isolation from local-machine compromise is
outside the threat model, and extra human approval ceremonies do not remove
that risk.
