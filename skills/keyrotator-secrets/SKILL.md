---
name: keyrotator-secrets
description: Use keyrotator fixed Agent credentials or single-key handoff codes for metadata inspection, secure exec, and exceptional direct retrieval without exposing plaintext keys.
---

# keyrotator secret access

Agents are the primary consumers of keyrotator. Use keyrotator as the only
access boundary for managed API keys.

The current `keyrotator` CLI implements Contract v1: fixed Agent credentials,
stored scope policy, single-key handoff codes, secure `exec`, direct `get`, and
metadata-only audit. Provider rotation refactoring, encrypted backup,
trusted-machine sync, and release work remain target capabilities. Run
`keyrotator --help` and the relevant subcommand help before using an interface.

## Non-negotiable rules

- Start with `keyrotator inventory --json` to inspect non-secret metadata.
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

## Authorization model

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

1. Run `keyrotator inventory --json` before selecting a key.
2. Use `keyrotator which --key <selector> --json` for one metadata mapping.
3. For a registered Agent, supply the fixed credential through
   `KEYROTATOR_AGENT_CREDENTIAL`, `--credential-stdin`, or `--credential-fd`.
   Select content with `--key`. Do not send a scope.
4. Prefer `exec` whenever a child command can consume the key without exposing
   it to Agent context.
5. Direct content retrieval is allowed when a tool genuinely needs the value in
   memory. Keep the value ephemeral and out of records and diagnostics.
6. Use a handoff code only when the recipient should not know the key metadata.
   The recipient supplies only the code.

`exec` receives a minimal child environment, injects only the selected key, and
suppresses output containing the key. Never pass key content as a command-line
argument.

## Rotate keys

Prefer automatic Provider rotation whenever the Provider exposes a suitable
official API or CLI.

The current build still uses Provider-specific rotation commands. The typed
adapter interface, rotation state machine, and rollback service are target
implementation work, so use the command help for the checked-out build.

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

## Current Contract v1 commands

Direct Agent access:

```bash
keyrotator inventory --json
keyrotator which --key <selector> --json
keyrotator exec --key <selector> -- <command>
keyrotator get --key <selector>
```

Supply the fixed Agent credential through `KEYROTATOR_AGENT_CREDENTIAL`,
`--credential-stdin`, or `--credential-fd`. Do not put a credential in argv or
persist it as plaintext in a repository, `.env` file, log, or prompt. Use the
Agent's protected credential store or a dedicated non-terminal file descriptor.

A human or an Agent policy allowed to issue `handoff_issue` creates a code and
writes it to a dedicated protected file descriptor:

```bash
keyrotator access issue --key <selector> --code-fd <fd>
```

The recipient supplies only that code through protected stdin:

```bash
keyrotator get --code-stdin
keyrotator exec --code-stdin -- <command>
```

Inspect or revoke code metadata by `code_id`:

```bash
keyrotator access list --json
keyrotator access inspect <code-id> --json
keyrotator access revoke <code-id> --json
```

Agent registration and policy changes require a human session. `audit tail`
and `audit purge` use the Contract v1 human-authenticated audit surface.

## Legacy compatibility

The `makucut-keys` grant/exec commands remain available for older integrations:

```bash
makucut-keys grant --agent <agent> --profile <profile> \
  --providers <provider> --ttl 2h
makucut-keys exec --grant-id <grant-id> --provider <provider> -- <command>
makucut-keys revoke --grant-id <grant-id>
```

Use this bridge only when the consuming integration has not moved to the
Contract v1 commands. It does not replace the fixed Agent credential model.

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
