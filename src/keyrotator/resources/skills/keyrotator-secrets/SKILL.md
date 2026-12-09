---
name: keyrotator-secrets
description: Use keyrotator fixed Agent credentials or single-key handoff codes for metadata inspection, secure exec, and exceptional direct retrieval without exposing plaintext keys.
---

# keyrotator secret access

Agents are the primary consumers of keyrotator. Use keyrotator as the only
access boundary for managed keys.

The current CLI implements Contract v1 and the additive
`generic-integration.v1` profile: fixed Agent credentials, stored policy
scopes, single-key handoff codes, protected `get`/`exec`, metadata-only audit,
and OpenRouter Provider rotation in the `0.4.0` source candidate.

## Runtime

Use one of these launchers:

- Local checkout: `uvx --from . keyrotator ...`
- Pinned release: `uvx --from 'keyrotator==0.3.0' keyrotator ...`
- Installed tool: `keyrotator ...`
- Combined consumer: `uvx --from /path/to/makucut-keys --with /path/to/keyrotator makucut-keys ...`

Do not use a floating `latest` package in release or Agent instructions. Do not
import keyrotator source, load it through `PYTHONPATH`, or read its database,
state, Keychain, or source checkout directly.

Run the relevant `--help` before using an unfamiliar command.

## Non-negotiable Rules

- Start with metadata-only inventory before selecting a key.
- Never read `.env.*`, provider key files, Keychain values, keyrotator storage,
  or production credential stores directly.
- Never use `security find-generic-password -w`, `cat`, `grep`, `awk`, `sed`,
  `tee`, base64, or similar commands to extract protected values.
- Never persist or print plaintext keys, Agent credentials, session tokens, or
  handoff codes in repositories, logs, prompts, screenshots, argv, shell
  history, commits, task records, or output.
- Supply the OpenRouter management key through the local operator page
  (Keychain) or protected environment injection. Never put it in argv or write
  it into a shell script.
- Use protected stdin or a dedicated FD for credentials and handoff codes.
- A selector identifies a key; it does not authenticate or authorize the
  caller.
- Stop immediately if output appears to contain a key or another credential.

## Authorization

### Fixed Agent Credential

A human registers each Agent with one credential and a stored long-lived scope.
The scope may cover a personal key set, a Provider family, a project, all
managed keys, or, in the `0.4.0` source candidate, a named page-created key
group. Group membership changes take effect on the next request.

The preferred page flow issues a short-lived one-time receive code instead of
showing the fixed credential. The Agent redeems it with protected stdin and a
dedicated output descriptor:

```bash
keyrotator agents redeem \
  --receive-code-stdin \
  --credential-fd <credential-fd>
```

The receive code is sensitive until redeemed or expired. Never put it in argv,
chat, logs, repositories, or task records.

Normal requests submit only the credential and selector. An Agent must never
submit, choose, override, or widen its scope. Scope changes require human
authorization and audit.

### Single-Key Handoff Code

A handoff code is a temporary bearer capability bound to exactly one key.

- The code does not encode a key name, Provider, profile, project, or scope.
- The recipient supplies only the code.
- The default TTL is eight hours.
- The code remains reusable until expiry or revocation.
- The code cannot select another key.
- Revoking a code does not rotate the key.

Treat the code as sensitive until it expires or is revoked.

## Inventory And Selectors

```bash
keyrotator inventory --json
keyrotator which --key <selector> --json
```

For a registered Agent, supply the credential through protected input:

```bash
keyrotator inventory --json --credential-fd <credential-fd>
keyrotator which --key <selector> --json --credential-fd <credential-fd>
```

Supported credential inputs are documented by the installed command:
`KEYROTATOR_AGENT_CREDENTIAL`, `--credential-stdin`, or `--credential-fd`.
Never put a credential in argv.

## Consume A Key

Prefer `exec` whenever a child process can consume the selected value:

```bash
keyrotator exec \
  --key <selector> \
  --credential-fd <credential-fd> \
  -- <command-that-consumes-the-injected-environment>
```

`exec` uses a minimal child environment, injects only the selected key, and
suppresses output containing supported encodings of the value.

Direct retrieval is exceptional:

```bash
keyrotator get \
  --key <selector> \
  --credential-fd <credential-fd>
```

Keep a direct result in memory. Do not write it to a repository, file, log,
prompt, screenshot, or command argument.

## Handoff

A human or an Agent policy allowed to issue `handoff_issue` creates a code and
writes it to a dedicated protected FD:

```bash
keyrotator access issue --key <selector> --code-fd <code-fd>
```

The recipient supplies only the code through protected stdin:

```bash
keyrotator get --code-stdin
keyrotator exec --code-stdin -- <command>
```

Inspect or revoke code metadata:

```bash
keyrotator access list --json
keyrotator access inspect <code-id> --json
keyrotator access revoke <code-id> --json
```

## Contract And Rotation

Discover the additive profile:

```bash
keyrotator contract describe \
  --profile generic-integration.v1 \
  --json
```

Create a metadata-only rotation plan:

```bash
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <credential-fd> \
  --json
```

Apply requires the exact plan digest and protected idempotency input:

```bash
keyrotator rotate apply \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <credential-fd> \
  --plan-digest <plan-digest> \
  --idempotency-fd <idempotency-fd> \
  --json
```

The `openrouter` backend verifies the replacement, stores it in Keychain,
commits the new local active version, and deletes the previous Provider key.
`generic-fixture` remains a network-free test backend.

## Audit And Administration

Agent registration, policy changes, migration apply/rollback, and the audit
surface require the documented human authorization channel.

Never place key content, Agent credentials, handoff codes, or session tokens in
audit metadata or task evidence.

## Removed Legacy Surface

The source-only Makucut migration shim is removed. The old per-profile
`grant`, `revoke`, and grant-style `exec` workflows are not keyrotator
commands. If a command returns `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED`, use
Contract v1 commands above or the independent `makucut-keys` installed
package.

## Local Trust Boundary

keyrotator limits accidental plaintext persistence and Agent policy scope. A
compromised local machine, operating-system account, administrator session, or
Keychain can access material available to that account. Strong isolation from
local-machine compromise is outside the threat model.
