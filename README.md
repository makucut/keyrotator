# keyrotator

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-macOS-lightgrey.svg)](https://github.com/makucut/keyrotator)
[![README in Chinese](https://img.shields.io/badge/README-%E4%B8%AD%E6%96%87-blue)](README-cn.md)

keyrotator is local key lifecycle and no-secret access infrastructure. It gives
registered Agents a fixed credential and stored policy scope, resolves exact
key selectors, issues single-key handoff codes, and provides protected `get`,
output-safe `exec`, metadata-only audit, and provider-agnostic rotation
planning.

The installed product owns the `keyrotator` command only. Makucut deployment
manifests, target registries, secret sinks, and deployment orchestration belong
to the independent `makucut-keys` package.

## Current Status

Version `0.5.0` implements:

- metadata-only `inventory` and `which`
- local human authentication for privileged operations
- fixed Agent credentials with server-side policy scopes
- single-key handoff codes with protected delivery inputs
- protected direct `get` and output-safe `exec`
- metadata-only `audit`
- SQLite schema migrations, including generic rotation plan state
- `contract describe --profile generic-integration.v1 --json`
- provider-agnostic `rotate plan` and `rotate apply`
- explicit rotation adapter instances with per-adapter Keychain credentials
- an OpenRouter Provider preset and explicit Key-to-adapter validation
- post-commit cleanup of the previous OpenRouter key
- a Chinese loopback-only operator page for key intake, due dates, standby
  values, rotation adapter binding, OpenRouter rotation, and described handoff
  codes

Version `0.5.0` adds authenticated CLI key import and tag-triggered release
automation. It retains the `0.4.0` operator capabilities: a stable local
address, write-only OpenRouter management-key setup, named cross-Provider key
groups, on-demand Agent authorization handoff, and key metadata editing.
OpenRouter rotation remains an explicit on-demand action; there is no
background scheduler.

`0.5.0` is published on GitHub and PyPI. OpenRouter is the first real Provider
adapter and has passed a zero-cost live rotation check. Additional Providers
remain separate.

Current `main` after `v0.5.0` adds adapter catalog, adapter instance, and Key
binding tables. A Key enters automatic rotation only when the user selects a
matching adapter and the Key passes a zero-fee verification. Keys without an
explicit adapter binding remain usable in manual mode.

The operator process can scan due Keys with
`keyrotator operator serve --auto-rotate`. A failed automatic rotation preserves
the current Key, changes the binding to manual mode, and leaves a reminder.
Manual Keys are never deleted or revoked by the scheduler.

See [CHANGELOG.md](CHANGELOG.md) for the semantic-version policy and release
history.

## Install And Run

The repository has no environment bootstrap script. Use `uvx` for temporary
execution or `uv tool install` when a persistent command is needed.

From a checkout:

```bash
uvx --from . keyrotator --version
uvx --from . keyrotator --help
```

From a released package, pin the exact version:

```bash
uvx --from 'keyrotator==0.5.0' keyrotator --version
```

The reviewed GitHub source release is also available:

```bash
uvx --from 'git+https://github.com/makucut/keyrotator@v0.5.0' \
  keyrotator --version
```

For frequent use:

```bash
uv tool install 'keyrotator==0.5.0'
keyrotator --version
```

Local development can also use:

```bash
./bin/keyrotator --version
```

## Human Operator Page

The human-facing page opens with one command:

```bash
uvx --from 'keyrotator==0.5.0' keyrotator operator serve --open
```

The stable local address is `http://127.0.0.1:8766/`. After Touch ID or Mac
password confirmation, a Provider preset and management credential can create
an adapter instance. The credential is stored only in macOS Keychain and is not
shown again. Key add/edit flows then select that adapter explicitly.

The previous `0.3.0` package started on port `8765` and required the
management key through environment injection. See the
[Chinese operator quickstart](docs/operator-quickstart-cn.md) for key intake,
OpenRouter rotation, standby activation, due-date handling, and described
handoff codes.

Version `0.5.0` provides a write-only CLI import path. It performs local human
authentication before reading the key value from hidden input or stdin:

```bash
uvx --from 'keyrotator==0.5.0' keyrotator keys import \
  --provider openrouter \
  --name openrouter-production \
  --key-stdin \
  --env-var OPENROUTER_API_KEY
```

The key value is never accepted as an argv option and the command returns
metadata only. CLI import creates a manual-mode Key. Use the operator page edit
flow to select and validate a rotation adapter later.

Current main also supports authenticated local deletion:

```bash
keyrotator keys delete \
  --key openrouter-production \
  --confirm-delete
```

Deletion removes the local record, rotation state, bindings, handoff records,
and known Keychain versions. It does not revoke or delete the Provider-side key.

Build local artifacts:

```bash
uv build --out-dir dist --no-create-gitignore
```

## Combined Consumer Invocation

The independent `makucut-keys` adapter executes an installed `keyrotator`
command. Run both commands in one temporary `uvx` environment:

```bash
uvx --from /path/to/makucut-keys \
  --with /path/to/keyrotator \
  makucut-keys doctor --json
```

After both packages are released, pin both versions:

```bash
uvx --from 'makucut-keys==0.1.0' \
  --with 'keyrotator==0.5.0' \
  makucut-keys doctor --json
```

The `keyrotator-cli` check must report `ok`. Running `makucut-keys` alone is
not sufficient because its adapter does not install or import keyrotator.

## Agent Access

Install the no-secret skill from this repository or copy the packaged Skill
resource. The Skill is an instruction boundary; it invokes the same CLI
through `uvx` or an installed `keyrotator` command.

A human registers an Agent and assigns its long-lived scope:

```bash
keyrotator agents register opencode \
  --scope-type provider --scope-value openrouter \
  --allowed-actions inventory,get,exec,handoff_issue \
  --credential-fd <credential-fd>
```

The Agent uses its fixed credential through protected stdin, a dedicated file
descriptor, or the documented environment channel:

```bash
keyrotator inventory --json --credential-fd <credential-fd>
keyrotator which --key <key-selector> --json --credential-fd <credential-fd>
keyrotator exec --key <key-selector> --credential-fd <credential-fd> -- \
  <command-that-consumes-the-injected-environment>
```

Prefer `exec` when a child process can consume the value. Direct `get` is for
consumers that genuinely need the value in memory.

The operator page can instead create a named group,
select keys across Providers, and grant that whole group to one pending Agent.
The page shows a one-time receive code; the Agent redeems it with
`agents redeem` and receives its fixed credential through a dedicated file
descriptor. The Agent still submits only its fixed credential and exact
selectors. Group membership updates apply to the next request; deleting a group
also revokes policies that point at it.

## Single-Key Handoff

A human or an Agent authorized for `handoff_issue` can create a code bound to
exactly one key:

```bash
keyrotator access issue --key <key-selector> --code-fd <code-fd>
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

Use a protected launcher or environment injection already configured with
`KEYROTATOR_OPENROUTER_MANAGEMENT_KEY`.

```bash
keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key openrouter/production \
  --backend openrouter \
  --credential-fd <credential-fd> \
  --json
```

Apply requires the exact plan digest and a protected idempotency input:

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

The management key is read only from
`KEYROTATOR_OPENROUTER_MANAGEMENT_KEY`. It must not appear in argv, logs, Git,
task records, or command output. The adapter verifies the replacement key,
stores it in Keychain, commits the new active version, then deletes the previous
Provider key. See
[docs/providers/openrouter.md](docs/providers/openrouter.md).

`generic-fixture` remains available for contract tests. It performs no network
request and is not a production Provider backend.

The frozen Contract v1 remains in
[docs/product/keyrotator-contract-v1.md](docs/product/keyrotator-contract-v1.md).
The additive profile is in
[docs/product/keyrotator-contract-generic-integration-profile-v1.md](docs/product/keyrotator-contract-generic-integration-profile-v1.md).

## Security Rules

- Never place key values, Agent credentials, handoff codes, session tokens, or
  private keys in argv, chat, Git, logs, task records, fixtures, tests, or
  command output.
- Supply adapter management credentials through the local operator page or a
  documented protected channel. Never append them to a command or write them
  into a file.
- Environment variable bindings are optional projections used by `exec`.
  The same name can be stored on multiple Keys; one `exec` request cannot
  inject two different secrets into the same name.
- Never read `.env.*`, Keychain values, provider consoles, or production
  credential stores as part of ordinary development.
- Use synthetic fixtures and fake transports in tests.
- Treat a handoff code as a bearer capability for exactly one key until it
  expires or is revoked.
- Local-machine compromise is outside the strong-isolation threat model.

## Project Boundaries

keyrotator owns generic local key metadata, fixed Agent policy, selectors,
handoff codes, protected content access, audit, rotation plan state, and the
installed CLI/JSON contract.

It does not own Makucut manifests, target registries, secret sinks, deployment
policy, Local Worker behavior, or Makucut console automation. The wheel does
not install a `makucut-keys` console entry and does not import
`makucut_keys`.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
uv build --out-dir dist --no-create-gitignore
```

The current main baseline is 222 tests. See
[docs/status/known-issues.md](docs/status/known-issues.md) for remaining work
and [docs/status/roadmap.md](docs/status/roadmap.md) for sequencing.

## License

MIT
