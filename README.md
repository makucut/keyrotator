# keyrotator

[![Website](https://img.shields.io/badge/website-makucut.com-blue)](https://makucut.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-macOS-lightgrey.svg)](https://github.com/makucut/keyrotator)
[![README in Chinese](https://img.shields.io/badge/README-%E4%B8%AD%E6%96%87-blue)](README-cn.md)

Install the agent skill:

```bash
npx skills add makucut/keyrotator
```

keyrotator is local key-management infrastructure for API keys that incur
usage costs. It provides fixed Agent credentials, policy-scoped metadata
inventory, exact key selectors, single-key handoff codes, protected direct
`get`, output-safe `exec`, and metadata-only audit.

The wheel no longer contains Makucut deployment logic. The independent
`makucut-keys` package owns that deployment-time workflow.

## Current Status

The `0.2.0` release implements Contract v1 core access: metadata-only
inventory, local human authentication, fixed Agent credentials and stored
scopes, exact key selectors, single-key handoff codes, secure `exec`, direct
`get`, and metadata-only audit.

Provider migrations and rotation state-machine work remain separate. The old
Makucut command surface is a migration shim, not a compatibility runtime.

## Command Ownership

The independent `makucut-keys` Python package owns the `makucut-keys` command.
For local development:

```bash
uvx --from /path/to/makucut-keys makucut-keys --version
```

Public PyPI publication remains deferred until real integration and security
review are complete. The keyrotator wheel installs only `keyrotator`; it does
not install a competing `makucut-keys` console script.

### Local keyrotator command

```bash
./bin/keyrotator --version
```

Build and install when a persistent user-level command is needed:

```bash
uv build --wheel
uv tool install dist/keyrotator-0.2.0-py3-none-any.whl
keyrotator --version
```

For temporary execution:

```bash
uvx --from . keyrotator --version
```

## Agent Access

Install the no-secret skill into an agent with the repository's skill installer
or `npx skills add makucut/keyrotator`. The packaged skill describes Contract v1
commands only.

A human registers a fixed Agent credential and scope:

```bash
keyrotator agents register opencode \
  --scope-type provider --scope-value openrouter \
  --allowed-actions inventory,get,exec,handoff_issue \
  --credential-fd <credential-fd>
```

The Agent discovers only authorized metadata and executes without seeing the
key value:

```bash
keyrotator inventory --json --credential-fd <credential-fd>
keyrotator exec --key <key-selector> --credential-fd <credential-fd> -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'
```

A human or authorized Agent can issue a reusable code for exactly one key:

```bash
keyrotator access issue --key <key-selector> --code-fd <code-fd>
```

The recipient supplies only that code through protected stdin:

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

Human authentication is required for Agent registration, policy changes,
migration apply/rollback, and the audit surface. Agents can run only actions
and keys allowed by their stored policy.

## Generic CLI

```bash
keyrotator access --help
keyrotator agents --help
keyrotator audit --help
keyrotator auth --help
keyrotator inventory --help
keyrotator migrate --help
keyrotator get --help
keyrotator exec --help
```

Unknown Makucut deployment commands return `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED`
with exit status `69` and point to the independent package. They do not read
Keychain, `.env`, provider APIs, or SSH targets.

## Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
```

The current suite contains 137 tests.

## Project Structure

```
src/keyrotator/          Generic CLI, access, policy, state, and audit SDK
src/makucut_keys/        Source-only migration shim; excluded from the wheel
skills/                  Agent no-secret skill source
config/                  Bootstrap examples
docs/                    Architecture, operations, product contract, and status
scripts/                 Bootstrap and utility scripts
tests/                   Standard-library unittest tests
```

## Security Rules

- Never transmit secrets in chat, issues, PRs, logs, or Git.
- Never call real provider APIs in tests.
- Agent credentials, session tokens, handoff codes, and key values stay out of
  argv, logs, repositories, and command output.
- `exec` builds a minimal child environment and scans output for the supplied
  value plus exact, base64, hex, and URL-encoded forms.
- Direct `get` requires explicit policy and is reserved for consumers that need
  the value in memory.
- Contract v1 `exec --key` requires a valid Agent credential and matching
  policy or a supported human session.
- `exec --code-stdin` accepts one code bound to exactly one key.

## Migration Boundary

keyrotator keeps generic key access, credential policy, handoff, audit, and
database migration. It does not own Makucut manifests, target registries,
secret sinks, plan/apply orchestration, provider deployment, dashboard
automation, `.env` sync, or SSH cross-machine key sync.

Use the independent `makucut-keys` package for those deployment-time
capabilities. Its migration documentation describes non-secret registry,
profile, and grant mapping.

## Prior Art

| Project | What it does | What keyrotator adds |
|---|---|---|
| [akm](https://github.com/paperfoot/api-key-manager) | Injects Keychain secrets into child processes for AI agents | Fixed Agent policy, single-key handoff codes, audit trail, output-safe execution |
| [secret-keychain](https://github.com/c0x12c/secret-keychain) | Small keychain wrapper with rotation helpers | Stable metadata inventory, fixed credentials, protected handoff codes |
| [kc](https://github.com/v-gutierrez/kc) | TUI for Keychain with rotation tracking | Agent access boundary (`exec`/`get`), output leak detection |
| [sekret](https://github.com/eazyhozy/sekret) | Loads OS keyring secrets as environment variables | Minimal-env isolation and fixed Agent policy |

## Limitations

- macOS is required for Keychain and local human authentication.
- Provider automatic rotation and trusted-machine sync are separate product
  work.
- Local-machine compromise is out of scope for strong isolation.

## License

MIT
