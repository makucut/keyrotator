# keyrotator

[![Website](https://img.shields.io/badge/website-makucut.com-blue)](https://makucut.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/makucut/keyrotator)
[![README in Chinese](https://img.shields.io/badge/README-%E4%B8%AD%E6%96%87-blue)](README-cn.md)

Install the agent skill:

```bash
npx skills add makucut/keyrotator
```

Local API key rotation, backup, and no-secret agent access for macOS.

keyrotator manages API keys that incur usage costs: it tracks rotation age, backs up keys to macOS Keychain, provides a local dashboard for visibility, and lets AI agents use keys without ever seeing the plaintext value.

It is a reference implementation. The design pattern - Keychain as storage, CLI
as the sole access boundary, fixed Agent policy, secure `exec`, and audit -
applies to any macOS developer managing model API keys across projects.

## Current Status

The current `0.1.0` development build implements Contract v1 core access:
metadata-only inventory, local human authentication, fixed Agent credentials
and scopes, exact key selectors, single-key handoff codes, secure `exec`,
direct `get`, and metadata-only audit. The legacy grant path remains a
compatibility bridge. KR-100 also defines the provider adapter contract.

Provider migrations and the rotation state machine, encrypted backup and
trusted-machine sync upgrades, Dashboard service separation, and release
hardening remain target work.

## Command Ownership

The independent `makucut-keys` Python package owns the target command. During
local development it runs from its checkout:

```bash
uvx --from /Users/jacobcy/makucut-keys makucut-keys --version
```

Public PyPI publication remains deferred until the package has real manifest,
planning, and secure apply functionality.

The keyrotator wheel installs only the `keyrotator` console script. Its legacy
deployment commands remain reachable during migration through
`keyrotator <subcommand>`. The source checkout also keeps
`./bin/makucut-keys` as a legacy compatibility entry.

### Local keyrotator command

The source checkout provides the independent command directly:

```bash
./bin/keyrotator --version
```

Build and install the wheel when a persistent user-level command is needed:

```bash
uv build --wheel
uv tool install dist/keyrotator-0.1.0-py3-none-any.whl
keyrotator --version
```

For temporary execution, `uvx` also works from the checkout:

```bash
uvx --from . keyrotator --version
```

## What Makes keyrotator Different

Five capabilities that no single existing project combines:

**1. Registry-driven rotation lifecycle**
Every key has a rotation date, due date, and age tracked in a local registry. The dashboard shows overdue/expiring/days-left at a glance. No other tool ties rotation metadata to actual Keychain entries.

**2. Agent no-secret access boundary**
Each registered Agent has one fixed credential and a stored scope that limits
which keys and actions it can use. Requests carry only the credential and an
exact key selector; submitted scope fields fail closed. The key is read from
Keychain and injected only into the child process environment. Secure `exec`
keeps the value out of Agent context, while direct `get` is reserved for tools
that need the value in memory. A human or permitted Agent can issue a reusable
single-key handoff code for recipients that are not registered.

**3. Minimal environment isolation**
`exec` builds a clean environment for the child process: only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `SHELL`, `TERM`, plus the one target key. Other environment secrets (`DATABASE_URL`, session tokens, other provider keys) are invisible to the child. Most alternatives pass the full `os.environ`.

**4. Per-profile .env sync**
Keys are tracked by profile (`cn`, `local`, `intl`). Rotating a key updates all matching `.env.*` files atomically with backup. Keychain and `.env` are independent recovery layers that stay in sync.

**5. Local dashboard with action buttons**
A single-file HTML dashboard at `localhost:8787` shows rotation age,
balance/usage (cached 30 min), console links, manual key input for providers
without management APIs, and copyable authorization guidance. No plaintext key
endpoint exists.

## Design

```
macOS Keychain (stores key values)
        │
keyrotator CLI (sole runtime access boundary)
        ├── inventory    metadata only (id, provider, age, status)
        ├── which        resolve provider/profile to key metadata
        ├── auth         local human session for privileged operations
        ├── agents       fixed Agent credentials and stored policy
        ├── access       single-key handoff code issue/list/revoke
        ├── get/exec     authorized retrieval or minimal child env injection
        ├── sync         bidirectional Keychain sync over SSH
        │                (scope: all | provider | profile)
        └── audit        append-only no-secret access log
        │
Dashboard (localhost:8787)
        └── rotation age, balance, manual input, action buttons
        │
Agent Skill (SKILL.md)
        └── OpenCode / Claude Code / Codex / Gemini CLI
            rules: never read .env, never echo, prefer exec
```

Core principle: **prefer secure execution over exposing a key value.** A
registered Agent authenticates with its fixed credential, selects an authorized
key, and normally runs a child command through `exec`. Direct `get` exists only
for consumers that need the value in memory. Output scanning suppresses exact,
base64, hex, and URL-encoded leaks.

## Quick Start

Requires Python 3.11+. No third-party dependencies. If your system `python3` is older (e.g. macOS ships 3.9), use `python3.11` or newer explicitly:

```bash
python3.11 -m unittest discover -s tests -v
# or
python3.15 -m makucut_keys --help
```

```bash
# 1. Set up your local config
cp config/local.env.example config/local.env
cp rotation-registry.example.json rotation-registry.json
# Edit both files with your providers and settings

# 2. Verify the environment
./bin/keyrotator doctor
./bin/keyrotator keychain-check

# 3. Authenticate a local human session for privileged operations
./bin/keyrotator auth login

# 4. See managed keys with a provisioned human session
./bin/keyrotator inventory --json

# 5. Legacy sync path
./bin/keyrotator sync mac-local

# 6. Open the dashboard
./bin/keyrotator dashboard
```

## Agent Access

Install the no-secret skill into your agent (OpenCode, Claude Code, Codex, Gemini CLI, and more):

```bash
./bin/keyrotator install-skill
```

Agent workflow:

```bash
# A human registers the fixed credential and assigns its stored scope.
keyrotator agents register opencode \
  --scope-type provider --scope-value openrouter \
  --allowed-actions inventory,get,exec,handoff_issue \
  --credential-fd <credential-fd>

# The Agent discovers metadata through its fixed credential.
keyrotator inventory --json --credential-fd <credential-fd>

# Execute with the selected key injected; the Agent never sees the value.
keyrotator exec --key <key-selector> --credential-fd <credential-fd> -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'

# Or issue a reusable single-key code to a protected file descriptor.
keyrotator access issue --key <key-selector> --code-fd <code-fd>

# The handoff recipient supplies only the code through protected stdin.
keyrotator exec --code-stdin -- <command>
```

Human authentication is required for Agent registration, policy changes, and
the Contract v1 audit surface. Agents may run `inventory`, `which`, `get`, and
`exec` only when their stored policy allows the action and exact key. The
legacy `grant`, `revoke`, `sync`, `backup`, and rotation commands still require
an interactive human or operator.

## Cross-Machine Sync

Sync Keychain entries between two Macs over SSH. No 1Password required.

```bash
# Auto-sync all model API keys (registry date newer wins)
./bin/keyrotator sync user@other-mac

# Sync one provider's keys only
./bin/keyrotator sync user@other-mac --scope provider --key-id cloudflare-ai

# Sync one profile's keys only
./bin/keyrotator sync user@other-mac --scope profile --profile intl

# Force direction
./bin/keyrotator sync user@other-mac --direction push
./bin/keyrotator sync user@other-mac --direction pull

# Preview
./bin/keyrotator sync user@other-mac --dry-run
```

IAM/CLI/cert/billing credentials (`io.keyrotator.aliyun.*`, `io.keyrotator.tencent.*`, etc.) are excluded by default. Only model API keys (`io.keyrotator.makucut.*`) are synced.

The remote machine only needs macOS `security` (built-in). It does not need this project installed.

## Dashboard

```bash
./bin/keyrotator dashboard
```

Open `http://127.0.0.1:8787`. Features:

- Rotation age, due date, and status per key
- Balance / usage column (caches 30 min)
- Manual key input for providers without management APIs
- Console links for each provider
- Enable/disable toggle per channel
- Copy Agent authorization and `exec` guidance (never key values)

## Configuration

`config/local.env` (gitignored) holds your personal settings:

```env
KEYROTATOR_SYNC_HOST=user@other-mac
MAKUCUT_ROOT=~/your-project
KEYROTATOR_REGISTRY=rotation-registry.json
```

`rotation-registry.json` (gitignored) defines your managed keys. Copy `rotation-registry.example.json` and edit it:

```json
{
  "id": "my-provider",
  "provider": "My Provider",
  "profiles": ["intl"],
  "env_var": "MY_API_KEY",
  "console_url": "https://console.example.com/keys",
  "automation": "manual"
}
```

## Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.15 \
  -W error::ResourceWarning -m unittest discover -s tests -v
```

The current suite contains 230 tests.

## Project Structure

```
src/makucut_keys/       Python CLI and core modules
dashboard/              Local rotation dashboard (single HTML file)
rotation-registry.example.json  Generic key metadata template
config/bootstrap.example.json   Tool installation template
config/local.env.example        Personal settings template
skills/keyrotator-secrets/      Agent no-secret skill source
scripts/                Bootstrap and utility scripts
docs/                   Architecture decisions and operations
tests/                  Standard library unittest tests
```

## Security Rules

- Never transmit secrets in chat, issues, PRs, logs, or git.
- Never call real provider APIs in tests.
- `.env.*` and Keychain are independent recovery layers; sync both after rotation.
- `exec` scans child output and suppresses it if the key value appears (checks exact, base64, hex, URL-encoded forms).
- The dashboard has no plaintext key endpoint; it never did, and it should stay that way.
- Contract v1 `exec --key` requires a valid Agent credential and matching policy
  or a supported human session. `exec --code-stdin` accepts one bound handoff
  code through protected stdin.
- The legacy `grant`, `revoke`, and `sync` bridge requires an interactive
  terminal and explicit confirmation.

## Prior Art

| Project | What it does | What keyrotator adds |
|---|---|---|
| [akm](https://github.com/paperfoot/api-key-manager) | Injects Keychain secrets into child processes for AI agents | Fixed Agent policy, single-key handoff codes, audit trail, dashboard, registry-driven rotation, cross-machine sync |
| [secret-keychain](https://github.com/c0x12c/secret-keychain) | 80-line bash wrapper for Keychain with `secret-rotate` | Registry metadata (age, due date), per-profile .env sync, balance queries, no-secret agent skill |
| [kc](https://github.com/v-gutierrez/kc) | TUI for Keychain with rotation tracking | Agent access boundary (`exec`/`get`), output leak detection, OpenCode skill |
| [sekret](https://github.com/eazyhozy/sekret) | Loads OS keyring secrets as env vars | Minimal-env isolation (child sees only PATH/HOME + target key), fixed Agent policy |
| GitHub osxkeychain | Stores git credentials in Keychain | Not for API keys; keyrotator targets model/API keys with lifecycle management |

**keyrotator's differentiator** is the combination of registry-driven rotation
tracking, fixed Agent policy and single-key handoff, output-safe `exec`, direct
`get` when required, per-profile `.env` sync, and a local dashboard. Most
alternatives handle one or two of these; keyrotator is designed as a complete
lifecycle tool.

## Limitations

- macOS only (Keychain and `security` CLI are macOS-specific).
- Cross-machine sync supports macOS (Keychain) and Linux (JSON file at `~/.config/keyrotator/secrets.json`).
- The agent skill works with OpenCode, Claude Code, Codex, Gemini CLI, and any agent that can run shell commands.

## License

MIT
