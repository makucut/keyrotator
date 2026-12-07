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

It is a reference implementation. The design pattern — Keychain as storage, CLI as the sole access boundary, output-scanning `exec`, temporary grants, and audit — applies to any macOS developer managing model API keys across projects.

## What Makes keyrotator Different

Five capabilities that no single existing project combines:

**1. Registry-driven rotation lifecycle**
Every key has a rotation date, due date, and age tracked in a local registry. The dashboard shows overdue/expiring/days-left at a glance. No other tool ties rotation metadata to actual Keychain entries.

**2. Agent no-secret access boundary**
Agents get a scoped temporary grant (TTL, provider, profile) that limits which keys they can access. Commands are not restricted unless `--allow-command` is provided. The key is read from Keychain, injected only into the child process environment, and the output is scanned for leaks. Agents never hold or see the value. Grant creation requires an interactive terminal and human confirmation.

**3. Minimal environment isolation**
`exec` builds a clean environment for the child process: only `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `SHELL`, `TERM`, plus the one target key. Other environment secrets (`DATABASE_URL`, session tokens, other provider keys) are invisible to the child. Most alternatives pass the full `os.environ`.

**4. Per-profile .env sync**
Keys are tracked by profile (`cn`, `local`, `intl`). Rotating a key updates all matching `.env.*` files atomically with backup. Keychain and `.env` are independent recovery layers that stay in sync.

**5. Local dashboard with action buttons**
A single-file HTML dashboard at `localhost:8787` shows rotation age, balance/usage (cached 30 min), console links, manual key input for providers without management APIs, and copyable agent grant/exec rules. No plaintext key endpoint exists.

## Design

```
macOS Keychain (stores key values)
        │
keyrotator CLI (sole runtime access boundary)
        ├── inventory    metadata only (id, provider, age, status)
        ├── which        resolve provider/profile to key metadata
        ├── exec         inject key into minimal child env
        ├── grant/revoke temporary scoped authorization for agents
        ├── sync         bidirectional Keychain sync over SSH
        │                (scope: all | provider | profile)
        └── audit        append-only no-secret access log
        │
Dashboard (localhost:8787)
        └── rotation age, balance, manual input, action buttons
        │
Agent Skill (SKILL.md)
        └── OpenCode / Claude Code / Codex / Gemini CLI
            rules: never read .env, never echo, only use exec
```

Core principle: **agents never hold a key value.** They ask for a grant, then run commands through `exec`, which reads from Keychain, sets only the child process environment variable, and scans output for leaks (exact, base64, hex, URL-encoded).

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
./bin/makucut-keys doctor
./bin/makucut-keys keychain-check

# 3. See managed keys (metadata only, never values)
./bin/makucut-keys inventory --json

# 4. Use a key without seeing it
./bin/makucut-keys exec --provider openrouter --profile intl -- \
  sh -c 'echo "key length: ${#OPENROUTER_API_KEY}"'

# 5. Sync to another Mac
./bin/makucut-keys sync mac-local

# 6. Open the dashboard
./bin/makucut-keys dashboard
```

## Agent Access

Install the no-secret skill into your agent (OpenCode, Claude Code, Codex, Gemini CLI, and more):

```bash
./bin/makucut-keys install-skill
```

Agent workflow:

```bash
# Discover what's available (no values)
makucut-keys inventory --json

# Get temporary authorization (human runs this in a terminal)
makucut-keys grant --agent opencode --profile intl --providers openrouter --ttl 2h

# Execute with the key injected (agent never sees the value)
makucut-keys exec --grant-id <grant-id> --provider openrouter -- \
  sh -c 'curl -sS -H "Authorization: Bearer $OPENROUTER_API_KEY" https://openrouter.ai/api/v1/models'

# Revoke when done
makucut-keys revoke --grant-id <grant-id>

# Audit trail (no-secret metadata only)
makucut-keys audit tail
```

Human-only commands (require TTY + confirmation): `grant`, `revoke`, `sync`, `backup`, rotation commands. Agents may run `inventory`, `which`, `exec` (with an existing grant), and `audit tail`.

## Cross-Machine Sync

Sync Keychain entries between two Macs over SSH. No 1Password required.

```bash
# Auto-sync all model API keys (registry date newer wins)
./bin/makucut-keys sync user@other-mac

# Sync one provider's keys only
./bin/makucut-keys sync user@other-mac --scope provider --key-id cloudflare-ai

# Sync one profile's keys only
./bin/makucut-keys sync user@other-mac --scope profile --profile intl

# Force direction
./bin/makucut-keys sync user@other-mac --direction push
./bin/makucut-keys sync user@other-mac --direction pull

# Preview
./bin/makucut-keys sync user@other-mac --dry-run
```

IAM/CLI/cert/billing credentials (`io.keyrotator.aliyun.*`, `io.keyrotator.tencent.*`, etc.) are excluded by default. Only model API keys (`io.keyrotator.makucut.*`) are synced.

The remote machine only needs macOS `security` (built-in). It does not need this project installed.

## Dashboard

```bash
./bin/makucut-keys dashboard
```

Open `http://127.0.0.1:8787`. Features:

- Rotation age, due date, and status per key
- Balance / usage column (caches 30 min)
- Manual key input for providers without management APIs
- Console links for each provider
- Enable/disable toggle per channel
- Copy agent grant/exec rules (never key values)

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
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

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
- Non-interactive `exec` requires a valid `--grant-id`. Human TTY use requires `--force-grant`.
- `grant`, `revoke`, `sync` require an interactive terminal and explicit confirmation.

## Prior Art

| Project | What it does | What keyrotator adds |
|---|---|---|
| [akm](https://github.com/paperfoot/api-key-manager) | Injects Keychain secrets into child processes for AI agents | Scoped grants with TTL, audit trail, dashboard, registry-driven rotation, cross-machine sync |
| [secret-keychain](https://github.com/c0x12c/secret-keychain) | 80-line bash wrapper for Keychain with `secret-rotate` | Registry metadata (age, due date), per-profile .env sync, balance queries, no-secret agent skill |
| [kc](https://github.com/v-gutierrez/kc) | TUI for Keychain with rotation tracking | Agent access boundary (exec/grant/revoke), output leak detection, OpenCode skill |
| [sekret](https://github.com/eazyhozy/sekret) | Loads OS keyring secrets as env vars | Minimal-env isolation (child sees only PATH/HOME + target key), scoped temporary grants |
| GitHub osxkeychain | Stores git credentials in Keychain | Not for API keys; keyrotator targets model/API keys with lifecycle management |

**keyrotator's differentiator** is the combination of: registry-driven rotation tracking + agent no-secret access model (grant → exec → audit) + minimal environment isolation + per-profile .env sync + local dashboard. Most alternatives handle one or two of these; keyrotator is designed as a complete lifecycle tool.

## Limitations

- macOS only (Keychain and `security` CLI are macOS-specific).
- Cross-machine sync supports macOS (Keychain) and Linux (JSON file at `~/.config/keyrotator/secrets.json`).
- The agent skill works with OpenCode, Claude Code, Codex, Gemini CLI, and any agent that can run shell commands.

## License

MIT
