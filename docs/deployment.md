# Deployment And Launch

The latest published version is `0.5.0`, including the local operator page and
OpenRouter rotation.

## Runtime Requirements

- Python 3.11 or newer when invoking a source checkout.
- `uv` for temporary `uvx` execution, builds, and optional tool installation.
- macOS for Keychain-backed storage and local DeviceOwnerAuthentication.
- A local human account for privileged operations.

keyrotator does not require a bootstrap script, Homebrew formula set, or
project-specific `.env` file.

## Temporary Execution

From a checkout:

```bash
uvx --from . keyrotator --version
uvx --from . keyrotator --help
```

The repository smoke check also covers the combined consumer:

```bash
scripts/verify_uvx.sh
```

From a published package, pin the version:

```bash
uvx --from 'keyrotator==0.5.0' keyrotator --version
```

Use the reviewed GitHub source release when a tag-pinned source is preferred:

```bash
uvx --from 'git+https://github.com/makucut/keyrotator@v0.5.0' \
  keyrotator --version
```

For a source-pinned release outside PyPI, use a reviewed Git tag or commit:

```bash
uvx --from 'git+https://github.com/makucut/keyrotator@<tag-or-commit>' \
  keyrotator --version
```

`uvx` creates a temporary Python environment and leaves persistent keyrotator
state outside that environment. It does not remove the need for Keychain,
human authentication, or local state-directory permissions.

## Persistent Command

Use `uv tool install` for frequent local use:

```bash
uv tool install 'keyrotator==0.5.0'
keyrotator --version
```

Keep the previous wheel and version pin available for rollback.

## Combined Consumer

The independent consumer adapter executes an installed `keyrotator` command.
Use `--with` to place both commands in one temporary environment:

```bash
uvx --from /path/to/makucut-keys \
  --with /path/to/keyrotator \
  makucut-keys doctor --json
```

After release:

```bash
uvx --from 'makucut-keys==0.1.0' \
  --with 'keyrotator==0.5.0' \
  makucut-keys doctor --json
```

The doctor result must include `keyrotator-cli` with status `ok`. Do not use
`latest` in a Skill or release instruction; pin both sides.

## Local State

Default paths:

| Purpose | Path |
| --- | --- |
| Config | `~/.config/keyrotator` |
| State database | `~/.local/state/keyrotator/state.db` |
| Cache | `~/Library/Caches/keyrotator` |
| Logs | `~/Library/Logs/keyrotator` |
| Lock | `~/.local/state/keyrotator/lock` |

The corresponding `KEYROTATOR_*_DIR` environment variables may override these
paths for tests or isolated operation. Do not put credentials in these
directories or in a dotenv file.

## First Local Setup

Run help before any mutation, then initialize or inspect state using the
documented migration commands:

```bash
keyrotator --help
keyrotator migrate inspect --json
keyrotator auth login
```

Privileged commands require a human session. Agent registration and policy
changes are not ordinary Agent operations.

## Release Boundary

Local wheel/sdist builds and local `uvx` smoke checks do not authorize push,
publish, deploy, or global installation. Those actions require explicit human
approval. Keep release artifacts, version pins, and rollback sources
metadata-only.

## Automatic Tag Publishing

Ordinary pushes to `main` run CI only. PyPI publication starts when a human
explicitly pushes an authorized `vMAJOR.MINOR.PATCH` tag.

The publish workflow then:

1. Verifies that the tagged commit is on `origin/main`.
2. Verifies that the tag, `pyproject.toml`, source version, and changelog agree.
3. Runs the full test suite and builds wheel/sdist artifacts.
4. Installs the wheel and runs CLI and operator smoke checks.
5. Publishes the verified artifacts to PyPI with GitHub OIDC and the `mac`
   environment.
6. Creates the GitHub Release and uploads the same wheel and sdist.

Publishing still requires explicit human authorization to create and push the
release tag. Never move or reuse a published tag.
