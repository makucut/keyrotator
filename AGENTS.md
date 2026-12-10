# Agent Instructions

`keyrotator` is generic local key-management infrastructure. It owns fixed
Agent credentials, stored policy scopes, exact key selectors, single-key
handoff codes, protected `get` and `exec`, metadata-only audit, and the generic
installed CLI/JSON Contract v1 plus the `generic-integration.v1` profile.

The current released version is `0.5.0`. The version in `pyproject.toml` and
`src/keyrotator/__init__.py` must agree. Creating and pushing the release tag
is the human authorization that starts automatic publication.

Makucut deployment manifests, target registries, secret sinks, and deployment
plan/apply/rollback are owned by the independent `makucut-keys` package.

## Boundaries

- Keep `keyrotator` independent from Makucut deployment code.
- Do not import `makucut_keys` from `src/keyrotator`.
- Interact with `makucut-keys` only through installed CLI/JSON contracts.
- Keep Contract v1 frozen. Additive behavior requires a reviewed profile or a
  new contract version.
- Removed Makucut deployment command names may return the stable
  `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` diagnostic with exit `69`.
- Do not reintroduce the source-only `src/makucut_keys` migration shim.

## Security

- Never read `.env.*`, Keychain values, provider keys, handoff codes,
  credentials, or session tokens except through an explicitly authorized CLI
  operation.
- Never place plaintext secrets in argv, logs, command output, Git, task
  records, fixtures, or artifacts.
- Supply rotation adapter management credentials through the local operator
  page (per-instance Keychain) or a documented protected channel. Never put
  them in argv or persist them in a shell script.
- Supply imported Provider keys through hidden terminal input or protected
  stdin. Argv attempts are rejected without echoing their values.
- Tests use synthetic values and fake process/cloud transports only.
- Local-machine compromise is outside the strong-isolation threat model.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
uv build --out-dir dist --no-create-gitignore
scripts/verify_uvx.sh
```

Before release, also run the installed-command tests and the external-cwd
`uvx` smoke with a fresh cache. The `v0.5.0` release baseline is 201 keyrotator
tests. Current `main` is 222 tests after adding explicit rotation adapter
instances, Key bindings, due-Key scheduling, key deletion, and relaxed
environment projections; the cross-project suite is verified separately.

## Versioning

- Follow `CHANGELOG.md` for semantic-version policy and release gates.
- Update `CHANGELOG.md`, `README.md`, `README-cn.md`, `docs/status.md`,
  `docs/status/roadmap.md`, and `docs/status/known-issues.md` whenever their
  facts change.
- Do not edit frozen Contract v1 to describe a new product behavior. Add an
  approved profile or a new contract version.
- A release tag, when approved, uses `v<package-version>` and must point at the
  reviewed commit on `main`. Pushing it starts the verified PyPI and GitHub
  Release workflow.

## Delivery

- Do not push release tags, publish, deploy, or install globally without
  explicit human approval. Ordinary `main` pushes run CI only.
- Remote handoff updates must be fast-forwarded against the fetched
  `origin/main`; never rewrite released history.
- Keep changes narrowly scoped and commit one logical change at a time.
- Use Agent Ops for delegated or cross-session work and record handoff
  evidence on the task.
