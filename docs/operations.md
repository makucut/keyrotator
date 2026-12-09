# Operations

## Local verification

```bash
cd <keyrotator-checkout>
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3.13 \
  -W error::ResourceWarning -m unittest discover -s tests -v
uv build --out-dir dist --no-create-gitignore
```

Run the installed-command suite and an external-cwd smoke with a fresh `uv`
cache before release.

## Database migration

```bash
keyrotator migrate inspect --json
keyrotator migrate paths --dry-run --json
```

Apply and rollback require a human session. Back up the database before apply
and retain the returned rollback reference.

## Agent access

The normal operator sequence is:

1. A human registers the Agent and stores its narrow policy scope.
2. The Agent uses its fixed credential through protected stdin or FD.
3. The Agent discovers metadata with `inventory` or `which`.
4. The Agent uses `exec` when the child process can consume the key.
5. Direct `get` is reserved for a consumer that needs content in memory.
6. A human or authorized Agent may issue a single-key handoff code.

Never pass credentials, session tokens, handoff codes, or key values in argv.

## Generic rotation

The additive profile supports a synthetic backend:

```bash
keyrotator contract describe \
  --profile generic-integration.v1 --json

keyrotator rotate plan \
  --profile generic-integration.v1 \
  --key <selector> \
  --backend generic-fixture \
  --credential-fd <fd> \
  --json
```

Apply requires the exact plan digest and protected idempotency input. Real
provider backends are not implemented in this release.

## Removed Makucut surface

Removed deployment command names return
`MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` with exit `69`. Use the installed
`makucut-keys` package for manifests, targets, sinks, and deployment
orchestration.

## Release boundary

Publication, remote push, deployment, and global installation require explicit
human authorization. PIN only reviewed artifacts and retain the previous wheel
for rollback.
