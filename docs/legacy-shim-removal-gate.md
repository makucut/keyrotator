# Legacy Makucut Shim Removal Gate

Date: 2026-12-09

Status: released in keyrotator `v0.2.1`; source shim removed, release
authorization recorded in `ao-hrw.5`, and rollback evidence retained.

## Current State

keyrotator has no source package at `src/makucut_keys/`. The installed wheel
and sdist do not own a `makucut-keys` console entry. The independent
`makucut-keys` package owns the deployment command and legacy registry
inspection.

The source removal and release are now part of published history:

- release tag: `v0.2.1`
- GitHub Release: https://github.com/makucut/keyrotator/releases/tag/v0.2.1
- PyPI release: https://pypi.org/project/keyrotator/0.2.1/
- reviewed release commit: `ddad6f7`

## Historical Evidence

Before removal, the source-only shim:

- returned `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` for recognized retired
  commands;
- exposed a bounded metadata-only `migrate --registry <path> --json`
  diagnostic;
- was excluded from the keyrotator wheel and sdist;
- had no supported consumer dependency;
- was not a replacement for the independent `makucut-keys` migration command.

The independent consumer provides installed metadata-only inspection through:

```bash
makucut-keys migrate inspect --registry <private-registry-copy> --json
```

That command must leave the source registry unchanged and return
`secret_values=never_returned`.

## Release Evidence

The release gate completed with:

- explicit human release authorization recorded in Agent Ops;
- full keyrotator and makucut-keys suites passing;
- clean wheel/sdist builds with no cache or cross-project package entries;
- installed commands verified from an external directory with an empty
  `PYTHONPATH`;
- installed `makucut-keys migrate inspect` covered with synthetic metadata;
- GitHub and PyPI publication completed for `0.2.1`.

## Rollback

The previous reviewed artifact and Git commit remain available for recovery.
Restore a prior artifact only if a supported workflow regresses or the
independent migration command is unavailable.

Rollback must not reintroduce:

- the `makucut-keys` console entry into keyrotator;
- source imports or `PYTHONPATH` loading between projects;
- Makucut manifests, sinks, deployment policy, or console automation;
- secret access, `.env.*` reads, or real Provider calls in tests.

## Future Boundary

This gate is closed for `0.2.1`. Future shim, contract, or release changes
require a new reviewed task and explicit human authorization.
