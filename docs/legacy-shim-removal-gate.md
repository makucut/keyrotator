# Legacy Makucut Shim Removal Gate

Date: 2026-12-09

Status: source shim removed in commit `cdcfd02`; approval and release audit
must be reconciled in Agent Ops before push or publication.

## Current State

keyrotator now has no source package at `src/makucut_keys/`. The installed
wheel and sdist do not own a `makucut-keys` console entry. The independent
`makucut-keys` package owns the deployment command and legacy registry
inspection.

The source removal is recorded in Git. It does not itself authorize push,
publish, deploy, or a separate release.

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

## Release Requirements

Before declaring the removal released:

1. Confirm explicit human approval and the intended semantic version.
2. Run the full keyrotator and makucut-keys test suites.
3. Build both distributions from clean source copies.
4. Verify installed commands from an external directory with an empty
   `PYTHONPATH`.
5. Confirm wheel and sdist ownership and absence of generated caches.
6. Confirm the installed `makucut-keys migrate inspect` behavior with a
   synthetic fixture and an unchanged SHA-256.
7. Record the release notes, rollback artifact, and approval in Agent Ops.

## Rollback

The previous reviewed keyrotator artifact and Git commit must remain available
until the release approval record identifies a retention window. Restore a
prior artifact only when a supported workflow regresses or the independent
migration command is unavailable.

Rollback must not reintroduce:

- the `makucut-keys` console entry into keyrotator;
- source imports or `PYTHONPATH` loading between projects;
- Makucut manifests, sinks, deployment policy, or console automation;
- secret access, `.env.*` reads, or real Provider calls in tests.

## Human Boundary

The source removal is complete, but the approval record and publication
decision remain separate. Push, publish, deploy, and release-tag creation
require explicit human authorization.
