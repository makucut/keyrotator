# Contract v1 Legacy Compatibility Clarification

Status: approved 2026-12-09

This proposal addresses the P0 wording mismatch recorded as `KI-01`. It does
not change the frozen [Contract v1](keyrotator-contract-v1.md) until the human
owner approves the exact replacement text.

## Problem

Contract v1 currently states that:

- `makucut-keys audit tail --json` remains available during a transition.
- legacy operation writes remain available.
- a legacy grant path remains an implementation bridge.

The standalone `keyrotator` 0.2.1 source no longer contains a
`makucut_keys` implementation. Commit `cdcfd02` removed the source shim.
Recognized retired command names now fail closed with
`MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` and exit `69`.

The frozen document therefore describes an implementation bridge that is
absent. The mismatch affects documentation accuracy, not the retained stable
error behavior.

## Evidence

- `src/keyrotator/cli/main.py` returns the retired-surface diagnostic.
- `tests/test_cli_compat.py` verifies the diagnostic and exit status.
- `AGENTS.md` says the source-only shim must not be reintroduced.
- `docs/legacy-shim-removal-gate.md` records the completed removal gate.
- `keyrotator==0.2.1` was reviewed and published with the shim absent.

## Options

| Option | Result | Migration cost | Recommendation |
| --- | --- | --- | --- |
| Compatibility-preserving clarification | Correct the prose to match the retained fail-closed behavior | Documentation review only | Recommended |
| Contract v2 | Introduce a new contract document and migration process | Consumer negotiation, duplicate compatibility rules, release work | Not justified |
| Reintroduce the shim | Restore unavailable legacy behavior | Reverses the completed removal gate and expands product scope | Rejected |

## Recommended Change

Replace the current `Legacy Compatibility` section with:

```markdown
## Legacy Compatibility

The standalone `keyrotator` package does not implement the retired
`makucut-keys` audit, grant, or deployment surfaces. Recognized retired command
names fail closed with `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` and exit `69`.
They do not write an audit event, create a grant, expose key content, or dispatch
to another package.

Contract v1 preserves the stable diagnostic and fixed-Agent authorization rules.
It does not claim that a removed command remains available. Use the installed
`makucut-keys` package for Makucut-owned migration, manifest, target, sink, and
deployment operations.
```

## Compatibility Assessment

The proposed text:

- keeps the `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` identifier and exit `69`.
- keeps existing Contract v1 command, JSON, authorization, and audit behavior.
- corrects prose that was already false at the published 0.2.1 source baseline.
- removes no executable behavior or stable field.
- adds no Makucut runtime dependency to keyrotator.

## Approval

The human owner approved the compatibility-preserving clarification and the
exact replacement text on 2026-12-09. The decision authorizes this clarification
to be committed and included in the next release candidate. Package publication,
release tagging, deployment, and real Provider verification remain separate
authorizations.
