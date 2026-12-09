# keyrotator Roadmap

Last updated: 2026-12-09

## Current Baseline

- Version: `0.2.1`
- Branch: local `main`; handoff push pending against `origin/main` `2972d13`
- Product direction: generic, local-first key lifecycle and no-secret access
- Independent consumer: `/Users/jacobcy/makucut-keys`
- Contract v1: frozen
- Additive profile: `generic-integration.v1`, revision `2`
- Test baseline: 158 tests
- Release state: local wheel/sdist and local `uvx`; handoff push pending;
  not published

## Workstreams

| Workstream | Status | Current fact |
| --- | --- | --- |
| K0 Independent surface | Complete | Generic docs, Skill, setup assets, and package metadata are aligned; publication metadata remains a decision |
| K1 Contract extension | Complete | `contract describe` and generic rotation plan/apply are installed and tested |
| K2 Consumer adapter | Complete | `makucut-keys` uses installed keyrotator CLI/JSON parsers |
| K3 Cross-project tests | Complete | Isolated wheel tests cover profile, raw shapes, rotation, protected inputs, and stable errors |
| K4 Legacy shim | Executed, approval audit needed | Source shim was removed in `cdcfd02`; preserve the release/rollback evidence and confirm the approval record |
| K5 Provider rotation | Pending | Real Provider adapters and rollback providers remain unimplemented |
| K6 Recovery and release | Pending | Backup, sync, operator surface, provenance, and publication still need separate planning |

## Next Sequence

1. Push the reviewed handoff commit to `origin/main` after the final
   verification.
2. Resolve the frozen Contract v1 legacy wording through the approved contract
   process; do not silently rewrite frozen v1.
3. Design and test real Provider adapters with fake transports.
4. Revisit recovery, sync, operator surface, and public release only after
   separate human approval.

## Explicitly Out Of Scope

- Makucut manifests, target registries, sinks, or deployment orchestration.
- Local Worker dependencies on keyrotator source.
- Real Provider, cloud, SSH, or production credential calls in the default
  test suite.
- Publish or deploy without explicit human approval.
