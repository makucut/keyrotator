# keyrotator Roadmap

Last updated: 2026-12-10

## Current Baseline

- Released version: `0.6.0`
- Branch: `main`
- Product direction: generic, local-first key lifecycle and no-secret access
- Independent consumer: `/Users/jacobcy/makucut-keys`
- Contract v1: frozen
- Additive profile: `generic-integration.v1`, revision `2`
- Current `main` test baseline: 222 tests
- Release state: GitHub/PyPI `0.6.0` publication is complete
- Source verification: `origin/main` and tag `v0.6.0` identify the reviewed
  release source

## Workstreams

| Workstream | Status | Current fact |
| --- | --- | --- |
| K0 Independent surface | Complete | Generic docs, Skill, setup assets, and package metadata are aligned |
| K1 Contract extension | Complete | `contract describe` and generic rotation plan/apply are installed and tested |
| K2 Consumer adapter | Complete | `makucut-keys` uses installed keyrotator CLI/JSON parsers |
| K3 Cross-project tests | Complete | Isolated wheel tests cover profile, raw shapes, rotation, protected inputs, and stable errors |
| K4 Legacy shim | Complete | Source shim was removed in `cdcfd02`; `v0.2.1` was published with release/rollback evidence retained |
| K5 Provider rotation | Adapter scheduling implemented | Explicit adapter instances, Key bindings, due scans, and manual fallback are implemented for the OpenRouter preset. create/verify/store/activate/delete passed a zero-cost real-account check; key-specific guardrails, post-cleanup rollback, and more Providers remain pending |
| K6 Recovery and release | Partial | `0.6.0` adds process-local due scheduling, local Key deletion, and reusable environment projections. Durable operation recovery, LaunchAgent ownership, trusted sync, and provenance remain pending |

## Next Sequence

1. Keep PyPI and GitHub release pins aligned for future versions; `v0.6.0`
   owns the current install and rollback baseline.
2. Add key-specific guardrail migration and post-cleanup rollback.
3. Add additional Provider presets and adapters behind fake transports.
4. Add a durable LaunchAgent/managed service around due scheduling and define
   lock ownership across multiple operator processes.
5. Revisit recovery and sync; keep release pins aligned with future approved
   versions.

## Explicitly Out Of Scope

- Makucut manifests, target registries, sinks, or deployment orchestration.
- Local Worker dependencies on keyrotator source.
- Real Provider, cloud, SSH, or production credential calls in the default
  test suite.
- Publish or deploy without explicit human approval.
