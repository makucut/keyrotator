# keyrotator Roadmap

Last updated: 2026-12-09

## Current Baseline

- Source candidate: `0.3.0`
- Branch: `main`; `0.3.0` candidate is local and not yet pushed
- Product direction: generic, local-first key lifecycle and no-secret access
- Independent consumer: `/Users/jacobcy/makucut-keys`
- Contract v1: frozen
- Additive profile: `generic-integration.v1`, revision `2`
- Test baseline: 166 tests
- Release state: latest publication remains GitHub/PyPI `0.2.1`; `0.3.0` has
  no tag or publication authorization

## Workstreams

| Workstream | Status | Current fact |
| --- | --- | --- |
| K0 Independent surface | Complete | Generic docs, Skill, setup assets, and package metadata are aligned |
| K1 Contract extension | Complete | `contract describe` and generic rotation plan/apply are installed and tested |
| K2 Consumer adapter | Complete | `makucut-keys` uses installed keyrotator CLI/JSON parsers |
| K3 Cross-project tests | Complete | Isolated wheel tests cover profile, raw shapes, rotation, protected inputs, and stable errors |
| K4 Legacy shim | Complete | Source shim was removed in `cdcfd02`; `v0.2.1` was published with release/rollback evidence retained |
| K5 Provider rotation | Release candidate | OpenRouter create/verify/store/activate/delete is implemented with fake transports; live verification and more Providers remain pending |
| K6 Recovery and release | Partial | `0.2.1` is published; recovery, sync, operator surface, and provenance remain pending |

## Next Sequence

1. Keep PyPI and GitHub release pins aligned for future versions.
2. Resolve the frozen Contract v1 legacy wording through the approved contract
   process; do not silently rewrite frozen v1.
3. Approve the Contract v1 legacy clarification text.
4. Obtain separate authorization for one OpenRouter live-account verification.
5. Review release artifacts and obtain separate publish/tag authorization.
6. Design additional Provider adapters behind fake transports.
7. Revisit recovery, sync, and operator surface; keep release pins aligned
   with future approved versions.

## Explicitly Out Of Scope

- Makucut manifests, target registries, sinks, or deployment orchestration.
- Local Worker dependencies on keyrotator source.
- Real Provider, cloud, SSH, or production credential calls in the default
  test suite.
- Publish or deploy without explicit human approval.
