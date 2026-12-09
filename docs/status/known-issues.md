# keyrotator Known Issues

Last updated: 2026-12-09

This file records only unresolved risks and authorization boundaries. Completed
history remains in Git and Agent Ops.

## P0

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-01 | Frozen Contract v1 still contains legacy compatibility wording for the removed source shim | `keyrotator-contract-v1.md` describes a legacy grant/audit bridge; the source shim is absent after `cdcfd02` | Handle through the written contract-change process; do not silently rewrite frozen v1 |
| KI-02 | Shim removal approval evidence is not visible in the current session | `cdcfd02` removed the source shim and set version `0.2.1`; the release gate is historical | Confirm the human approval and release authorization before push/publish |

## P1

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-03 | Package artifacts contain generated Python caches | Current wheel/sdist inspection finds `resources/__pycache__/*.pyc` | Exclude caches in Task `ao-hrw.2` and add a clean-build artifact check |
| KI-04 | Public `uvx` source is not published | README records local wheel/sdist only; no PyPI or reviewed Git tag is available | Pin a reviewed Git tag or approve a package publication channel |
| KI-05 | Real Provider rotation is not implemented | Generic profile supports synthetic backends only | Design each Provider adapter with fake transport and explicit rollback |
| KI-06 | Recovery, trusted-machine sync, and operator surface are not implemented | Product spec describes target behavior; no implementation is claimed | Reconfirm scope before implementation |
| KI-07 | Local `main` is ahead of `origin/main` | `git status` reports local-only commits | Keep local until explicit push authorization |

## P2

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-08 | `uvx` cold start is slower than cached execution | First local run took seconds; cached runs are sub-second | Document `uv tool install` for frequent use; do not hide the cost |
| KI-09 | External CI needs a sibling checkout for consumer integration tests | `makucut-keys` tests use `KEYROTATOR_ROOT` when available | Set the explicit root or run the cross-project job from a two-repository checkout |
| KI-10 | Real accounts and providers are outside default CI | Tests use synthetic fixtures and fake processes | Live verification requires separate authorization and must not enter the default suite |

## Release Boundary

- Do not read `.env.*`, Keychain values, provider keys, handoff codes,
  credentials, or session tokens.
- Do not call real paid Providers, GCP, Cloudflare, VPS, or SSH from the
  default test suite.
- Do not push, publish, deploy, or install globally without explicit human
  approval.
- Do not reintroduce the source-only shim or a competing `makucut-keys`
  console entry.
