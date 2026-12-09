# keyrotator Known Issues

Last updated: 2026-12-09

This file records only unresolved risks and authorization boundaries. Completed
history remains in Git and Agent Ops.

## P0

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-01 | Frozen Contract v1 still contains legacy compatibility wording for the removed source shim | A reviewable clarification proposal exists, but the frozen document is intentionally unchanged | Approve or reject the exact proposal in `keyrotator-contract-v1-clarification.md` |

## P1

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-02 | OpenRouter has no live-account release verification, key-specific guardrails are not copied, and no standalone post-cleanup rollback command exists | The 0.3.0 candidate implements create, verify, secure store, local activation, and previous-key deletion with fake transports only | Run one explicitly authorized live verification; add guarded policy migration and rollback before claiming a longer rollback window |
| KI-03 | Recovery, trusted-machine sync, and operator surface are not implemented | Product spec describes target behavior; no implementation is claimed | Reconfirm scope before implementation |

## P2

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-04 | `uvx` cold start is slower than cached execution | First run took seconds; cached runs are sub-second | Use `uv tool install` for frequent use; do not hide the cost |
| KI-05 | External CI needs a sibling checkout for consumer integration tests | `makucut-keys` tests use `KEYROTATOR_ROOT` when available | Set the explicit root or run the cross-project job from a two-repository checkout |
| KI-06 | Real accounts and providers are outside default CI | Tests use synthetic fixtures and fake processes | Live verification requires separate authorization and must not enter the default suite |

## Release Boundary

- Do not read `.env.*`, Keychain values, provider keys, handoff codes,
  credentials, or session tokens.
- Do not call real paid Providers, GCP, Cloudflare, VPS, or SSH from the
  default test suite.
- Do not publish, deploy, or install globally without explicit human approval.
- Do not reintroduce the source-only shim or a competing `makucut-keys`
  console entry.
