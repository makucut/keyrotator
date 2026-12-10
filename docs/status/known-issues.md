# keyrotator Known Issues

Last updated: 2026-12-10

This file records only unresolved risks and authorization boundaries. Completed
history remains in Git and Agent Ops.

## P0

No current P0 issues.

## P1

| ID | Issue | Evidence | Next action |
| --- | --- | --- | --- |
| KI-02 | OpenRouter key-specific guardrails are not copied and no standalone post-cleanup rollback command exists | A zero-cost live rotation passed, including replacement verification and cleanup, but the adapter only copies workspace and key-level limit fields | Add guarded policy migration and rollback before claiming complete policy parity or a longer rollback window |
| KI-03 | Due scheduling is process-local and has no durable service owner | `operator serve --auto-rotate` scans due automatic bindings and the page can run a scan, but stopping the process stops scheduling. Operation recovery and trusted sync are still absent | Add a LaunchAgent/managed service, single-owner locking, and recovery before claiming unattended durability |
| KI-07 | Real Provider presets are limited to OpenRouter | Explicit adapter instances and Key bindings now support the OpenRouter preset. Other Providers can store and activate standby values, but old Provider keys require console cleanup | Add Gemini, Cloudflare, Alibaba Model Studio, and Tencent TokenHub presets behind fake transports |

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
