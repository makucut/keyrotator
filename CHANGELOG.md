# Changelog

All notable changes to keyrotator are recorded here. The project follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic
versioning as defined below.

The reviewed `v0.6.0` release is the current release target for GitHub and
PyPI. Entries
describe tagged source baselines and released artifacts.

The reviewed `v0.6.0` source release is published at
[GitHub Releases](https://github.com/makucut/keyrotator/releases/tag/v0.6.0)
and [PyPI](https://pypi.org/project/keyrotator/0.6.0/).

## Versioning Policy

- Package versions use `MAJOR.MINOR.PATCH`.
- Patch releases are compatible fixes, documentation changes, packaging
  hygiene, or internal changes that do not change the installed CLI/JSON
  behavior or state compatibility.
- Minor releases add backward-compatible commands, additive profiles, schema
  migrations, or other new capabilities.
- Major releases may change the installed CLI/JSON contract or storage
  compatibility. Before `1.0.0`, a breaking change still requires a minor bump
  and an explicit contract review.
- Contract version and package version are independent. Contract v1 remains
  frozen; additive behavior requires an approved profile or a new contract
  version. A package version bump never silently changes Contract v1.
- Version values in `pyproject.toml` and `src/keyrotator/__init__.py` must
  agree.
- A release tag, when approved, uses `v<package-version>` (for example,
  `v0.2.1`). The tag must point at the reviewed handoff commit.

## Release Gates

Before a release:

1. Update this changelog and every affected status document.
2. Run the full keyrotator suite with resource warnings as errors.
3. Run the installed-command and cross-project suites.
4. Build wheel and sdist and reject generated caches or cross-project code.
5. Run `scripts/verify_uvx.sh` from an external directory with a clean cache.
6. Confirm the remote fast-forward and record the reviewed commit.
7. Obtain separate human approval for publish, deploy, or global installation.

## [0.6.0] - 2026-12-10

### Added

- Explicit rotation adapter instances stored in `rotation_adapters`, with a
  separate Keychain service for each management credential.
- `key_rotation_bindings` for automatic and manual Key associations.
- A Provider preset catalog whose first real entry is OpenRouter.
- Operator-page creation and removal of adapter instances.
- Explicit adapter selection during Key add and edit. Binding validates the
  active Key through a free read-only Provider request and links its resource
  identity before enabling automatic rotation.
- Detaching an adapter returns the Key to manual mode without deleting its
  secret, version history, due date, or Provider resource metadata.
- Due-Key scheduling through `keyrotator operator serve --auto-rotate` and the
  operator-page “检查到期项” action.
- Deterministic due-window idempotency, automatic next-due advancement, manual
  reminders, and fallback to manual mode when an adapter or rotation fails.
- Authenticated key deletion through the operator page and `keys delete`.
  Local deletion removes state and known Keychain versions without calling a
  Provider revoke or delete endpoint.
- Optional environment-variable bindings may repeat across Keys. The canonical
  key name remains the unique identifier; one `exec` request rejects conflicts
  only when multiple selected Keys would inject the same variable name.

### Changed

- The Key edit dialog shows its success result for two seconds before closing
  automatically. Closing it manually cancels the timer.

### Security

- Provider names, secret prefixes, notes, and environment variable names do
  not imply an adapter. Automatic rotation requires an explicit binding.
- Adapter management credentials and Key values remain outside SQLite, audit
  metadata, argv, logs, and JSON responses.

### Verification

- keyrotator: `222/222` tests passed with `ResourceWarning` treated as an
  error.
- New tests cover adapter creation and removal, invalid management credentials,
  duplicate names, mismatched Providers, add/edit binding, detach to manual
  mode, per-instance credential routing, due scans, dry runs, failure fallback,
  manual reminders, and operator HTTP flows.
- Release preflight built `keyrotator-0.6.0` wheel and sdist and passed the
  external-cwd `uvx` smoke.

## [0.5.0] - 2026-12-10

### Added

- `keyrotator keys import` for authenticated, write-only key intake from
  protected stdin. The command performs local human authentication, validates
  OpenRouter credentials through the existing operator flow, stores the value
  in Keychain, and returns metadata only.
- Version tags now create both the verified PyPI release and a GitHub Release
  containing the wheel and sdist.

### Changed

- Pushing an authorized `vMAJOR.MINOR.PATCH` tag now runs the release workflow.
  It verifies that the tag is on `main`, matches the package, source, and
  changelog versions, passes the full suite and wheel smoke checks, and then
  publishes to PyPI and GitHub with GitHub OIDC. Ordinary `main` pushes continue
  to run CI only.

### Security

- Key import rejects argv attempts with a generic error that never echoes the
  submitted value. Interactive input uses hidden terminal entry, and piped
  input uses stdin.

### Verification

- keyrotator: `201/201` tests passed with `ResourceWarning` treated as an
  error.
- Release workflow tests verify the tag trigger, `main` ancestry gate, version
  matching, changelog release-note extraction, PyPI upload, and GitHub Release
  update path.
- The complete workflow builds wheel and sdist artifacts, installs the wheel,
  and checks `keys import`, contract discovery, and operator health before
  upload.
- Local preflight built `keyrotator-0.5.0` wheel and sdist, verified the
  installed wheel reports `keyrotator 0.5.0`, and passed
  `scripts/verify_uvx.sh`.

## [0.4.0] - 2026-12-10

### Added

- A write-only OpenRouter management-key setup form in the loopback operator
  page. The validated credential is stored only in macOS Keychain and replaces
  the need to remember environment setup for page-driven rotation.
- A stable default operator address at `http://127.0.0.1:8766/`.
- Named cross-Provider key groups stored in existing scope metadata with a
  reserved operator-page namespace.
- Operator-page creation of Agent users with whole-group authorization and
  explicit replacement semantics.
- On-demand, short-lived one-time authorization handoff codes. Creating an
  Agent user does not issue a credential; a pending or active Agent can receive
  a handoff code later. `agents redeem` exchanges it for the fixed Agent
  credential through a dedicated descriptor. Redeeming an active Agent's code
  rotates the old credential.
- Operator-page editing of key names, labels, and local environment-variable
  bindings without reading or replacing key values.
- Authorization handoff is separate from single-Key handoff. Agent cards issue
  user credentials, not access to one selected Provider key.
- Group deletion revokes policies scoped to that group; membership changes take
  effect on the next Agent request.

### Security

- The management key is never returned in HTML or JSON, written to SQLite or
  audit metadata, placed in argv, or logged.
- Environment injection remains available as a fallback when no page-managed
  management key is stored.
- Agent credentials remain salt/hash records; management keys and key values
  remain outside SQLite, audit records, argv, and logs.
- Agent receive codes are stored only as hashes, expire by default after ten
  minutes, and cannot be reused after redemption.
- Handoff-code plaintext remains unavailable after the creation response.

### Verification

- keyrotator: 190/190 tests passed with `ResourceWarning` treated as an error.
- makucut-keys cross-project installed suite: 5/5 tests passed.
- local `uvx`: `keyrotator 0.4.0`; combined `keyrotator-cli=ok`.
- Clean wheel/sdist build passed the artifact audit and includes both new
  authorization-handoff migrations and the packaged operator page.
- The reviewed source was published as the `v0.4.0` GitHub tag/release and PyPI
  wheel/sdist pair.

## [0.3.0] - 2026-12-09

### Added

- A loopback-only Chinese operator page with Touch ID or Mac-password
  authentication, metadata inventory, write-only key intake, due dates,
  standby-key activation, OpenRouter plan/apply, and described handoff codes.
- Handoff-code descriptions stored separately from code hashes and exposed only
  as metadata after issuance.
- OpenRouter Management API Provider adapter for key creation, replacement
  verification, Keychain-backed storage, local activation, and previous-key
  deletion.
- Rotation result `cleanup_state` metadata for Provider cleanup tracking.
- Approved Contract v1 legacy clarification matching the removed source shim
  and retained fail-closed diagnostic.

### Changed

- Rotation now uses the active Provider resource hash from
  `rotation_versions` instead of a synthetic local identifier.
- Provider-backed rotations persist the new secret before local activation.
- Package version and public release are `0.3.0`.

### Security

- OpenRouter management credentials use protected environment injection and are
  never accepted in argv or written to task/audit/output records.
- The operator page is an additive local surface. Existing Contract v1 command
  and handoff metadata remain unchanged; operator descriptions are stored
  separately and fetched only by the page.
- Failed verification or secure storage revokes the newly created Provider key
  and preserves the previous local active version.
- Default tests use fake Provider transports only.
- A zero-cost real-account OpenRouter rotation verified `201 Created`, the
  top-level replacement-key response, replacement self-verification, temporary
  Keychain storage, previous-key deletion, and complete test-resource cleanup.

### Verification

- keyrotator: 180/180 tests passed with `ResourceWarning` treated as an error.
- makucut-keys cross-project installed suite: 5/5 tests passed.
- local `uvx`: `keyrotator 0.3.0`; combined `keyrotator-cli=ok`.
- clean wheel/sdist build passed the artifact audit and includes the OpenRouter
  module and packaged Skill.
- One real OpenRouter Management API rotation passed. No completion or other
  billable inference call or deployment occurred. The reviewed source was
  published as the `v0.3.0` GitHub tag/release and PyPI wheel/sdist pair.

## [0.2.1] - 2026-12-09

### Added

- Standalone documentation for versioning, operations, deployment, inventory,
  decisions, roadmap, and known issues.
- `scripts/verify_uvx.sh`, covering local `uvx` execution and the combined
  `makucut-keys` plus keyrotator invocation.
- Clean-build artifact verification that rejects `__pycache__`, `.pyc`, and
  `makucut_keys` package entries.

### Changed

- `bin/keyrotator` now uses `KEYROTATOR_PYTHON` for an explicit runtime
  override.
- Keychain writes use the generic `keyrotator` account name.
- The Skill and README describe installed CLI/JSON access and pinned `uvx`
  invocation; the old environment bootstrap instructions are gone.
- Package metadata points at the generic repository description and homepage.

### Removed

- Source-only Makucut migration shim and its shim-specific tests.
- Legacy bootstrap scripts, 1Password export/import scripts, configuration
  examples, and Makucut-specific package resources.
- Stale deployment command fixtures and the Makucut product specification from
  this repository.

### Verification

- keyrotator: 158/158 tests passed with `ResourceWarning` treated as an error.
- makucut-keys: 266/266 tests passed.
- installed cross-project suite: 5/5 tests passed.
- wheel/sdist cache entries and cross-project package entries: zero.
- local `uvx`: `keyrotator 0.2.1`; combined doctor: `keyrotator-cli=ok`.

## [0.2.0] - 2026-12-09

### Added

- Frozen Contract v1 command, JSON, authorization, and audit surface.
- Fixed Agent credentials and stored policy scopes.
- Exact key selectors, single-key handoff codes, protected `get`, and
  output-safe `exec`.
- Metadata-only audit and SQLite schema migrations.
- Additive `generic-integration.v1` profile with `contract describe` and
  provider-agnostic `rotate plan/apply`.
- Installed-command and cross-project contract tests with `makucut-keys`.

### Changed

- Removed Makucut deployment runtime from the keyrotator wheel surface.
- Kept `inventory` and `which` on their raw Contract v1 JSON shapes.
- Left real Provider adapters and recovery surfaces for later releases.

### Security

- Protected stdin and dedicated file descriptors are the default sensitive
  input path.
- Tests use synthetic fixtures and fake process/cloud transports; no real
  Provider or production credential is used.

## [0.1.0] - Initial Baseline

- Initial local API-key lifecycle and no-secret Agent access implementation.
- SQLite state, Keychain-backed access, metadata inventory, selector
  resolution, and local human authorization.

