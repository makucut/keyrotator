# Legacy Makucut Shim Removal Gate

Date: 2026-12-09

Status: evidence complete; removal approved and executed in keyrotator `0.2.1`.

## Decision Request

Proposed human decision: approve creation of a separate keyrotator removal and
release task, or defer removal while retaining the source-only shim.

Recommendation: approve the separate task. The shim is not shipped in the
keyrotator wheel or sdist, is not owned by the Makucut deployment consumer, and
has installed metadata-only migration coverage in the independent package.
The separate task must still obtain explicit human approval before changing
the release.

The approved follow-up removed `src/makucut_keys/` and released it as the
source-only shim removal in keyrotator `0.2.1`. No push, publish, or deploy is
part of this repository record.

## Baselines

| Project | Baseline | State |
| --- | --- | --- |
| keyrotator | `233b09d20c3dfcb88775126b82c022e12cbbe205` | clean `main` |
| makucut-keys | `8d62278ff68bb950f69813f0744d9d4ebf551de2` | clean `main` |

Validation environment: Python `3.13.18`, uv `0.13.10`.

## Current Shim Surface

The removal target is the source-only package at
`src/makucut_keys/`. It contains three files and 200 lines:

| File | Lines | Responsibility |
| --- | ---: | --- |
| `src/makucut_keys/__init__.py` | 12 | Declares `0.2.0+migration-shim.1` |
| `src/makucut_keys/__main__.py` | 7 | Runs `python -m makucut_keys` |
| `src/makucut_keys/cli.py` | 181 | Removed-command diagnostics and registry metadata read |

The module entry point is:

```bash
PYTHONPATH=src python3.13 -m makucut_keys --version
```

Observed output:

```text
makucut-keys (keyrotator migration shim) 0.2.0+migration-shim.1
rc=0
```

### Commands

The shim explicitly recognizes these 18 removed commands:

```text
audit
backup
dashboard
deepseek
doctor
env-check
exec
grant
history
hints
install-skill
inventory
keychain
register
revoke
standby
sync
which
```

`migrate --registry <path> [--json]` remains as a metadata diagnostic. Other
unrecognized command names reach `argparse` and currently exit `2`.
Legacy names outside the explicit set, including `deepseek-switch`,
`keychain-check`, `register-extra`, and `standby-swap`, follow that exit-2
path in the module shim.

### Module behavior

| Invocation | Behavior | Exit |
| --- | --- | ---: |
| `--version` | Prints the shim version | 0 |
| `migrate --registry <path> --json` | Reads the selected registry and prints non-secret metadata | 0 |
| `doctor --json` or another recognized removed command | Prints `MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED` JSON | 69 |
| Unknown command name | `argparse` usage error to stderr | 2 |
| Unreadable or malformed registry | Prints `LEGACY_REGISTRY_UNREADABLE`; JSON mode remains metadata-only | 2 |

Observed removed-command payload:

```json
{
  "ok": false,
  "error": "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED",
  "legacy_command": "doctor",
  "secret_values": "never_returned"
}
```

The keyrotator generic CLI separately retains its removed-command fallback.
For example, `python -m keyrotator dashboard --json` returns the same stable
error with exit `69`. Removing `src/makucut_keys/` does not require removing
that generic CLI diagnostic unless a later task explicitly includes it.

### Registry inspection

The shim reads only the explicitly supplied JSON path and extracts:

- key IDs
- extra-key IDs
- profile names
- environment-variable names

It returns `secret_values=never_returned` and `source_unchanged=true`.
The current shim sets `source_unchanged` without computing a before/after
digest. The independent `makucut-keys` implementation improves this by hashing
the file before and after inspection and failing if it changes.

Live synthetic-fixture result:

```text
shim_migrate_rc=0
key_ids=["text-primary"]
extra_key_ids=["extra-local"]
profiles=["intl", "local"]
env_vars=["EXAMPLE_EXTRA_KEY", "EXAMPLE_TEXT_KEY"]
secret_values=never_returned
source_unchanged=true
source_sha256_equal=true
```

## Retention Boundary

The shim is a keyrotator source-checkout compatibility surface only through
keyrotator `0.2.x`. It is not part of the installed keyrotator product:

| Boundary | Evidence |
| --- | --- |
| Wheel ownership | `keyrotator-0.2.0-py3-none-any.whl` has no `makucut_keys` package path |
| Sdist ownership | `keyrotator-0.2.0.tar.gz` has no `src/makucut_keys/` path |
| Console ownership | keyrotator wheel entry points only `keyrotator = keyrotator.cli.main:main` |
| Runtime ownership | no `src/keyrotator/**/*.py` imports `makucut_keys` |
| Dependency metadata | keyrotator wheel has no `Requires-Dist` entries |
| Consumer ownership | makucut-keys wheel owns `makucut-keys = makucut_keys.cli:main` |
| Consumer isolation | installed cross-project tests find no cross-product imports or `PYTHONPATH` dependency |

The independent `makucut-keys` runtime uses the installed keyrotator CLI/JSON
adapter under its own `makucut_keys.keyrotator` namespace. That namespace is
owned by `makucut-keys`; it is not the source-only keyrotator shim.

## Dependency And Packaging Scans

### keyrotator runtime/product references

Command:

```bash
rg -n '^\s*(from|import)\s+makucut_keys\b' src/keyrotator
```

Result: no matches, `rg_rc=1`.

Command:

```bash
rg -n 'MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED|def legacy_main|def _removed_surface' src/keyrotator
```

Result summary: four references in
`src/keyrotator/cli/main.py` and the packaged skill documentation. They are
removal diagnostics and migration guidance, not shim imports or deployment
logic.

Command:

```bash
rg -n 'makucut_keys|Makucut deployment logic|standby-swap|deepseek-switch|dashboard|sync|keychain-check' src/keyrotator
```

Result summary: one Makucut deployment-logic diagnostic in
`src/keyrotator/cli/main.py`; remaining matches were generic database/state
names such as `sync_targets`, not implementation of the retired deployment
commands. `tests/test_cli_compat.py` also verifies that the retired runtime
modules are absent.

### keyrotator wheel/sdist/package ownership

Commands:

```bash
unzip -Z1 dist/keyrotator-0.2.0-py3-none-any.whl |
  rg '^(makucut_keys/|makucut_keys-|makucut-keys)'
unzip -p dist/keyrotator-0.2.0-py3-none-any.whl '*/entry_points.txt'
tar -tzf dist/keyrotator-0.2.0.tar.gz | rg '(^|/)src/makucut_keys/'
unzip -p dist/keyrotator-0.2.0-py3-none-any.whl '*/METADATA' |
  rg '^Requires-Dist:'
```

Result summary:

- wheel shim-path scan: no matches, `rc=1`
- sdist shim-path scan: no matches, `rc=1`
- entry point: `keyrotator = keyrotator.cli.main:main`
- runtime dependencies: none (`Requires-Dist` scan `rc=1`)

Artifact hashes:

```text
bea8a288e7f1acd51b8f90a7d93eeb30adb14c4ffb38e8577a2df8fed976ed4f  keyrotator-0.2.0-py3-none-any.whl
385cf8735989d8eea600defde76275a3c145b0aacf18ce48c271818f31a11aa6  keyrotator-0.2.0.tar.gz
```

### makucut-keys runtime imports and transition paths

Commands:

```bash
rg -n '^\s*(from|import)\s+keyrotator\b' src
rg -n 'PYTHONPATH|sys\.path.*keyrotator|keyrotator/src|src/makucut_keys' src
rg -n 'keyrotator migration shim|keyrotator.*shim|PYTHONPATH.*keyrotator|python3\.13 -m makucut_keys migrate|src/makucut_keys/.*shim' src docs tests README.md
rg -n 'KEYROTATOR_ROOT|keyrotator-source|PYTHONPATH' tests/install
```

Result summary:

- top-level `keyrotator` source import scan: no matches, `rc=1`
- source/shim/PYTHONPATH transition-path scan: no matches, `rc=1`
- supported-source/docs/test scan: only two negative assertions in
  `tests/install/test_legacy_upgrade.py`; they fail if old shim-loading
  commands reappear
- install-test harness scan: `KEYROTATOR_ROOT`, source-copy, and `PYTHONPATH`
  references are confined to test setup/assertions used to build isolated
  wheels and prove the runtime does not load the other source tree

Install-test harness references to `KEYROTATOR_ROOT` exist only to build and
test the installed keyrotator wheel. The cross-project suite removes
`PYTHONPATH`, creates separate virtual environments, and passes:

```text
Ran 5 tests in 8.838s
OK
```

Makucut package ownership:

```bash
unzip -p dist/makucut_keys-0.1.0-py3-none-any.whl '*/entry_points.txt'
unzip -Z1 dist/makucut_keys-0.1.0-py3-none-any.whl |
  rg '^makucut_keys/(cli_commands/migrate\.py|migration/legacy_registry\.py)$'
tar -tzf dist/makucut_keys-0.1.0.tar.gz |
  rg '/src/makucut_keys/(cli_commands/migrate\.py|migration/legacy_registry\.py)$'
```

Result summary:

```text
[console_scripts]
makucut-keys = makucut_keys.cli:main
```

Both the wheel and sdist contain the migration implementation. Makucut wheel
dependencies are exactly:

```text
Requires-Dist: PyYAML<7,>=6.0.2
Requires-Dist: jsonschema<5,>=4.23
```

Artifact hashes:

```text
47a233295f814e308a67973c1d05bf25e1cf82795ab56adf2ddb57be5349d900  makucut_keys-0.1.0-py3-none-any.whl
683061b45c995cc64f58caf9a0f9021b90f1f52743a8b1746d4c3759002d59d7  makucut_keys-0.1.0.tar.gz
```

### Remaining allowed transition references

The following references may remain after shim removal and are not dependency
evidence:

- keyrotator generic CLI removed-command diagnostics in
  `src/keyrotator/cli/main.py`
- keyrotator README, product contract, and packaged Agent skill migration text
- keyrotator `tests/test_cli_compat.py` checks for the removed surface
- makucut-keys local/test-only `LegacyGrantBackend`, which delegates through its
  own installed keyrotator CLI adapter and fails closed for `intl`/`cn`
- makucut-keys migration documentation and synthetic fixture coverage
- test-only `KEYROTATOR_ROOT` setup used to build two isolated wheels

No supported makucut-keys runtime workflow imports or executes the keyrotator
source shim.

## Installed Migration Evidence

The installed test copied `tests/fixtures/migration/legacy-registry.json` to a
temporary directory, installed the built `makucut-keys 0.1.0` wheel into an
isolated Python 3.13 virtual environment, and ran:

```bash
HOME=<temporary-home> PYTHONPATH= \
  <temporary-venv>/bin/makucut-keys migrate inspect \
  --registry <temporary-registry> --json
```

Observed metadata-only output:

```json
{
  "env_vars": ["EXAMPLE_EXTRA_KEY", "EXAMPLE_TEXT_KEY"],
  "extra_key_ids": ["extra-local"],
  "key_ids": ["text-primary"],
  "profiles": ["intl", "local"],
  "secret_values": "never_returned",
  "source_unchanged": true
}
```

Registry SHA-256 before and after:

```text
ee83da64795cca1043d117d9f2ceb669b596b985352cee7f0e0f9d1f05cc2ab6
ee83da64795cca1043d117d9f2ceb669b596b985352cee7f0e0f9d1f05cc2ab6
sha256_equal=true
```

The synthetic value `fixture-private-value-never-returned` was absent from
stdout. The authoritative cross-project suite also verifies the same behavior
from a source copy outside the checkout with `PYTHONPATH` removed.

## Validation

### keyrotator

Command:

```bash
cd <keyrotator-checkout>
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
  python3.13 -W error::ResourceWarning \
  -m unittest discover -s tests -v
```

Result:

```text
Ran 161 tests in 22.918s
OK
```

Focused installed generic contract suite:

```text
Ran 7 tests in 11.255s
OK
```

Build command:

```bash
uv build --out-dir dist --no-create-gitignore
```

Result: wheel and sdist both built successfully.

### makucut-keys

Command:

```bash
cd <makucut-keys-checkout>
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
  .venv/bin/python -W error::ResourceWarning \
  -m unittest discover -s tests -v
```

Result:

```text
Ran 263 tests in 7.545s
OK
```

Focused cross-project installed suite:

```text
Ran 5 tests in 8.838s
OK
```

Build command:

```bash
uv build --out-dir dist --no-create-gitignore
```

Result: wheel and sdist both built successfully.

### Residual packaging observation

The current keyrotator build includes two unrelated Python cache files under
`keyrotator/resources/__pycache__/` in both the wheel and sdist. This does not
weaken the shim ownership evidence, but it is release hygiene work. It should
be handled in an independently scoped release-hardening change rather than
silently mixed into the shim removal.

## Removal Prerequisites

Shim removal should proceed only when all of these are true:

1. This gate report is reviewed and retained in keyrotator history.
2. A human explicitly approves a separate removal and release task.
3. The independent `makucut-keys` migration command remains installed and
   metadata-only in the release candidate.
4. keyrotator full tests and Makucut cross-project installed tests pass from
   clean builds.
5. Scans confirm no runtime imports, `PYTHONPATH` cross-loading, shim
   invocation, or competing console entry.
6. keyrotator wheel and sdist contain no `makucut_keys` package, while the
   independent package owns `makucut-keys`.
7. Migration guidance and release notes are published with the removal.
8. `0.2.0` wheel and commit recovery material remains available for rollback.
9. No test or artifact contains a real key, handoff code, credential, session
   token, or other secret.

## Proposed Release Plan

### Semantic version

Recommendation: keyrotator `0.2.1` patch release.

Rationale: the installed distribution, console entry points, dependencies,
database schema, and supported generic Contract v1 API remain unchanged. Only
the unpackaged source-checkout shim is removed. If maintainers later classify
the source shim as a supported external API, the impact becomes breaking and
the next release should be `0.3.0`; current evidence does not support that
classification.

### Release notes

Proposed content:

```text
Remove the source-only keyrotator Makucut migration shim.

The keyrotator wheel and sdist never contained src/makucut_keys or a
makucut-keys console entry. The independent makucut-keys package continues to
own the command and provides metadata-only legacy registry inspection.

No generic keyrotator Contract v1 command, schema, error code, or credential
flow changes in this release.
```

### Migration guidance

Use an explicitly supplied private registry copy with the installed independent
package:

```bash
makucut-keys migrate inspect --registry <private-registry-copy> --json
```

Keep the source registry unchanged. The command returns IDs, profiles, and
environment-variable names, with `secret_values=never_returned` and
`source_unchanged=true`. It does not read `.env.*`, Keychain values, provider
APIs, handoff codes, Agent credentials, or session tokens.

Follow `makucut-keys/docs/migration.md` for backup, manifest mapping, validation,
and cutover.

### Timeline

`T0`, human decision:

- approve or defer the separate removal task

`T1`, separate authorized removal task:

- branch from keyrotator `main`
- remove only the approved source shim and its shim-specific tests/docs
- run the full evidence set
- publish one reviewable release candidate

`T1 + one release cycle`, minimum 30 days:

- retain the `0.2.0` wheel, commit `233b09d`, and this gate report for recovery
- collect any unsupported source-consumer report
- remove recovery artifacts only after explicit human retention approval

No additional deprecation grace period is required for a package that was
never distributed, but the human may defer removal and choose a longer window.

### Required test evidence for the removal task

- keyrotator full unittest suite passes with no failures
- installed generic contract suite passes from an isolated wheel install
- makucut-keys full suite passes without changes to the 263-test baseline
- makucut-keys cross-project installed suite passes
- installed `migrate inspect` returns only metadata and leaves SHA-256 unchanged
- keyrotator wheel/sdist scans show no `makucut_keys` package
- installed site-package scans show no cross-product import or `PYTHONPATH`
- no source or artifact contains real secret material
- `uv build` succeeds for both projects

## Rollback Plan

### Prior recovery points

| Component | Recovery point |
| --- | --- |
| keyrotator source | commit `233b09d20c3dfcb88775126b82c022e12cbbe205` |
| keyrotator artifact | `keyrotator-0.2.0-py3-none-any.whl` with SHA-256 `bea8a288e7f1acd51b8f90a7d93eeb30adb14c4ffb38e8577a2df8fed976ed4f` |
| keyrotator sdist | `keyrotator-0.2.0.tar.gz` with SHA-256 `385cf8735989d8eea600defde76275a3c145b0aacf18ce48c271818f31a11aa6` |
| makucut-keys source | commit `8d62278ff68bb950f69813f0744d9d4ebf551de2` |
| makucut-keys migration wheel | `makucut_keys-0.1.0-py3-none-any.whl` with SHA-256 `47a233295f814e308a67973c1d05bf25e1cf82795ab56adf2ddb57be5349d900` |

### Branch and commit strategy

- Create the removal branch from the reviewed keyrotator `main`.
- Keep shim removal and test adjustments in one logical
  `refactor: remove legacy makucut keys shim` change.
- Keep release-note and migration-document updates independently reviewable.
- Tag and publish only in a separately authorized release action.
- Roll back by reverting the removal commit or reinstalling the previous wheel;
  do not use destructive history rewriting.

### Restore criteria

Restore the source shim only if:

- a supported source-consumer workflow fails after removal
- installed generic or cross-project contract tests regress
- the independent `makucut-keys` migration command is unavailable or fails
  metadata-only inspection
- packaging unexpectedly removes a generic keyrotator feature

### Never restore automatically

- secret access, `.env.*` reads, Keychain value reads, or provider API calls
- SSH sync, dashboard, backup, deployment, or provider-rotation execution
- the old keyrotator `makucut-keys` console entry
- cross-product source imports or `PYTHONPATH` loading
- real credentials, handoff codes, session tokens, or test secrets

## Human Decision

Requested decision:

- `APPROVE`: authorize a separate removal and release task that follows this
  plan, or
- `DEFER`: keep the source-only shim through the next decision point.

Removal must not be performed by this task. The coordinator should present this
decision request after reviewing the report and validation evidence.
