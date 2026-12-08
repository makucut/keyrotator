# makucut-keys Deployment Component Specification

Status: Product direction. This document defines the intended behavior. The
checked-out implementation may lag behind the security and transport model
described here.

Related context: [project README](../README.md).

## 1. Problem and Target Users

Makucut deployments need provider credentials for text, image, audio, and
infrastructure capabilities in several environments. Those credentials often
move through hand-maintained environment files, CI variables, shell commands,
deployment scripts, and remote hosts. This creates repeated opportunities to
copy a plaintext key into a repository, build artifact, deployment plan, log,
prompt, or chat message.

`makucut-keys` gives Makucut deployment operators a repeatable way to resolve
the credentials required by a deployment and configure supported secret sinks
without making plaintext values part of the deployment artifact.

### Target users

- Makucut release engineers configuring local, test, China, and international
  deployments.
- Platform operators rolling forward or rolling back an application
  deployment that depends on managed provider credentials.
- Makucut application developers who need to understand which logical
  credentials a profile requires without seeing their values.
- Security and operations reviewers who need metadata-only evidence of key
  provisioning, sink changes, verification, rotation, and rollback.

### Product outcomes

- A deployment can be described with a non-secret manifest.
- Operators can preview changes before changing provider keys or secret sinks.
- Supported providers rotate automatically, with manual provider-console
  creation reserved for providers without a safe lifecycle API or CLI.
- Secret values flow only through a secure keyrotator boundary.
- Every sink change can be verified from metadata and application health.
- A previously recorded deployment checkpoint can be restored when its
  underlying provider credentials still exist.
- Plans, logs, audit records, and repository files never contain plaintext key
  values or access codes.

## 2. Relationship to keyrotator and Local Worker

`makucut-keys` is a Makucut-affiliated deployment component built on
`keyrotator`. It is not the generic key-management product, and it does not
own the provider credential lifecycle.

The dependency direction is deliberate:

```text
Makucut deployment tooling -> makucut-keys -> keyrotator
Makucut Local Worker       -> keyrotator
```

`keyrotator` provides the shared primitives:

- provider-aware credential inventory and selection
- automatic rotation when a provider supports it
- secure local credential storage
- registered Agent identities with fixed credentials and scopes assigned at
  enrollment and stored by keyrotator
- policy-scoped direct access to a key by its key name
- single-key handoff-code issuance, expiry, use, and revocation
- secure `exec` or pipe delivery to a child process
- metadata and audit records
- compatibility discovery for consumers

`makucut-keys` uses those primitives to perform deployment-time work:

- read the Makucut deployment manifest
- authenticate itself and its deployment jobs as registered Agents
- select the requested deployment profile
- map logical capabilities to keyrotator source credentials
- plan provider rotation and secret-sink changes
- request values only inside a secure transfer boundary
- configure GCP Secret Manager, Cloudflare Worker secrets, and supported VPS
  secret storage
- verify the configured sinks and return non-secret evidence
- roll back to a recorded deployment checkpoint when possible

The Makucut Local Worker is part of the Makucut product. It consumes
`keyrotator` directly for its runtime credentials and must not depend on
`makucut-keys`. This keeps deployment-time provisioning out of the runtime
worker's installation, startup, health, and failure domains.

The two Makucut consumers share keyrotator interfaces and policy. They do not
share a process, package, plugin boundary, or runtime control path.

## 3. Deployment Model

`makucut-keys` follows a desired-state model. The input describes profiles,
logical source credentials, required capabilities, and target sinks. The input
contains references and policy, never credential values.

`makucut-keys` and each deployment job authenticate to keyrotator as a
registered Agent with a fixed credential and enrolled scope. The credential
remains in trusted local secret storage and is never embedded in the manifest,
plan, or deployment artifact. The manifest may name the intended Agent and
expected scope by non-secret references, but it cannot grant authorization that
the scope stored by keyrotator does not already provide.

### Agent identity and scope ownership

A human with local vault authentication enrolls each `makucut-keys` service and
deployment job as a registered Agent. Enrollment assigns the fixed credential
and its authorization scope. keyrotator stores both. The scope may cover a
personal key set, model or provider family, project, or all keys.

The caller never supplies, selects, or widens Agent scope. The manifest and
deployment job may identify an enrolled Agent by `agent_ref`, but keyrotator
resolves authorization from the scope stored for that credential. Normal calls
submit only the credential and a key selector. A selector outside the stored
scope fails closed. Changing scope requires a human-authenticated keyrotator
administration operation and is outside the `makucut-keys` plan and apply
surface.

When the manifest contains `policy_ref`, it is an expected-scope reference for
preflight and audit comparison. It is not an authorization input, and a
mismatch blocks the plan.

### Deployment profiles

Profiles are Makucut-specific configuration. The initial product profiles are:

| Profile | Purpose | Required isolation |
| --- | --- | --- |
| `local` | Developer workstation or local integration environment | Local sinks and local non-production credentials |
| `cn` | China deployment | China profile credentials and China serving sinks |
| `intl` | International deployment | International profile credentials and international serving sinks |
| `test` | Automated or disposable verification environment | Test-only sinks and credentials with no production write access |

Each profile is independently validated. A profile must not silently inherit
credentials or sinks from another profile. Shared definitions can be expressed
through the manifest's non-secret configuration, but the resolved plan must
show every source and sink used by that profile.

The manifest may bind a profile to a Makucut release, region, or service name
through opaque non-secret references. Profile names remain product
configuration and do not imply that all Makucut deployments have identical
providers.

### Manifest principles

- The manifest is suitable for source control.
- The manifest contains no plaintext provider keys, access codes, passwords,
  private keys, account identifiers, or tokens.
- Unknown fields that could carry secret values cause validation to fail.
- A field that appears to contain a credential is rejected before planning or
  applying changes.
- Secret values cannot be supplied through manifest environment expansion.
- References resolve to metadata in keyrotator or to a configured sink adapter.
- The resolved profile is immutable for the duration of one plan and apply
  operation.

### Product-level manifest example

The following is an illustrative schema. Identifiers are placeholders and are
not account names or real deployment resources.

```yaml
manifest_version: 1
deployment_ref: <opaque-deployment-reference>

profiles:
  intl:
    release_ref: <opaque-release-reference>
    execution:
      agent_ref: <registered-agent-reference>
      policy_ref: <keyrotator-policy-reference>
    sources:
      text-primary:
        provider_ref: <provider-reference>
        key_name: <keyrotator-key-name-placeholder>
        rotation_preference: automatic
      image-primary:
        provider_ref: <provider-reference>
        key_name: <keyrotator-key-name-placeholder>
        rotation_preference: automatic

    requirements:
      - capability: text-generation
        source: text-primary
      - capability: image-generation
        source: image-primary

    sinks:
      - adapter: gcp-secret-manager
        target_ref: <opaque-cloud-run-target-reference>
        bindings:
          TEXT_PROVIDER_API_KEY: text-primary
          IMAGE_PROVIDER_API_KEY: image-primary
      - adapter: cloudflare-worker-secrets
        target_ref: <opaque-worker-target-reference>
        bindings:
          TEXT_PROVIDER_API_KEY: text-primary
```

### Manifest schema

| Field | Meaning | Required behavior |
| --- | --- | --- |
| `manifest_version` | Version of the manifest contract | Unknown major versions fail closed |
| `deployment_ref` | Opaque deployment identity used in evidence | Must not contain an account ID or credential |
| `profiles` | Makucut deployment profiles | A command targets exactly one profile |
| `release_ref` | Opaque release or revision reference | Used to reject stale apply operations |
| `execution` | Non-secret Agent and expected-scope references | Resolve against an enrolled Agent and cannot assign or widen access |
| `agent_ref` | Registered deployment identity | Fixed credentials are resolved outside the manifest |
| `policy_ref` | Expected keyrotator scope reference | Must match scope stored at enrollment and never defines access |
| `sources` | Logical credential references | Resolve through keyrotator metadata and stored scope |
| `provider_ref` | Provider family selected through keyrotator | Must be discoverable before apply |
| `key_name` | Non-secret exact key selector | Direct access is allowed only when the stored Agent scope covers that key |
| `rotation_preference` | `automatic`, `manual`, or `forbidden` | Automatic wins when supported and stored scope permits |
| `requirements` | Capabilities required by the deployment | Every requirement must have a usable source |
| `sinks` | Desired secret destinations | Only built-in adapters are accepted |
| `adapter` | Fixed sink adapter name | Unknown adapters fail closed |
| `target_ref` | Opaque sink target reference | Adapter credentials remain outside the manifest |
| `bindings` | Sink name to logical source mapping | Duplicate or missing bindings fail validation |

### Source credential mapping

A logical source is a Makucut-facing alias such as `text-primary`. It maps to a
keyrotator provider reference, exact key name, and capability requirement. The
alias makes plans and audit records readable without exposing a credential.

A source is usable only when all of these conditions hold:

- keyrotator recognizes the provider and key name
- the registered deployment Agent is active
- the Agent's fixed credential is valid and the scope stored at enrollment
  authorizes the exact key and operation
- the selected credential is enabled for the deployment profile
- the provider capability is compatible with the manifest requirement
- automatic rotation is supported, or the plan explicitly marks a manual
  provisioning action
- the active transfer contract is compatible with `makucut-keys`

One source can feed more than one sink for the same profile. A sink can receive
multiple sources. Cross-profile source and sink reuse requires explicit
manifest configuration and must be visible in the plan.

## 4. Automatic and Manual Key Provisioning

### Automatic provisioning

Automatic provisioning is the default when a provider exposes an API or CLI
that can create, verify, and retire credentials.

An automatic rotation follows this product sequence:

1. Plan determines whether rotation is unnecessary, due, requested, or
   unsupported.
2. keyrotator creates a replacement credential without retiring the active
   credential.
3. A low-cost provider capability check verifies the replacement before it is
   attached to a sink.
4. `makucut-keys` stages the replacement in each selected sink.
5. The deployment activates the new secret version or configuration.
6. Verification checks sink metadata, deployment references, and application
   health.
7. The previous credential remains available for the configured rollback
   window.
8. keyrotator retires the previous credential only after the checkpoint is
   safe and the retention policy allows retirement.

Planning must not rotate merely because a profile was inspected. Apply performs
rotation only when the manifest policy and the requested operation call for it.
Repeated applies against the same desired state are no-ops.

### Manual provisioning

Manual provisioning is used only when the provider cannot create or retire
replacement credentials programmatically.

The plan marks the source as `manual-action-required` and provides enough
non-secret context for the operator to act:

- provider family and logical source alias
- required capability and deployment profile
- sink bindings that will consume the credential
- console destination text prepared by the provider adapter
- the secure ingestion command or authenticated local interface

The human creates the key in the provider console and provides it once through
the keyrotator secure intake or direct `exec` or pipe boundary. The value must
not be placed in a file, shell argument, shell history, deployment manifest,
chat message, issue comment, or CI variable.

After secure intake, apply resumes only when keyrotator reports the exact key
name as available and the provider capability check passes. A failed
verification leaves the plan incomplete and records only a failure category
and correlation ID.

If manual intake is interrupted or the value may have been exposed, the
operator rotates the credential again and starts a new plan.

## 5. Secret Transport and Sinks

### Secure transport path

The product-level transfer path is:

```text
keyrotator credential store
  -> stored Agent scope and exact key name
       or authorized single-key handoff code
  -> keyrotator exec or authenticated pipe
  -> fixed sink adapter in memory
  -> target secret sink
```

`makucut-keys` must use keyrotator interfaces for source credentials. It must
not read provider credential files, Keychain entries, local `.env` files,
keyrotator databases, or plaintext backups directly.

When handoff delivery is selected for a concrete source key, keyrotator issues
a separate opaque, high-entropy code bound to that key's identity. These
handoff codes are keyrotator access codes. An authorized human or Agent can
issue a code when the intended recipient should not know the key name, provider,
or profile. The recipient submits only the code to keyrotator and receives the
current active value for the bound key without double enrollment. The code
cannot retrieve another key. The default lifetime is eight hours, and the code
is reusable until expiry or revocation. Expired codes return an explicit expiry
error.

The handoff code is a temporary capability bound to one key. It is separate
from the fixed Agent scope, cannot modify or extend that scope, and does not
change which keys the redeeming process may select in normal Agent-authenticated
calls.

The handoff code is delivered through a secure local channel. It is never
printed, committed, attached to a plan, or transmitted through chat. An apply
operation that uses a handoff code and outlives it stops at the next transfer
boundary and requires a newly issued code for the same concrete source key. If
rotation has created a replacement key with a new identity, direct access must
use the replacement key name, or handoff delivery requires a code bound to that
replacement.

For normal Agent-authenticated operation, the deployment job requests values
through keyrotator using the key selector allowed by its stored enrollment
scope. That path does not require a separate per-key grant. It uses only
keyrotator access interfaces and never reads the underlying storage directly.

When the target contract supports `exec` or a pipe, the sink adapter receives
the value without placing it in command arguments or an Agent-visible output
stream. Direct value retrieval is a compatibility path for consumers that
require the content, and `makucut-keys` itself uses the narrowest available
transport.

### Sink adapter model

Sink adapters are a fixed, versioned set owned by the product. They share one
metadata-only lifecycle:

- discover whether the target exists and is accessible
- validate target policy and required permissions
- produce a redacted change plan
- receive a value through a secure boundary
- write or update the sink atomically when the sink supports it
- verify the resulting secret reference or version
- describe whether a previous sink state can be restored

Adapters return metadata, status, and opaque version references. They never
return plaintext values to the orchestration layer. Adapter-specific account
identifiers stay in operator or runtime configuration outside the deployment
manifest.

This is not an open plugin ecosystem. There is no third-party runtime plugin
API. Adding a sink type requires product review, a stable adapter contract,
security tests, and a release of `makucut-keys`.

### Initial sink targets

| Sink | Write behavior | Verification | Rollback behavior |
| --- | --- | --- | --- |
| GCP Secret Manager | Create or update a secret reference and add a version | Read version metadata and confirm the deployment references the selected version | Re-enable or redeploy a retained prior version when policy permits |
| Cloudflare Worker secrets | Write the secret binding used by the target Worker and activate the intended deployment revision | Confirm the Worker revision and run a metadata-only health check | Redeploy a known prior revision when a prior value or immutable version remains available |
| Secure VPS-managed storage | Atomically update a service-owned credential location with restricted permissions | Verify ownership, mode, reference, service reload, and health without printing content | Restore the prior protected sink state, then reload and verify |

For GCP Secret Manager, plans and audit records use opaque resource references
and version numbers. For Cloudflare Worker secrets, the adapter must not assume
that a written value can be read back. It must expose rollback limitations
before apply. For VPS storage, the adapter must prohibit values in remote
command arguments and must avoid leaving temporary copies after an interrupted
write.

## 6. Dry-run, Apply, Verification, and Rollback

### Plan

`plan` is a dry run. It may read keyrotator metadata and sink metadata, but it
does not reveal or persist plaintext values and does not change provider
credentials or sinks.

The plan performs these checks:

- parse and validate the manifest
- resolve exactly one profile
- verify exact key selectors, stored Agent scope, and provider capabilities
- determine whether automatic rotation is needed or supported
- identify manual provisioning actions
- validate sink adapters, target references, and permissions
- compare desired sink references with current metadata
- detect drift from the release or checkpoint named by the manifest
- calculate a content digest for the non-secret plan

Each planned action has one status:

| Status | Meaning |
| --- | --- |
| `unchanged` | Desired source and sink metadata already match |
| `create` | A new key or sink reference is needed |
| `rotate` | A replacement provider credential is needed |
| `write` | A sink value or binding must be created |
| `update` | An existing sink version or binding must change |
| `manual-action-required` | The operator must provision a provider key |
| `blocked` | A permission, compatibility, policy, or dependency prevents apply |

Plan output contains the profile, deployment reference, source aliases,
provider families, capability names, rotation status, sink adapter, target
alias, action status, reason category, and plan digest. It never contains a key
value, a full or partial key fingerprint, an access code, or a sink credential.

### Apply

`apply` is an explicit operation that consumes a current plan digest and runs as
the registered deployment Agent. keyrotator authorizes the deployment
operation, exact keys, and requested actions from the stored enrollment scope.
The product does not require a second per-key grant or a multi-stage human
approval ceremony. A single-key handoff code is used only when its anonymous
delivery property is needed.
The fixed credential identifies the deployment job, keyrotator resolves its
scope from enrollment, and neither the command nor the API request can supply
or widen a scope.

Apply rejects a plan when the manifest, release reference, keyrotator
compatibility, or sink metadata has changed. It then requires a new plan.

The apply sequence is:

1. Acquire a deployment lock for the profile and deployment reference.
2. Revalidate the plan digest and all preconditions.
3. Provision or rotate provider credentials through keyrotator when planned.
4. Create a checkpoint containing metadata-only prior and desired references.
5. Request each value through keyrotator under the stored Agent scope by exact
   key selector, or issue a source-bound handoff code when the receiving sink
   process must not know the key name, then transfer the value to one sink
   adapter through `exec`, a pipe, or another authenticated in-memory boundary.
6. Stage sink changes where the target supports staging.
7. Activate the intended deployment revision or secret references.
8. Continue only when each sink write completes.

Cloud sinks do not provide one transaction across provider, deployment, and
secret storage. Apply therefore records progress after every binding. A failure
reports completed, failed, and untouched bindings without exposing values. A
retry resumes from the checkpoint and does not create duplicate credentials or
sink versions.

### Verify

`verify` checks that the deployment can consume the configured secrets. It does
not retrieve their plaintext values.

Verification includes:

- keyrotator reports the registered Agent and stored enrollment scope as active
- the stored enrollment scope still authorizes the intended key selector
- keyrotator reports the intended source as enabled
- the sink reports the expected secret reference or active version
- the application deployment references the expected version or deployment
  revision
- ownership and permissions pass for VPS-managed storage
- a bounded capability probe succeeds through the deployed application
- no plan or audit record contains a value or access code

Verification output is metadata-only and machine-readable. A failed probe
distinguishes configuration drift, missing secret version, permission failure,
provider capability failure, and application health failure.

### Rollback

A successful plan or apply creates a checkpoint before changing external state.
The checkpoint contains source aliases, provider references, sink references,
version or revision identifiers, the plan digest, and redacted evidence.

`rollback` targets a checkpoint and performs these actions:

1. Validate that the checkpoint belongs to the selected deployment and profile.
2. Confirm every provider credential needed by the checkpoint still exists.
3. Confirm the target sink supports restoration of the recorded state.
4. Restore prior secret versions or bindings through the same sink adapters.
5. Reactivate the prior deployment revision or configuration.
6. Verify the restored state with metadata and a capability probe.

Rollback cannot restore a provider key that has already been revoked. If a sink
never retained the previous value or version, the plan must mark that rollback
path as unavailable before apply. In those cases the operator can provision a
fresh key and roll forward with a new plan.

Rollback is idempotent. Repeating it against the same checkpoint produces
`unchanged` actions once the prior state is active.

### Audit and evidence

Audit records are append-only metadata at the product level. They connect the
manifest, plan, checkpoint, provider action, sink action, verification, and
rollback without containing credential content.

Each event records:

- event and correlation identifiers
- registered Agent, policy reference, and operation
- deployment reference, profile, and release reference
- source alias, provider family, and rotation decision
- sink adapter, target alias, and before or after version reference
- plan digest and checkpoint identifier
- result, error category, and timestamps

The evidence package for a completed apply contains the plan digest, checkpoint
identifier, action statuses, sink version or revision references, and
verification outcomes. It excludes key values, access codes, sink credentials,
and account identifiers. Missing or expired evidence is reported explicitly
rather than reconstructed from inference.

## 7. Security and Threat Model

### Protected assets

- provider API keys and other credential values
- fixed Agent credentials
- single-key handoff codes and current-build temporary grants
- sink credentials and operator session credentials
- deployment integrity and release references
- metadata and evidence that reveal which credentials a deployment uses

### Security invariants

- Plaintext values never appear in the manifest, repository, plan, build
  artifact, command arguments, shell history, audit event, issue comment, task
  record, chat, or Agent prompt.
- `makucut-keys` reads provider credential content only through keyrotator.
- Agent scope is assigned only at human-authenticated fixed-credential
  enrollment and is stored by keyrotator.
- Normal Agent calls submit only the credential and key selector. A caller
  cannot supply, replace, or widen scope through a manifest, command, API
  request, or deployment job.
- Direct access by key name is allowed only within the stored Agent scope for
  the exact key and operation.
- A single-key handoff code is a temporary capability separate from the fixed
  Agent scope.
- Every sink adapter uses a fixed, reviewed transport path.
- Plans and audit records use aliases and opaque references.
- Access codes and temporary grants can be revoked without changing a
  deployment manifest.
- Provider replacement is verified before the old credential is retired.
- Apply and rollback are idempotent and record checkpoint evidence.
- Any suspicious value in command output stops the operation.

### Threat analysis

| Threat | Product control | Residual risk |
| --- | --- | --- |
| Key copied into Git or a deployment manifest | Non-secret manifest validation and value-pattern rejection | An operator can still bypass the tool and edit files directly |
| Key printed in logs, CI, or chat | Metadata-only output, fixed adapters, output filtering, no chat transfer | Local process compromise can observe memory or inherited descriptors |
| Key exposed through shell history or process arguments | Secure `exec`, pipe, or intake path that avoids command arguments | A custom child process can deliberately print a received value |
| Handoff code stolen | High-entropy code bound to one source key, secure local delivery, expiry, explicit revocation | The holder can retrieve the bound key until expiry or revocation, but cannot retrieve another key |
| Fixed Agent credential stolen | Registered identity, stored scope, explicit revocation, metadata-only audit | The holder can access keys allowed by that Agent scope until the credential is revoked |
| Provider key leaked | Inventory, replacement-first rotation, sink update, retirement | Detection depends on provider and operator workflow |
| Sink over-permission | Adapter preflight and least-privilege sink credentials | Misconfiguration can expose a larger sink scope |
| Caller attempts to widen Agent scope | keyrotator accepts only the credential and key selector, then authorizes from stored enrollment scope | A compromised credential retains the access assigned to that Agent until revoked |
| Cloudflare secret cannot be read back | Plan states rollback limitations before apply | Some failed changes require roll-forward recovery |
| VPS root compromise | Restricted ownership, atomic writes, secure transport, external audit | A compromised host can access values available to the service |
| Local workstation compromise | Avoid plaintext artifacts and reduce Agent exposure | Strong isolation from local administrators is out of scope |
| Stale plan applied after configuration drift | Plan digest, release reference, and apply-time revalidation | External drift after the final check can still race the change |
| Audit evidence becomes a second secret store | Strict metadata schema and output scanning | Independent observers must preserve the audit system |

Sink-side encryption and provider authorization remain the responsibility of
the target platform. `makucut-keys` does not claim to protect a credential from
an administrator who controls the trusted keyrotator store or the runtime
environment where the credential is consumed.

### Incident response

When suspected disclosure occurs, the operator must stop provisioning, revoke
affected Agent credentials, handoff codes, and temporary grants, rotate affected
provider keys, replace affected sink versions, verify deployments, and review
metadata-only audit records for the affected profile and source aliases. Any
suspected value must be removed from the reporting channel without being copied
into another record.

## 8. Product-Level CLI and API Surface

The command names below are product interfaces. They are not an implementation
commitment for the current checkout.

```text
makucut-keys inventory --manifest <path> --profile <profile> [--json]
makucut-keys plan      --manifest <path> --profile <profile> [--json]
makucut-keys apply     --manifest <path> --profile <profile> \
                       --plan-digest <digest> [--json]
makucut-keys verify    --manifest <path> --profile <profile> \
                       [--checkpoint <id>] [--json]
makucut-keys rollback  --manifest <path> --profile <profile> \
                       --checkpoint <id> [--json]
makucut-keys status    --deployment <reference> --profile <profile> [--json]
```

### Command contract

- `inventory` reports manifest requirements and keyrotator availability without
  revealing values.
- `plan` returns a redacted action list and plan digest.
- `apply` accepts only a current digest and records a checkpoint before changing
  external state.
- `verify` returns metadata and bounded probe results.
- `rollback` restores a named checkpoint when all prerequisites still exist.
- `status` reports the last plan, checkpoint, verification, and apply outcome.

Machine-readable output has a stable schema and uses aliases or opaque
references. Human-readable output uses the same information. Neither format
contains a credential value or access code.

Every command and deployment job authenticates as a registered Agent. Fixed
credentials are resolved from trusted local secret storage and are not accepted
as command arguments, manifest fields, or chat input. keyrotator resolves the
Agent scope from fixed-credential enrollment. Normal calls submit only the
credential and key selector. No command, API field, manifest setting, or
deployment job can submit, replace, or widen that scope.

The API equivalent uses the same operations and idempotency keys. Long-running
apply operations return an operation identifier and emit metadata-only progress
events. Cancellation stops new bindings and leaves the latest checkpoint
available for rollback or roll-forward recovery.

### keyrotator integration contract

`makucut-keys` requires these product capabilities from generic keyrotator:

- capability and compatibility discovery
- registered Agent authentication, policy evaluation, and revocation
- provider and key-name inventory
- automatic rotation support
- policy-scoped direct retrieval by exact key name
- single-key handoff-code issuance, redemption, expiry, and revocation
- secure `exec` or authenticated pipe delivery
- metadata-only transfer and rotation events

The registered Agent normally requests a key by name within the scope stored
for its fixed credential. Normal calls submit only the credential and key
selector, and keyrotator rejects any attempt to supply or widen authorization
scope.
For anonymous one-key delivery, keyrotator binds a temporary handoff code to one
concrete key and returns that key's current active value when the code is
submitted. The recipient supplies only the code and does not repeat the key
name, provider, or profile. The response does not expose another key. Codes
default to eight hours and remain reusable until expiry or revocation. A
handoff code is separate from and neither extends nor replaces the fixed Agent
scope.

The current keyrotator build may expose per-profile and per-provider temporary
grants as a compatibility bridge. `makucut-keys` can use that bridge only
through the same metadata-only planning and secure `exec` boundary. The bridge
is versioned and does not change the target access-code model.

If a required compatibility feature is absent, `makucut-keys` fails closed with
an unsupported-version diagnostic. It must not fall back to direct file reads,
plaintext environment export, dashboard retrieval, or interactive key paste.

## 9. Scope Boundaries

### In scope

- non-secret Makucut deployment manifests
- Makucut profile resolution for `local`, `cn`, `intl`, and `test`
- logical capability and source credential mapping
- automatic and manual provider provisioning workflows
- keyrotator access-code, temporary-grant, and secure `exec` integration
- registered Agent authentication, fixed credentials, stored scope,
  selector-based access, and single-key handoff integration
- fixed sink adapters for GCP Secret Manager, Cloudflare Worker secrets, and
  secure VPS-managed storage
- inventory, plan, apply, verify, status, checkpoint, and rollback product flows
- metadata-only audit and operator evidence
- generic keyrotator compatibility negotiation

### Out of scope

- a Makucut runtime worker or a replacement for Makucut Local Worker
- execution of creative, generation, inference, or media jobs
- provider request routing or model selection at runtime
- application source changes required to consume a secret reference
- provisioning or administration of the underlying cloud infrastructure
- assigning or widening Agent scope from a manifest, command, API request, or
  deployment job
- an open third-party plugin ecosystem
- a plaintext secret retrieval endpoint hosted by `makucut-keys`
- storing provider values in deployment artifacts
- making Makucut Local Worker depend on `makucut-keys`

The product succeeds when an operator can move a Makucut profile from a
validated plan to an applied, verified secret sink configuration without
placing a key value in a deployment artifact, and can perform the same checks
during rollback.

## 10. Open Questions

These questions must be resolved during implementation design without changing
the product boundaries above:

1. Where are manifests, plans, checkpoints, and compatibility metadata stored,
   and which parts belong in the Makucut repository?
2. What exact versioned API contract will generic keyrotator expose for
   registered Agent authentication, capability discovery, policy-scoped
   key-name retrieval, single-key handoff issuance and redemption, secure
   execution, and audit?
3. What secure local intake flow should manual provider keys use when the
   provider has no automation API?
4. Which Cloudflare Worker revisions retain enough secret state to support a
   reliable rollback, and which failures require roll-forward recovery?
5. What is the canonical secure VPS storage mechanism across supported service
   managers and operating systems?
6. How should an apply with several sinks report partial completion while
   preserving idempotent retry and rollback?
7. What minimum provider-key retention window should automatic rotation use
   before retirement, and how does that window interact with deployment
   verification?
8. When a handoff-code delivery path legitimately outlives the eight-hour
   default, how should it request and deliver a fresh code without persisting
   it in plans, checkpoints, logs, or task evidence?
9. Which metadata-only audit store provides the required retention and reviewer
   access without becoming a second credential-distribution channel?
