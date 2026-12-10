# keyrotator Product Specification

Status: Product definition for implementation and review

This document defines the standalone, generic `keyrotator` product. It is
independent of any deployment that consumes it. The existing
[README](../../README.md) describes the current implementation. This
specification defines the intended product behavior when implementation and
documentation differ.

## 1. Problem And Target Users

API keys and other access tokens are routinely copied into repositories,
`.env` files, deployment artifacts, CI settings, shell history, agent prompts,
logs, and chat messages. Those copies outlive the immediate task, spread across
machines, and are often invisible to the person responsible for rotating them.
Provider consoles can create and revoke credentials, but the local lifecycle
around those credentials is usually manual and inconsistent.

Agents expose the problem more directly. An agent may need several provider
keys during one task. Requiring a human to approve every retrieval interrupts
the task and pressures users to place broad credentials in agent-accessible
files. Allowing every agent to enumerate every secret creates a different risk:
a single compromised agent identity can read unrelated personal, provider, or
project keys.

`keyrotator` is primarily Agent-facing local secret lifecycle and access
infrastructure. It gives registered agents and applications an authenticated,
policy-bound way to use secrets without placing plaintext values in their
workspace, prompts, output, or configuration. A short-lived handoff capability
covers recipients that are not registered agents.

The target users are:

| User | Primary need |
| --- | --- |
| Local human operator | Authenticate once per sensitive operation and retain control of storage, policy, rotation, backup, and recovery |
| Registered Agent | Use a fixed credential and long-lived policy to access allowed keys without a human grant for every request |
| Application or automation | Consume a known key through a registered identity or receive one-key access through a handoff code |
| Provider operator | Prefer automatic rotation and perform manual key creation only when the Provider has no safe lifecycle interface |
| Security reviewer | Inspect metadata-only inventory, policy, access, rotation, and audit evidence |
| Downstream deployment product | Build deployment-specific workflows on the generic keyrotator interfaces |

The primary trust boundary is one operating-system user on one local machine.
The product can synchronize with another trusted machine, but its security
claims do not extend to a compromised host, operating-system account, or
administrator session.

## 2. Product Principles And Non-Goals

### Product principles

1. **Agent-facing, identity-bound access.** Every registered Agent has one fixed
   credential and an explicit long-lived authorization scope. An authorized
   principal assigns it during credential enrollment, and keyrotator stores it
   as server-side/local policy. Normal access requests carry only the fixed
   credential and key selector. Agents cannot submit, self-declare, override,
   or widen scope.

2. **Human authentication for privileged vault operations.** A local human
   authenticates before sensitive operations such as changing policy, creating
   or deleting keys, importing a manually created replacement, issuing a
   handoff code directly, or changing backup and synchronization settings.

3. **Selectors do not grant access.** A known key name, label, or other
   selector identifies a key. Direct content access still requires a valid
   Agent credential and a policy that permits access to that key.

4. **No plaintext persistence.** Secret values are stored in the operating
   system Keychain or an equivalent encrypted-at-rest store. They must not be
   persisted in repositories, `.env` files, deployment artifacts, dashboards,
   prompts, command arguments, logs, telemetry, audit records, or task systems.

5. **Provider-aware lifecycle.** Automatic rotation is preferred whenever an
   official Provider API or CLI can safely create, validate, activate, and
   revoke credentials. Human key creation is a fallback for Providers without a
   supported lifecycle interface.

6. **One bounded handoff capability.** A handoff code is a high-entropy,
   opaque bearer capability issued for exactly one concrete key. The recipient
   supplies only the code and receives that key's current active value.

7. **Secure execution first.** `exec` injects the selected secret into a child
   process with a minimal environment. Direct content retrieval exists for
   agents, tools, and applications that truly require the value in memory.

8. **Local simplicity.** The product should remain understandable and operable
   by one person. It should not add approval ceremonies that consume time
   without materially changing the local threat model.

9. **Metadata is open to authorized readers, secret content is not.**
   Inventory, policy, rotation, handoff, and audit surfaces expose identifiers
   and status. They do not expose stored secret values or handoff codes.

10. **Reversible rotation.** A replacement must be stored and verified before
    the previous credential is retired. The previous credential remains
    available for rollback until the new path is proven.

### Non-goals

- General enterprise secret management, multi-tenant administration, or team
  approval workflows.
- Strong defense against root compromise, malware in the same user session, or
  a compromised operating system.
- Automatic rotation for Providers that offer no safe lifecycle mechanism.
- A hosted plaintext secret service or a browser-visible secret API.
- A plugin marketplace, third-party extension catalog, or arbitrary remote
  policy execution.
- Per-key or per-domain scopes on handoff codes. Policies can span keys, but an
  issued handoff code remains bound to one concrete key.
- Business routing, deployment profiles, provider allowlists, or application
  topology owned by downstream products.
- Replacement of provider-side permission design, billing controls, or account
  recovery.

## 3. Key Lifecycle And Automatic/Manual Rotation

### Inventory and selectors

Every managed secret has a stable local key identity and non-secret metadata.
Inventory should include:

- key identifier, canonical key name, and display label
- Provider and credential type
- environment variable or consumer contract used to inject it
- enabled state
- storage location type, without secret content
- creation and rotation timestamps
- next due date and rotation status
- provider rotation capability
- validation method and last result
- backup and synchronization status
- current lifecycle state

An Agent may list non-secret inventory metadata and use a known key name as a
selector for an authorized operation. A selector is only a lookup mechanism.
Providing a selector does not authenticate the caller, grant permission, or
allow a handoff recipient to choose a different key.

### Provider capability classes

| Capability | Behavior |
| --- | --- |
| Automatic | Use an official API or CLI to create, validate, activate, and revoke credentials |
| Assisted | Prepare the workflow, but a human performs one provider-side action |
| Manual | A human creates and removes the replacement in the Provider console |

If a Provider exposes a safe official lifecycle API or CLI, the product should
use it. Screenshot automation, unofficial browser-session automation, and
third-party credential-handling binaries do not qualify as automatic Provider
support.

### Automatic rotation

Automatic rotation follows this sequence:

1. Resolve the managed key and determine whether rotation is due, requested,
   failed, or required because of suspected exposure.
2. Create a replacement through the Provider's supported lifecycle interface.
3. Store the replacement in Keychain before it is used.
4. Validate the replacement with a Provider or configured consumer check.
5. Activate the replacement in the local access path.
6. Propagate it through configured backup, synchronization, and consumer
   targets.
7. Verify that the consuming process or application works.
8. Retain the previous credential for a bounded rollback window.
9. Revoke the previous credential after successful verification.
10. Record metadata-only lifecycle and audit evidence.

Activation must be atomic from a consumer's perspective. A failed creation,
storage, validation, propagation, or verification step leaves the previous
active key usable and reports the failure. The product must never destroy the
last known working credential before its replacement succeeds.

### Manual fallback

Human work is mainly fallback creation of a replacement key when the Provider
cannot create one programmatically. The product should provide:

- the exact Provider and key identity requiring action
- a console link or other non-secret Provider location
- the reason automatic rotation is unavailable
- a local authenticated intake for the replacement value
- automatic validation, storage, activation, and cleanup after intake

The operator creates the key once and submits it through an authenticated local
channel. The value must not be pasted into an agent conversation, task record,
repository, deployment file, or command argument.

### Failure and rollback states

The product must support an explicit rollback before the old credential is
revoked. Rotation status should distinguish at least `current`, `due`,
`overdue`, `rotating`, `validation-failed`, `manual-action-required`,
`rollback`, and `compromised`.

A suspected leak is an urgent state that can trigger immediate replacement and
revocation without waiting for the normal due date.

## 4. Access-Code Model And 8-Hour Default TTL

### Authorization before issuance

There are two supported issuers for a handoff code:

1. An authenticated local human.
2. A registered Agent whose fixed credential is valid and whose long-lived
   policy permits access to the exact key.

Every registered Agent has one fixed credential and an explicit long-lived
policy. An authorized principal assigns the scope during credential enrollment.
keyrotator stores it as server-side/local policy and returns it only through
authorized admin APIs for management. The scope may cover a personal key set,
one model or Provider family, one project, or all keys. These policy scopes
decide which keys an Agent can select, retrieve, execute, or hand off. They are
not encoded into a handoff code.

Normal access requests carry only the fixed Agent credential and key selector.
An Agent cannot submit, self-declare, override, or widen its scope. Any scope
change requires an authorized principal and metadata-only audit evidence.
Requests that include an Agent scope field must be rejected rather than
normalized or silently ignored.

A known key name is only a selector. An Agent can use it for direct access only
when the Agent credential is valid and policy permits that concrete key. An
issuer can create a handoff code only for that same concrete key. Neither a
selector nor a broader policy grants access through a code to any different
key.

### Access-code contract

A handoff code is a high-entropy, opaque, local bearer capability for exactly
one managed key identity.

- keyrotator generates the code from a cryptographically secure random source.
- The code record binds the code to one concrete key identity.
- The code does not encode or reveal a key name, Provider, profile, project,
  domain, or business routing value.
- The recipient supplies only the code.
- The recipient does not need to know or provide the key name, Provider,
  profile, or other selector.
- Redeeming the code returns the bound key's current active credential by
  default.
- If the bound key rotates, the code resolves the same key identity and returns
  its current active value until the code expires or is revoked.
- The code cannot access any other key, including another key from the same
  Provider, policy, project, or profile.
- The default lifetime is eight hours from issuance.
- The code is reusable for multiple `exec` or `get` requests during its
  lifetime.
- An authenticated human or authorized Agent can revoke the code before
  expiry.
- The recipient does not need separate Agent enrollment to redeem a code.
- Audit records store the bound key identity, issuance and expiry times, status,
  and last-use metadata, but never the plaintext code or retrieved key value.

The eight-hour default is intentionally permissive enough for a normal Agent
work session. A local operator may configure a shorter default or a maximum
lifetime for a managed installation. Expiration must be explicit and visible to
the caller.

### Intended interaction

1. A human or authorized Agent identifies the exact key needed for a task.
2. keyrotator verifies the issuer's identity and permission for that key.
3. keyrotator issues a high-entropy code and stores only the code binding and
   metadata needed for validation.
4. The issuer transfers the code to the recipient through a secure local
   channel.
5. The recipient calls `exec` or `get` with only the code.
6. keyrotator validates the code, resolves the bound key identity, loads that
   key's current active value, and either executes the command or returns the
   content.
7. The recipient avoids writing the code or secret value to durable plaintext.

The receiver label is optional advisory metadata. It does not cryptographically
bind the code to an Agent identity, process, device, or business domain. The
local code record enforces the key binding.

### Threat model for handoff codes

Anyone who obtains a valid code can use it through the local keyrotator context
to read or execute with the one bound key until the code expires or is revoked.
The code does not grant access to any other key.

This means:

- Logs, prompts, command arguments, screenshots, task records, and chat are
  unsafe places to retain a handoff code.
- Forwarding a code gives the next holder the same capability until expiry or
  revocation.
- Per-key binding limits onward access, but it does not protect the bound key
  after the code is exposed.
- Revoking a code blocks further access through that capability. It does not
  rotate or revoke the underlying key.
- A newly issued code remains tied to the same key identity even if that key's
  value later rotates.
- A compromised local user account can potentially access Keychain items,
  running processes, or authentication state. Defending against that level of
  compromise is outside the product's strong-security claim.

The product should make issuance, transfer, revocation, and expiry visible and
simple. It should not add a multi-step human approval ceremony around every
handoff code use.

### Access-code errors

Stable error identifiers should let agents respond without parsing prose:

| Error | Meaning |
| --- | --- |
| `ACCESS_CODE_INVALID` | The supplied value is not a known handoff code |
| `ACCESS_CODE_EXPIRED` | The code existed but its TTL has elapsed |
| `ACCESS_CODE_REVOKED` | The code was explicitly revoked |
| `ACCESS_CODE_KEY_UNAVAILABLE` | The bound key is disabled, deleted, or has no active credential |
| `ACCESS_CODE_KEY_UNRESOLVED` | The local binding cannot resolve a unique managed key |

Errors must not echo the code or any secret content.

## 5. Agent Consumption And Application Consumption

### Registered Agent flow

The Agent CLI is a first-class consumer. An authorized principal authenticates,
enrolls the Agent's fixed credential, and assigns its long-lived policy scope.
The Agent cannot choose, submit, override, or widen that scope. Normal requests
after enrollment follow this path:

1. Present the Agent's fixed credential without submitting or widening scope.
2. Run `inventory --json` to inspect key identity, Provider, enabled state,
   policy compatibility, and rotation status without reading values.
3. Select the exact key required for the task by its known key name or another
   metadata selector.
4. Directly use `exec` or `get` when policy permits that key.
5. For another consumer, issue a one-key handoff code only when policy permits
   access to that key.
6. Prefer `exec` so the command receives the value without exposing it to the
   Agent context.

The Agent credential and policy are reusable across requests. No human grant is
needed for every key or domain. Policy changes, credential rotation, and
sensitive vault changes are explicit authorized-principal administrative
actions.

Agent credentials and handoff codes are sensitive. They must be delivered
through secure local channels and must not be placed in repositories, prompts,
logs, shell history, command arguments, or task records.

### Preferred execution

`exec` should:

- authenticate a registered Agent and authorize the selected key, or validate a
  one-key handoff code
- read the current active secret inside the keyrotator process
- create a minimal child environment
- add only the selected secret and required process variables
- invoke the requested command
- scan captured output for exact and common encoded forms of the secret
- suppress unsafe output rather than recording it in audit logs

The consuming command should not need access to the full parent environment or
unrelated Keychain entries.

### Direct content retrieval

`get` returns the current active content of one authorized key to the calling
process. It supports two access paths:

- a registered Agent credential plus policy permission for a key selected by a
  known key name
- a one-key handoff code supplied without a key name

Direct retrieval exists for Agent tools and application SDKs that genuinely
require the value in memory. It must:

- require a valid Agent credential and policy permission, or a valid handoff
  code
- return only the authorized key
- expose the value only on the selected retrieval channel
- keep values out of status messages, diagnostics, errors, and logs
- keep values out of audit records
- warn callers when a non-private terminal or captured output stream is used

Agents should treat direct retrieval as an exception and use `exec` whenever
the consuming command can accept an environment variable.

### Application CLI and SDK flow

Applications may consume keyrotator through a command-line interface or SDK.
The integration contract supports:

- registered-identity authentication for direct access to policy-permitted keys
- accepting a single-key handoff code without Agent enrollment
- listing authorized non-secret inventory metadata
- issuing a handoff code only when the application identity and policy allow it
- executing a child process with the selected secret
- retrieving the current active secret into process memory when necessary
- returning stable keyrotator errors without partial secret data

An application SDK must not cache secrets in files, local storage, telemetry, or
dashboard state. If it keeps a value in memory for the lifetime of a client, it
should minimize that lifetime and avoid serializing the value.

Deployment systems may use keyrotator as their local lifecycle control plane,
but deployment templates and runtime artifacts must receive secrets through an
encrypted runtime secret mechanism. They must not contain provider key values
or plaintext handoff codes.

### Dashboard role

The local dashboard is an operator surface for health and lifecycle work:

- inventory and rotation status
- Provider capability and manual-action status
- key enablement
- Agent registration, credential status, and policy metadata
- rotation requests and validation results
- handoff-code issuance, expiry, revocation, and metadata-only activity
- backup and synchronization status
- links to Provider consoles

The dashboard must not expose a plaintext key read endpoint. Sensitive writes
require local human authentication. Manual replacement intake is a write-only
flow. The submitted value goes directly into encrypted storage and is not
rendered back to the page.

## 6. Security And Threat Model

### Security invariants

1. Provider secret values are stored encrypted at rest by the operating-system
   Keychain or an equivalent approved encrypted store.
2. No supported interface persists provider key values or handoff codes in
   plaintext.
3. Human authentication is required for sensitive vault administration and for
   code issuance performed directly by a human.
4. Every registered Agent has one fixed credential and a long-lived policy scope
   assigned by an authorized principal at credential enrollment and stored by
   keyrotator as local policy.
5. A key selector is used only after authentication to identify a requested
   key. It does not grant content access.
6. Direct access requires a valid Agent credential and policy permission for
   the exact key.
7. A handoff code is bound to exactly one concrete key and cannot select or
   access another key.
8. A handoff code expires after its TTL and can be revoked.
9. Redeeming a handoff code returns the bound key's current active value.
10. Dashboard, inventory, rotation, handoff, audit, backup, and sync metadata
    never contain secret values or plaintext access codes.
11. Audit records contain actor or Agent identity, action, bound key metadata,
    result, time, and reason, never secret content.
12. `exec` uses a minimal environment and redacts unsafe output.
13. A failed rotation preserves the last verified working credential.
14. Cross-machine synchronization uses authenticated, encrypted transport.
15. Provider automation uses official lifecycle interfaces and least-privilege
    operator credentials.

### Threats addressed

- Provider credentials copied into repository files, `.env` files, deployment
  manifests, or build artifacts.
- Provider credentials entering agent prompts, tool output, shell history, or
  logs.
- Keys remaining valid after use because rotation is manual or forgotten.
- Agents receiving the full parent environment and unrelated secrets.
- A broad or compromised Agent identity reading keys outside its assigned
  personal, Provider, or project policy.
- A handoff code selecting a different key after issuance.
- Per-key or per-domain human grant fatigue causing users to weaken controls or
  share broad credentials.
- Stale credentials surviving longer than the Provider and operator expect.
- Lost local credentials when no encrypted backup exists.

### Threats partially addressed

- Handoff-code transfer. Expiry, revocation, and one-key binding limit exposure,
  but anyone who receives a valid code can use the bound key until it ends.
- Agent credential compromise. A fixed credential enables smooth automation
  but concentrates access according to its long-lived policy. Narrow policy and
  credential rotation reduce the impact.
- Agent output leakage. Exact and encoded-value scanning reduces accidental
  exposure in captured output, but it cannot guarantee detection of arbitrary
  secret transformations.
- Backup and synchronization. Encryption protects stored and transmitted data,
  but recovery depends on the security of the destination and its operator.

### Out of scope

- Root or administrator compromise.
- Malware already running as the same operating-system user.
- Kernel, hypervisor, Keychain implementation, or hardware compromise.
- A hostile Provider that already holds the credential.
- Side-channel extraction from a process that legitimately receives a secret.
- Enterprise multi-user policy enforcement and regulatory retention modeling.

Local-machine compromise is not defeated by more human handoffs. The product
should state this boundary clearly instead of implying protection it cannot
provide.

## 7. CLI/API Surface At Product Level

Command names are part of the product vocabulary. Exact flags and output
schemas can evolve, but every interface must preserve the authorization and
security invariants above.

### Human authentication and Agent identity

| Surface | Purpose |
| --- | --- |
| `auth login` | Authenticate the local human for privileged vault operations |
| `auth status` | Show human authentication and session state |
| `agents register` | Authenticate the authorized principal, enroll a fixed Agent credential, and assign its local policy scope |
| `agents list` | List Agent names, credential status, and policy metadata |
| `agents policy show` | Return an Agent's stored personal, Provider/model, project, or all-key policy through the authorized admin API |
| `agents policy set` | Change stored policy after authorized-principal authentication and record audit evidence |
| `agents rotate` | Replace an Agent credential while preserving or explicitly changing policy after authorized-principal authentication |

Agent credentials and handoff codes must be accepted through non-logging input
channels, such as a protected credential store, environment variable, or
standard input. Implementations should avoid process-list-visible command
arguments.

### Inventory and selection

| Surface | Purpose |
| --- | --- |
| `inventory --json` | List non-secret key and rotation metadata |
| `status` | Show authentication, storage, Keychain, audit, and synchronization health |
| `providers` | Show supported Providers and rotation capability |
| `which --key <selector>` | Resolve key metadata without authorizing or returning content |

### Handoff codes

| Surface | Purpose |
| --- | --- |
| `access issue --key <selector>` | Authenticate the issuer, authorize that exact key, and bind an opaque code to it |
| `access list` | List code IDs, bound key metadata, expiry, status, and last use |
| `access revoke` | Revoke a code before expiry |
| `access inspect` | Inspect metadata for one code without revealing its value |

The default issue TTL is eight hours. The code is bound to one concrete key
identity. Redemption accepts the code alone and does not accept a key,
Provider, profile, project, or domain selector.

### Consumption

| Surface | Purpose |
| --- | --- |
| `exec --key <selector> -- <command>` | Run a command with a directly authorized key's current active secret |
| `get --key <selector>` | Return a directly authorized key's current active secret for exceptional consumers |
| `exec --code <handoff-code-input> -- <command>` | Run a command with the current active secret bound to the code |
| `get --code <handoff-code-input>` | Return the current active secret bound to the code |

Direct `get --key` and `exec --key` require a valid Agent credential and policy
permission. `get --code` and `exec --code` require only the one-key code and do
not require Agent registration.

### Rotation

| Surface | Purpose |
| --- | --- |
| `rotate check` | List due, overdue, failed, and compromised keys |
| `rotate plan --key <selector>` | Show Provider capability and planned steps |
| `rotate apply --key <selector>` | Create or stage, store, validate, activate, and clean up |
| `rotate rollback --key <selector>` | Restore the prior verified credential |
| `keys import` | Accept a manual key through authenticated, write-only secure intake |

### Observability and recovery

| Surface | Purpose |
| --- | --- |
| `audit tail` | Show metadata-only authentication, access, handoff, and lifecycle events |
| `backup` | Write secrets to an encrypted backup destination |
| `restore` | Recover encrypted entries into Keychain |
| `sync` | Transfer selected Keychain entries over authenticated, encrypted transport |
| `dashboard` | Start the loopback-only local operator surface |

The versioned machine contract for these surfaces is defined in
[keyrotator contract v1](keyrotator-contract-v1.md).

### Audit retention and integrity

Audit events are metadata-only records stored in the local SQLite state
database. The default retention window is 90 days. `audit tail` requires a
human session and returns a stable JSON envelope. `audit purge` also requires a
human session and explicit confirmation, rejects windows shorter than 90 days,
and records its own metadata-only purge event in the same transaction.

SQLite triggers reject ordinary updates and deletes against `audit_events`.
The application's purge path is the only dedicated delete path and restores the
no-delete trigger before committing. These controls catch accidental or
unprivileged application writes, but they do not make the audit store
tamper-evident or tamper-proof. A process running as the same operating-system
user can modify the database, its schema, or its triggers. Reviewers should
use external retention or remote evidence when independence from that local
account is required.

### SDK contract

An application SDK should expose the same product capabilities through typed
operations for human authentication, Agent registration and policy, inventory,
selector resolution, direct authorized execution and retrieval, one-key code
issuance and redemption, rotation status, and audit metadata. The SDK must
return stable error codes and must never place secret values, handoff codes, or
Agent credentials into exceptions, traces, structured logs, crash reports, or
analytics.

Implementation parity matters more than naming. A missing SDK operation must
not create a second plaintext storage path or an alternate secret API.

## 8. Makucut-Independent Boundary

The generic keyrotator product owns:

- Keychain-backed provider secret storage
- human authentication for privileged operations
- Agent credentials and long-lived policy
- Provider-aware rotation capability and lifecycle metadata
- non-secret inventory and key selection
- one-key handoff codes
- secure execution and direct retrieval
- metadata-only audit
- local dashboard
- encrypted backup
- trusted-machine synchronization

The generic product does not own:

- Makucut profiles, domains, deployment targets, or provider routing
- `MAKUCUT_ROOT` or any project-specific environment file
- business-service secret names or runtime topology
- production deployment orchestration
- business-specific provider allowlists
- application authentication, billing, or feature policy

A downstream deployment may maintain a non-secret mapping from its logical
consumer names to keyrotator selectors and may define project-scoped Agent
policy for its identities. Those mappings and policies belong to that
deployment. They must use the generic identity, policy, access, handoff, exec,
and SDK interfaces. They must not add plaintext storage or business policy to
the core product.

The boundary test is straightforward. Removing every downstream deployment
configuration should leave a complete, documented keyrotator product that can
manage generic API credentials with no unknown business dependency.

## 9. Open Questions

1. Which local mechanism should authenticate a human: operating-system
   credential UI, password manager, WebAuthn, or a combination?
2. What protected storage and rotation workflow best fit fixed Agent
   credentials across Codex, other CLIs, and long-running applications?
3. How should personal, Provider/model, project, and all-key policy scopes be
   represented without creating an unnecessarily complex policy language?
4. What long-lived policy change requires reauthentication or explicit review?
5. What maximum TTL and renewal behavior should managed installations allow
   beyond the eight-hour default?
6. Which selector grammar best serves Agent CLIs while keeping ambiguous key
   names and policy failures clear?
7. Should the first release support only the macOS Keychain, or include another
   encrypted-at-rest backend with an explicit portability contract?
8. What encrypted backup format gives useful recovery without creating a
   portable plaintext export path?
9. Which output transformations should the first release scan beyond exact
   matches, base64, hexadecimal, and URL encoding?
10. Which Providers have official create, validate, rotate, and revoke APIs
    suitable for the automatic capability class?
11. What bounded rollback window should be the default for each rotation mode?
12. What non-secret evidence should a rotation record retain to support rollback
    decisions without retaining credential material?
