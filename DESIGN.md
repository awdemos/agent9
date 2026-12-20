# `agent9`: a Plan 9-style agent runtime in Rust

The central design rule:

> **A namespace path is only a name. Authority comes from a separate, unforgeable capability grant.**

Mounting `/task/tools/deploy` must not merely expose a function. It must bind that name to a specific grant defining **who may invoke it, with which arguments, under what budget, until when, and with whose approval**.

## 1. Architecture

```text
                    Control plane
        ┌───────────────────────────────────┐
        │ Namespace construction            │
        │ Grant issuance and delegation     │
        │ Provider registration             │
        └─────────────────┬─────────────────┘
                          │
Agent ── resolves path ──▼
  │                 Immutable namespace snapshot
  │
  └──── invoke ────────► Capability broker
                            │
                            ├─ Validate arguments
                            ├─ Check grant, policy, budget
                            ├─ Obtain bound approval
                            ├─ Reserve idempotency key
                            ├─ Execute provider
                            └─ Record events and artifacts
                                      │
                    ┌─────────────────┼─────────────────┐
                    ▼                 ▼                 ▼
               Local provider    Remote provider    Human provider
               compiler/tests    reviewer/model     approval service
```

The implementation wires local and remote providers, native sandboxed
providers, MCP interoperability, direct approval insertion, and durable
process-crash recovery. `ControlPlane`, provider registration through
`Broker::register`, provider rebinding, and approval insertion through
`Broker::grant_approval` are trusted in-process APIs. Agents receive only
namespaces and opaque tokens.

The `agent9-store` crate supplies the shared `Store` transaction boundary used
by the broker, event log, and artifact store. `SqliteStore::open(path)` creates
or opens schema v1 and returns `Result<Arc<SqliteStore>, StoreError>`. It uses
WAL journaling with `synchronous=NORMAL`, exclusive locking, and no busy wait.
This targets process crashes, not host power-loss durability. A second live
writer is rejected, while process termination releases the lock for a later
process. Newer schemas are rejected and no online migration is performed.

A typical persistent setup is fallible at every storage and authority step:

```rust
let store = SqliteStore::open("agent9.sqlite3")?;
let broker = Arc::new(Broker::recover(store)?);
let target = broker.register(provider)?;
let grant = ControlPlane::new(&broker).issue_grant(principal, rights, limits)?;
let capability = ControlPlane::new(&broker).issue_cap(target, grant, task)?;
```

After reopening an existing store, provider implementations are absent until a
trusted caller rebinds them. `Broker::rebind_provider(target, provider)` requires
complete equality with the persisted descriptor, including its ID, version,
input and output schemas, effects, approval rule, idempotency semantics, and
declared cost. `Broker::recover` returns `Result<Broker, BrokerError>` and reports
record, storage, artifact, event-chain, and reconciliation failures. Stable
capability tokens become usable only after their provider target is rebound and
all normal authority checks pass.

Multiple live writers, online migration, replication, and authenticated
control-plane identities remain outside the current boundaries.

The important separation is:

- **Agents** see only their namespace and opaque tokens.
- **The broker** sees grants, policy, credentials, and provider implementations.
- **Providers** receive scoped execution contexts, not the agent's entire environment.
- **The control plane** constructs namespaces. An agent cannot mount arbitrary global services merely by naming them.

For subagents, delegation means **deriving a smaller namespace from the parent's namespace**, not selecting services from a global registry.

## 2. Core Rust model

This is an illustrative API rather than a complete implementation:

```rust
use async_trait::async_trait;
use schemars::schema::RootSchema;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::SystemTime,
};
use tokio_util::sync::CancellationToken;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Rights: u32 {
        const READ     = 0b0000_0001;
        const WRITE    = 0b0000_0010;
        const INVOKE   = 0b0000_0100;
        const DELEGATE = 0b0000_1000;
        const MOUNT    = 0b0001_0000;
    }
}

#[derive(Clone, Debug)]
pub struct GrantLimits {
    pub expires_at: SystemTime,
    pub max_calls: Option<u64>,
    pub max_cost: Option<Money>,
    pub max_delegation_depth: u8,

    // Can narrow otherwise-valid arguments:
    // production_deploy => {"environment": {"const": "staging"}}
    pub argument_schema: Option<RootSchema>,

    // Repository paths, network destinations, confidentiality labels, etc.
    pub scopes: Vec<ResourcePattern>,
}

pub struct Grant {
    pub id: GrantId,
    pub parent: Option<GrantId>,
    pub principal: PrincipalId,
    pub rights: Rights,
    pub limits: GrantLimits,

    // Private shared state:
    // revocation flag, cancellation token, counters, child grants.
    state: Arc<GrantState>,
}

/// A task-bound opaque authority handle.
///
/// It deliberately does not implement Serialize. Broker invocation accepts
/// its random 256-bit token and resolves it through a private registry.
#[derive(Clone)]
pub struct Cap {
    token: CapToken,
    target: TargetId,
    grant: Arc<Grant>,
    task: TaskId,
}

pub enum Mount {
    Resource {
        resource: ResourceId,
        grant: Arc<Grant>,
    },
    Capability(Cap),
}

/// Agent paths are validated protocol paths, not host PathBuf values:
/// UTF-8, segmented, no "..", and independent of Windows/Unix semantics.
pub struct NamespaceSnapshot {
    generation: u64,
    mounts: BTreeMap<AgentPath, Mount>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalRequirement {
    Never,
    Always,
    WhenDestructive,
    WhenCostExceeds,
}

#[derive(Clone, Debug)]
pub struct EffectSpec {
    pub mutates_state: bool,
    pub external_side_effects: bool,
    pub potentially_irreversible: bool,
    pub declared_write_scopes: Vec<ResourcePattern>,
    pub compensation: Option<CapabilityId>,
}

pub struct Descriptor {
    pub id: CapabilityId,
    pub version: String,
    pub input_schema: RootSchema,
    pub output_schema: RootSchema,
    pub effects: EffectSpec,
    pub approval: ApprovalRequirement,
    pub idempotency: IdempotencySemantics,
    pub declared_cost: Money,
}

pub struct CallContext {
    pub task_id: TaskId,
    pub invocation_id: InvocationId,
    pub deadline: tokio::time::Instant,
    pub cancellation: CancellationToken,

    // Scoped to this invocation; not a general artifact-store credential.
    pub artifacts: ScopedArtifactWriter,

    // Providers may report progress, but cannot forge broker lifecycle events.
    pub progress: ProgressSink,
}

pub struct Output {
    pub value: Value,
    pub artifacts: Vec<ArtifactId>,
    pub cost: Money,
}

#[async_trait]
pub trait Capability: Send + Sync + 'static {
    fn descriptor(&self) -> Arc<Descriptor>;

    async fn invoke(
        &self,
        args: Value,
        cx: CallContext,
    ) -> Result<Output, CallError>;
}
```

The broker privately maps `TargetId` to `Arc<dyn Capability>`. Consequently, receiving a `Cap` does not give agent code direct access to the provider object and a route around authorization.

### Typed capabilities at the provider boundary

Providers should not have to manipulate untyped JSON everywhere. Add an adapter around typed implementations:

```rust
#[async_trait]
pub trait TypedCapability: Send + Sync + 'static {
    type Input: serde::de::DeserializeOwned + schemars::JsonSchema + Send;
    type Output: serde::Serialize + schemars::JsonSchema + Send;

    fn metadata() -> CapabilityMetadata;

    async fn call(
        &self,
        input: Self::Input,
        cx: CallContext,
    ) -> Result<Self::Output, CallError>;
}
```

The adapter:

1. Generates the JSON Schemas using `schemars`.
2. Validates incoming JSON.
3. Deserializes it into `Self::Input`.
4. Calls the typed implementation.
5. Serializes and validates the output.

This preserves a common dynamic protocol while keeping compilers, deployment tools, and reviewer services pleasant to write in Rust.

## 3. Namespace construction

A software-change environment might be assembled like this:

```rust
let environment = NamespaceBuilder::new(task_id, None)
    .mount_resource("/task/goal", goal, read_only())?
    .mount_resource("/task/context", task_context, read_only())?
    .mount_resource("/task/repository", workspace, read_write_scoped())?

    .mount_capability("/task/tools/editor", editor_cap)?
    .mount_capability("/task/tools/compiler", compiler_cap)?
    .mount_capability("/task/tools/tests", tests_cap)?

    .mount_capability(
        "/task/collaborators/reviewer",
        reviewer_cap_expiring_in_20_minutes,
    )?

    .mount_resource("/task/events", filtered_event_view, read_only())?
    .mount_resource("/task/artifacts", artifact_view, read_write_scoped())?
    .mount_capability("/task/approvals/request", approval_request_cap)?

    .build();
```

There is deliberately no:

```text
/task/tools/deploy
/task/memory/private
/task/credentials
```

Omission is stronger than returning an authorization error from a universally visible service: the agent cannot even discover those interfaces through its environment.

Namespaces should be **immutable snapshots with generations**. Mounting or unmounting creates a new snapshot, so an in-flight resolution cannot observe a half-mutated tree. A builder with a base snapshot preserves the base task across generations; its task argument is used only when no base is supplied.

Capability mounts require `INVOKE` and a capability task matching the snapshot
task. The broker repeats the task check at invocation, so a child token cannot
be exercised under its parent's task ID. Derivation also rejects missing and
duplicate paths, rejects parent capabilities whose task differs from the parent
snapshot task, and authenticates selected parent capabilities against the
broker's registry before delegating them.

However:

> **Unmounting removes a name; revocation removes authority.**

An agent may already have resolved a handle or delegated a child grant. Revocation must therefore cascade through the grant tree independently of namespace changes.

## 4. Delegation and attenuation

A child grant is valid only if it is strictly no more powerful than its parent:

```text
child.rights                 ⊆ parent.rights
child.expiry                 ≤ parent.expiry
child.argument_constraints   ⊆ parent.argument_constraints
child.scopes                 ⊆ parent.scopes
child.remaining_budget       ≤ parent.remaining_budget
child.approval_policy        must not be weaker
child.delegation_depth       < configured maximum
```

Argument-schema narrowing is conservative. A parent schema tree containing
plain `$ref` requires exact inheritance, preventing duplicate anchors or
resource IDs from rebinding references during narrowing. The same equality
safeguard covers `$dynamicRef`, `$recursiveRef`, `unevaluatedProperties`, and
`unevaluatedItems` in parent schema trees.

Scope containment rejects a non-identical child pattern containing a
nonterminal `**`. Identical patterns and terminal recursive children such as
`/repo/agent9/**` retain their prior containment behavior.

For example, a general deployment capability could be attenuated into:

```text
May deploy only:
  application = "billing-api"
  environment = "staging"
  image_digest = "sha256:…"

Expires:
  in 10 minutes

Limits:
  one invocation
  no further delegation

Approval:
  required for this exact canonical request
```

Cloning a Rust `Cap` only clones a handle to the same grant. It does not create additional calls, budget, or lifetime. Creating new authority requires `delegate`.

`ControlPlane::derive_namespace` resolves exact parent mounts. For a selected
capability, it checks the registered token, target, grant identity, and
provider registration before delegation. Success emits `NamespaceConstructed`
and `NamespaceDerived`, including child and parent task generations and issued
grant IDs. Failure revokes grants already created by the attempt, emits their
`GrantRevoked` events, and records the attempted lineage, rolled-back grants,
and error in `NamespaceDerivationFailed`.

`ControlPlane::revoke` captures the live revocation tree, revokes each grant
and cancels its token, and emits one `GrantRevoked` event for every grant in
that tree. This records both the selected parent and its live descendants.

At process boundaries, use opaque random tokens resolved server-side. A signed token alone is insufficient if immediate revocation matters; authorization must consult current grant state.

## 5. Invocation pipeline

Every invocation passes through one broker path:

```text
resolve registered token and provider
  → allocate an invocation ID and create the canonical request digest
  → commit Requested with CapabilityRequested
  → check grant authority and capability task
  → evaluate policy and approval
  → compile and enforce grant argument constraints
  → construct the invocation deadline
  → replay or reserve the idempotency key
  → commit Reserved, exact ancestor-chain estimates, ApprovalGranted when
    selected, and InvocationAuthorized in one transaction
  → commit Started with InvocationStarted
  → execute provider with scoped artifacts, cancellation, and deadline
  → close and drain provider progress
  → commit Completed, actual-cost adjustment, terminal event, and completed
    idempotency outcome in one transaction
```

`Broker::grant_approval` returns `Result<ApprovalId, BrokerError>`. If the TTL
cannot be added to the current system time, it returns
`BrokerError::InvalidApprovalExpiry` without inserting an approval.

The canonical request digest covers capability ID, capability version, and
canonical arguments. Approvals are issued with:

```text
principal + exact grant chain + capability identity and version
+ request digest over canonical arguments + expiry + nonce
```

Approval matching compares the principal, complete grant chain, capability
identity and version, request digest, and expiry. Approval for "deploy staging"
cannot be reused for a modified production request, another capability, or a
child grant chain. An approval-gated invocation that reaches authorization
emits one `ApprovalGranted` with the selected approval ID immediately before
`InvocationAuthorized`.

Idempotency records are keyed by grant ID, capability ID, and key, and retain
the request digest and owning invocation ID. A different request with the same
key conflicts, while an active matching request reports that it is in flight.
Completed replay returns the recorded value or structured provider error without
re-executing the provider. It also emits a success or failure terminal event for
the new invocation ID. Replay is resolved before the invocation budget check, so
a recorded `CallError::Unknown` remains available even after the original
estimate exhausted the budget, and replay adds no new charge.

Malformed grant schemas return `BrokerError::InvalidGrantSchema` with compiler
detail. A timeout that cannot be represented as a `tokio::time::Instant`
returns `BrokerError::InvalidTimeout`. Both are logged as denials before
budget reservation. Ordinary deadline expiry returns `CallError::Deadline`
and records a cancelled terminal state.

Public invocation is supervised independently of the caller's wait. Caller
abandonment does not skip provider completion, actual-cost settlement, terminal
events, or idempotency recording. Success settles actual provider cost across
the grant chain. An unknown provider outcome retains the estimated cost
because its side effect may have committed.

Each invocation has a child cancellation token and an in-flight entry carrying
its grant chain. `Broker::cancel_in_flight` cancels matching active calls
without revoking the grant or preventing later calls. Revocation cancels the
grant token tree. A provider outcome that has already completed wins a race
with cancellation or deadline expiry.

At provider completion, the broker closes the progress channel, drains buffered
notes, and waits for progress shutdown before settlement. A provider retaining
a cloned `CallContext` therefore cannot block terminal settlement.

Budget reservation is atomic across the complete ancestor chain. Two
concurrent calls cannot both pass a `$5 remaining` check and spend `$10`.
Reservation and settlement build exact snapshots under the same per-grant
budget locks used by revocation. Persistent snapshots commit before their
in-memory counters are published. Revocation also holds the shared grant-tree
lock and commits its exact snapshots before publishing revocation and
cancellation, preventing a racing transaction from restoring stale counters or
clearing revocation. A failed chain reservation publishes no estimates. Failed
provider calls release estimated cost but retain the consumed call attempt.

### Durable identity and invocation recovery

Persistent ID allocation returns `Result` and advances the durable high-water
mark before an ID is exposed. If the following operation fails or the process
dies, that ID remains skipped. High-water gaps are expected and ID reuse is not.
Provider registration and control-plane issuance, delegation, derivation,
revocation, and approval insertion are also fallible. They commit the relevant
records and events before publishing their corresponding in-memory state.
Capability issuance generates a random 256-bit token and checks both the live
registry and persistent records before commit. Recovery restores the same token
values and rejects duplicate persisted tokens.

An invocation record progresses through four durable stages:

1. **Requested** stores request lineage, the declared estimate, and any
   idempotency key with `CapabilityRequested`. No budget is reserved.
2. **Reserved** stores the declared estimate and one call attempt at every
   ancestor, any in-flight idempotency record, and authorization events in one
   transaction.
3. **Started** stores the started stage and event before provider code can run.
4. **Completed** stores actual-cost adjustment, terminal state and event, and
   the completed idempotency outcome atomically.

`Broker::recover` loads and validates the shared store, including the complete
event hash chain and artifact digests. Every requested, reserved, or started
record is committed as completed with `TerminalState::Unknown`, one
`InvocationFailed` event, and a restart-specific structured
`CallError::Unknown` for its matching idempotency key. This includes a
requested-only keyed invocation, which receives no budget charge. Recovery does
not overwrite an idempotency outcome owned by a different, newer invocation.
Reserved estimates and call attempts remain exactly as committed, and no actual
provider cost is inferred. Completed records are skipped. Each reconciliation
batch is idempotent, so another recovery adds neither events nor charges and
never executes provider code.

## 6. Effects, compensation, and failure

`EffectSpec` is policy metadata, not proof that a provider is safe. Native providers still need process, container, or WASM isolation.

Use explicit terminal states:

```rust
pub enum TerminalState {
    Succeeded,
    Failed,
    Cancelled,
    Compensated,
    CompensationFailed,

    // The provider may or may not have committed the side effect.
    Unknown,
}
```

`Unknown` matters. Distributed invocation generally cannot promise exactly-once execution. Prefer:

- At-least-once transport retries.
- Provider-supported idempotency keys.
- Reconciliation for uncertain outcomes.
- Compensation where reversal is possible.
- Explicit human intervention where it is not.

Revocation can reliably prevent new invocations and request cancellation of running ones. It cannot retroactively undo an already-completed deployment or external API request.

## 7. Provenance and observability

Use an append-only event stream containing events such as:

```text
NamespaceConstructed
NamespaceDerived
NamespaceDerivationFailed
GrantIssued
GrantDelegated
GrantRevoked
CapabilityRequested
InvocationAuthorized
InvocationDenied
ApprovalGranted
InvocationStarted
InvocationProgress
ArtifactCommitted
InvocationSucceeded
InvocationFailed
CompensationCompleted
```

After token and provider resolution, `CapabilityRequested` precedes grant,
task, approval, schema, timeout, idempotency, and budget checks. Every
corresponding `InvocationDenied` carries the same invocation ID. This gives
exact request lineage to early denials as well as later policy denials.
`CapabilityRequested` records the grant ID, and `GrantDelegated` events
reconstruct the complete chain.

Each invocation record should connect:

- Task and parent invocation.
- Principal and complete grant chain.
- Capability identity and version.
- Canonical request digest.
- Policy version and approval identity.
- Model/tool/provider identity where relevant.
- Input/output artifact references.
- Cost, timing, and terminal state.

Artifacts are content-addressed with BLAKE3. Large or sensitive arguments should
be referenced rather than copied into logs, with redaction and controlled
retrieval. In persistent mode, artifact IDs, digests, and bytes survive reopen,
and duplicate content resolves to its stable artifact ID. Artifact commits and
event appends return `Result`; their in-memory caches change only after the
corresponding durable commit succeeds. An artifact left by an interrupted
invocation remains content-addressed without creating a false success claim.

The event hash chain is verified during recovery. Persistent event entries and
artifact records share the broker's `WriteBatch` transaction where their state
transitions require atomicity. The chain provides tamper evidence, but it does
not replace access control or trustworthy storage.

Also track **data provenance**, not just action provenance. A read-only repository capability plus an unrestricted network capability can still exfiltrate the repository. Resource scopes and confidentiality labels must constrain permitted output destinations.

## 8. Provider implementations

Current provider implementations include:

1. **In-process providers**
   The `agent9-provider` crate contains test and demo providers.

2. **Native provider with sandboxing**
   The `agent9-sandbox` crate executes scoped child processes with scrubbed
   environments and working-directory containment. Argument templates consume
   exactly the supplied argument count, surplus arguments are rejected before
   spawn, and a cancellation present at entry prevents spawn. Stdout and stderr
   are read concurrently by bounded readers capped at the configured limit, so a
   runaway producer cannot make the broker buffer unbounded data. On Unix each
   child becomes a session leader and cancellation, timeout, and drop signal the
   whole process group, so background descendants are reaped with the direct
   child. The validated working directory is canonicalized once and never
   re-resolved; a concurrent swap of the canonical directory remains a
   residual risk bounded by the root's write permissions (open-descriptor
   pin is future hardening).

3. **Remote provider**
   The `agent9-remote` crate speaks an authenticated protocol v2: broker
   identities with pre-shared keys, a nonce-based keyed-BLAKE3 handshake, and
   rejection of any operation before authentication. Protocol limits are
   enforced before allocation and outbound lengths use checked conversion.
   Reconciliation outcomes are namespaced by authenticated identity and bound to
   a key, invocation, and request digest. Wire results carry structured
   `CallError`, actual cost, and digest-verified artifact payloads. Connection
   closure cancels outstanding calls, and provider completion finalizes
   independently of progress forwarding.

4. **MCP provider**
   The `agent9-mcp` crate presents MCP server tools as capabilities while the
   broker owns grants, approval, budgets, provenance, and revocation. MCP
   credentials stay inside the provider boundary. Incoming `method` messages are
   never treated as responses; a terminal frame must carry exactly one of
   `result` or `error`, and response lines are size bounded while reading.
   Dropping the last connection handle reaps the child. A definitive tool error
   is a provider failure; EOF, timeout, or a malformed terminal frame after
   dispatch is `CallError::Unknown`. Presenting MCP resources as namespace
   resources remains future work.

A future **WASM provider** can support portable, resource-limited tools with explicitly supplied host functions.

The security tests insert approvals through `Broker::grant_approval`, a
trusted in-process API. Future human reviewers and approval services can
implement the same provider
interface, but their responses must be authenticated machine-readable
decisions, not merely text saying "approved."

## 9. Suggested crate boundaries

```text
agent9-types        Fallible IDs, paths, descriptors, protocol messages
agent9-store        Shared transactions and exclusive-writer SQLite schema v1
agent9-capability   Typed and erased capability traits
agent9-grant        Grants, attenuation, revocation, store-first budgets
agent9-namespace    Snapshots, resolution, derived namespaces
agent9-broker       Authorization, recovery, and invocation state machine
agent9-event        Persistent or in-memory events and artifacts
agent9-provider     In-process test and demo providers
agent9-remote       Remote transport, streaming, cancellation, and reconciliation
agent9-sandbox      Native scoped child-process providers
agent9-mcp          MCP tool adapter
agent9d             In-process control-plane and broker demo
```

Useful implementation choices include Tokio, `async-trait` for object-safe asynchronous traits, Serde, `schemars`, `jsonschema`, Blake3, `tokio-util` cancellation tokens, and `cap-std` for capability-scoped host filesystem access.

## 10. Build order

The implementation followed this vertical-slice order:

1. In-process providers and immutable namespace snapshots.
2. Opaque capabilities, grants, argument validation, and revocation.
3. Broker-mediated invocation with structured events.
4. Budgets, approvals, idempotency, and artifact storage.
5. Child namespaces and attenuating delegation.
6. Remote providers, streaming, cancellation, and reconciliation.
7. Sandboxing and MCP interoperability.
8. Shared durable storage, stable identity recovery, and invocation reconciliation.

Security tests verify that unmounted capabilities are unreachable, child grants
cannot escalate, revoking a parent revokes descendants, approvals cannot be
replayed with altered arguments, concurrent calls cannot overspend, and provider
crashes produce `Unknown` rather than falsely reporting failure. Restart tests
cover durable authority, provider rebinding, stable tokens, exact accounting,
and idempotent structured-error replay.

The `test-util` subprocess suite terminates child processes after each persisted
invocation stage and after a provider side effect. It verifies process-crash
`Unknown` recovery without duplicate provider execution. These gated crash
controls are test support, not production crash hooks. Property tests cover
schema narrowing, resource-scope containment, and checked reservation arithmetic.

The resulting abstraction is not "everything is a file" or "everything is a tool call." It is:

> **The model receives a namespace, the broker enforces grants, providers receive scoped execution contexts, and every consequential action leaves provenance.**
