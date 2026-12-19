# Secure delegation design

## Context

Slices 1-5 are implemented as an in-process Rust library and demo. The secure
delegation work adds child namespaces with attenuating delegation and closes
authority-boundary, invocation-lifecycle, and provenance gaps in the original
vertical slices.

The central acceptance scenario is a parent agent that delegates one tool to a
child agent. The child receives only an opaque token and a derived namespace,
can invoke within its limits, cannot reach omitted tools, cannot exceed its
parent budget, and loses access when the parent is revoked.

## Approaches considered

1. Broker-enforced token authentication plus control-plane namespace derivation. This keeps the current in-process provider model while making every public invocation pass through live registry and grant state. This is the selected approach.
2. A complete IPC daemon before delegation. This would provide a physical process boundary, but transport, serialization, and reconnect behavior would obscure the grant and namespace semantics being built in this milestone.
3. Rust visibility restrictions alone. This would be small, but direct capability invocation could still bypass registration and the design would not translate to a future process boundary.

## Architecture

### Trust boundary

`ControlPlane`, provider registration through `Broker::register`, and approval
insertion through `Broker::grant_approval` are trusted in-process APIs. Agents
receive only namespaces and opaque tokens. Provider implementations run in the
same process as the broker.

The implementation does not authenticate control-plane principals. Its event
log and artifact store are in memory. IPC transport, durable storage, and
provider sandboxing remain outside this implementation.

### Capability issuance, mounts, and invocation

`ControlPlane` is the supported way to mint a capability for an existing
provider target and grant. Minting generates a random 256-bit token, binds the
capability to its task, registers the token with the broker, and returns the
capability for namespace mounting. Capability mounts require the `INVOKE`
right and a capability task that matches the namespace task.

The public broker invocation API accepts a token and task ID rather than a
`Cap`. The broker resolves that token through its private registry, rejects
unknown tokens, and then uses the registered target, grant, and task. Direct
provider lookup by a caller-supplied target is absent from the invocation path.
Possession of a target ID or construction of an unregistered `Cap` does not
authorize invocation. The broker compares the supplied task with the
capability task before provider execution.

A resolved token does not create permanent authority. Every invocation checks
the live grant for revocation, expiry, rights, and call and cost budgets.
Revocation is independent of namespace names.

### Derived namespaces

`ControlPlane::derive_namespace` accepts a parent snapshot, a child task ID,
and a list of selected mounts. Each selected mount contains an existing parent
path and a `DelegationRequest`.

For each selected path, the control plane:

1. Resolves the exact mount in the parent snapshot.
2. For a capability, rejects task identity inconsistent with the parent snapshot, then authenticates the parent capability against the broker registry, including its target and grant identity, and confirms that its provider remains registered.
3. Delegates the grant attached to that mount.
4. Mints a capability with the same provider target, child grant, and child task for a capability mount, or reuses the resource ID with the child grant for a resource mount.
5. Inserts the mount at the same path in a new child snapshot, with normal mount validation.

Paths absent from the selection are absent from the child. Requests for paths
absent from the parent fail. Missing and duplicate paths are rejected. The
child snapshot has its own task identity and starts at generation one. Existing
parent snapshots remain immutable. A namespace builder with a base snapshot
preserves the base task across generations; the task argument is used only when
no base is supplied.

Successful derivation emits `NamespaceConstructed` and `NamespaceDerived`.
The latter records the child task and generation, parent task and generation,
and issued child grant IDs. If derivation fails, no child snapshot is returned.
Every child grant already created by that attempt is revoked and receives a
`GrantRevoked` event. `NamespaceDerivationFailed` then records the attempted
child task, parent task and generation, rolled-back grant IDs, and error.

### Grant attenuation, budgets, and revocation

A grant retains a strong reference to its parent, while the parent holds weak
references to children for cascading revocation. The public `parent()`
accessor returns the parent ID, and `grant_chain()` orders IDs from the
requested grant to the root.

Optional child limits inherit the parent's remaining limit when omitted. When
supplied, they must fit within the parent's remaining limit. An unlimited
parent permits either a limited or unlimited child. Empty child scope
selections inherit the parent's scopes; explicit child scopes must be covered
by a parent scope. Containment conservatively rejects a non-identical child
pattern containing a nonterminal `**`. Identical patterns and terminal
recursive children such as `/repo/agent9/**` retain prior behavior.

Budget reservation walks the grant chain from root to leaf. Each invocation
reserves its call and estimated cost at every ancestor. Failure at a descendant
releases reservations already made at ancestors. Successful settlement applies
actual provider cost at every ancestor, and release refunds the estimate at
every ancestor. Call attempts remain consumed. This makes a parent budget an
aggregate limit across direct calls, children, and siblings.

Argument-schema narrowing remains conservative. The implementation supports
the existing object, property, type, constant, enumeration, required-field, and
additional-property shapes. Removing a parent constraint is rejected.
Unsupported parent constraint keywords must remain unchanged in the child
schema rather than being silently dropped. A parent schema tree containing
plain `$ref` requires exact inheritance, preventing duplicate anchors or
resource IDs from rebinding references. The same equality safeguard covers
`$dynamicRef`, `$recursiveRef`, `unevaluatedProperties`, and `unevaluatedItems`
in parent schema trees.

`ControlPlane::revoke` captures the live grant tree, revokes each grant and
cancels its cancellation token, then emits `GrantRevoked` for every grant in
that tree. Revocation therefore covers the parent and live descendants,
including descendants whose capabilities were already resolved.

### Approval, digest, and idempotency binding

`Broker::grant_approval` returns `Result<ApprovalId, BrokerError>`. If the TTL
cannot be added to the current system time, it returns
`BrokerError::InvalidApprovalExpiry` without inserting an approval.

The canonical request digest covers capability ID, capability version, and
canonical arguments. Approval matching compares the principal, complete grant
chain ordered from grant to root, capability ID, capability version, request
digest, and expiry. An approval issued for a parent does not authorize a child
merely because they share an ancestor, and an approval for one capability does
not authorize another. An approval-gated invocation that reaches authorization
emits one `ApprovalGranted` with the selected approval ID immediately before
`InvocationAuthorized`.

Idempotency records are keyed by grant ID, capability ID, and caller-supplied
key. The record also retains the request digest. Reusing a key with a different
request returns `BrokerError::IdempotencyConflict`; replay while the original
is active returns `BrokerError::IdempotencyInFlight`. A failed budget
reservation removes only the matching new in-flight record, so the denied call
does not poison a later retry.

Completed replay returns the recorded value or structured provider error
without re-executing the provider. The replay receives a new invocation ID and
emits `InvocationSucceeded` or `InvocationFailed` with the recorded terminal
state. Denials for conflicts and in-flight replays also receive denial events.

### Invocation lifecycle and audit lineage

After token and provider resolution, the broker emits `CapabilityRequested`
before grant, task, approval, schema, timeout, idempotency, and budget checks.
That event records task, principal, grant, capability ID and version, and
request digest. Every corresponding `InvocationDenied` uses the same
invocation ID, so early denials have exact request lineage. Grant delegation
events make the complete grant chain reconstructable.

Public invocation runs in a supervised task. If the caller drops or aborts its
wait, the supervised invocation continues through provider completion,
actual-cost settlement, terminal event recording, and idempotency outcome
recording. Provider panics become `CallError::Unknown`, retain the estimated
cost because the side effect is uncertain, and use `TerminalState::Unknown`.
Ordinary provider failures release estimated cost, while successful outcomes
settle actual cost.

Each invocation receives a child cancellation token and an in-flight registry
entry containing its grant chain. `Broker::cancel_in_flight` cancels matching
active invocations without revoking the grant or poisoning later invocations.
Revocation cancels work through the grant token tree. A provider outcome that
has already completed wins a race with cancellation or deadline expiry.

Provider progress is forwarded through a broker-managed task. At
provider completion, the broker closes the progress channel, drains buffered
notes, and waits for progress shutdown before terminal settlement. A provider
that retains a cloned `CallContext` cannot keep settlement blocked.

## Error handling

Unknown or unregistered tokens return `BrokerError::UnknownHandle` before a
capability request can be constructed. Revoked registered tokens continue
through normal grant denial so the denial is logged. Exhausting the child's
single-call budget returns exactly `BrokerError::Denied("call budget
exhausted")`; after revocation, invocation returns exactly
`BrokerError::Denied("grant is revoked")`.

Malformed grant schemas return `BrokerError::InvalidGrantSchema` with schema
compiler detail. An invocation timeout that cannot be represented as a
`tokio::time::Instant` returns `BrokerError::InvalidTimeout`. Both errors are
logged as denials before budget reservation and do not consume calls or cost.
Ordinary deadline expiry returns `BrokerError::Provider(CallError::Deadline)`
and records a cancelled terminal state.

Namespace derivation reports a missing parent mount, an unregistered parent
capability, an attenuation failure, or a namespace construction failure. No
partial child snapshot escapes on failure, and rollback provenance identifies
any grants created before the error.

Parent-first reservation uses one consistent order across concurrent callers.
A failed child reservation releases ancestor estimates. Revocation continues
to cancel running work through each grant's cancellation token.

## Testing and demo

Security and unit tests cover:

- Registered tokens invoke successfully, while unregistered capabilities and caller-selected targets cannot bypass the registry.
- Task-bound capabilities reject parent-task invocation and invalid mounts.
- Child namespaces contain only selected mounts and do not mutate parent snapshots.
- Missing, duplicate, unregistered, and escalating derivations fail without returning a namespace.
- Omitted limits inherit finite parent limits, and parent limits remain enforced across concurrent sibling invocations.
- Dropped argument constraints are rejected, while staging-only narrowing is accepted.
- Capability identity separates approvals, request digests, and idempotency records.
- Exact grant-chain approvals prevent parent approval reuse by children.
- Excessive approval TTL does not insert an approval, and an authorized call records its selected approval ID once before authorization.
- Base generations preserve snapshot task identity, and derivation rejects inconsistent parent capability tasks.
- Plain-reference parent schema trees require exact inheritance, and non-identical child scopes with nonterminal recursive wildcards are rejected.
- Malformed grant schemas and invalid timeouts return structured errors without budget consumption.
- Caller abandonment still settles actual cost and records one terminal outcome.
- Progress retention cannot block settlement, and completed outcomes win cancellation and deadline races.
- Grant-scoped cancellation does not revoke the grant or cancel sibling grants.
- Successful and failed idempotency replays preserve outcomes and emit terminal events.
- Early denials have exact request lineage, and replay conflicts have denial lineage.
- Successful derivation and failed rollback reconstruct namespace and grant provenance.
- Parent revocation revokes the resolved child grant, cancels its token, emits full-tree events, and blocks its capability.

The `agent9d` demo constructs a parent namespace with editor and deploy
capabilities, derives a child namespace containing only the editor, and allows
one child invocation. It prints the second call as exactly
`Denied("call budget exhausted")`, demonstrates that deploy is absent, then
checks child revocation and cancellation and prints the post-revocation call
as exactly `Denied("grant is revoked")`. It prints the resulting event log,
including parent and child revocation events, and prints `event chain: valid`
after hash-chain verification.

## Scope

This implementation changes the in-process broker, grant, namespace, event,
and demo APIs plus their tests. It does not add IPC transport, remote
providers, durable storage, sandboxing, authenticated control-plane identities,
or a general JSON Schema subsumption engine.
