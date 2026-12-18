# Secure delegation design

## Context

The first four vertical slices are implemented as an in-process Rust library and demo. The next milestone is Slice 5 from `DESIGN.md`: child namespaces with attenuating delegation. The milestone also closes authority-boundary gaps that would otherwise make the delegation demo misleading.

The central acceptance scenario is a parent agent that delegates one tool to a child agent. The child receives only an opaque token and a derived namespace, can invoke within its limits, cannot reach omitted tools, cannot exceed its parent budget, and loses access when the parent is revoked.

## Approaches considered

1. Broker-enforced token authentication plus control-plane namespace derivation. This keeps the current in-process provider model while making every public invocation pass through live registry and grant state. This is the selected approach.
2. A complete IPC daemon before delegation. This would provide a physical process boundary, but transport, serialization, and reconnect behavior would obscure the grant and namespace semantics being built in this milestone.
3. Rust visibility restrictions alone. This would be small, but direct capability invocation could still bypass registration and the design would not translate to a future process boundary.

## Architecture

### Capability issuance and invocation

`ControlPlane` becomes the supported way to mint a capability for an existing provider target and grant. Minting generates the random capability, registers its token with the broker, and returns the capability for namespace mounting.

The public broker invocation API accepts a token rather than a `Cap`. The broker resolves that token through its private registry, rejects unknown tokens, and then uses the registered target and grant. Direct provider lookup by a caller-supplied target is removed from the invocation path. Existing capability structs remain useful inside the trusted control-plane and namespace code, but possession of a target ID or construction of an unregistered `Cap` does not authorize invocation.

A resolved token does not create permanent authority. Every invocation still checks the live grant for revocation, expiry, rights, and budget.

### Derived namespaces

`ControlPlane::derive_namespace` accepts a parent snapshot, a child task ID, and a list of selected mounts. Each selected mount contains an existing parent path and a `DelegationRequest`.

For each selected path, the control plane:

1. Resolves the exact mount in the parent snapshot.
2. Delegates the grant attached to that mount.
3. Mints a capability with the same provider target and the child grant for a capability mount, or reuses the resource ID with the child grant for a resource mount.
4. Inserts the mount at the same path in a new child snapshot.

Paths absent from the selection are absent from the child. Requests for paths absent from the parent fail. The child snapshot has its own task identity and starts at generation one. Existing parent snapshots remain immutable.

If derivation fails, no child snapshot is returned. Any child grants already created by that attempt are revoked, so partial derivation does not leave usable registered capabilities.

### Grant attenuation and shared budgets

A grant retains a strong reference to its parent, while the parent continues to hold weak references to children for cascading revocation. The existing public `parent()` accessor continues to return the parent ID.

Optional child limits inherit the parent's remaining limit when omitted. When supplied, they must fit within the parent's remaining limit. An unlimited parent permits either a limited or unlimited child. Empty child scope selections inherit the parent's scopes; explicit child scopes must be covered by a parent scope.

Budget reservation walks the grant chain from root to leaf. Each invocation reserves its call and estimated cost at every ancestor. Failure at a descendant releases reservations already made at ancestors. Settlement applies actual cost at every ancestor, and release refunds the estimate at every ancestor. Call attempts remain consumed. This makes a parent budget a real aggregate limit across direct calls, children, and siblings.

Argument-schema narrowing remains conservative. The implementation supports the existing object, property, type, constant, enumeration, required-field, and additional-property shapes. Removing a parent constraint is rejected. Unsupported parent constraint keywords must remain unchanged in the child schema rather than being silently dropped.

### Approval lineage and provenance

Approval grant chains are ordered from the requested grant to the root. Approval matching compares the complete requested chain with the complete live grant chain. An approval issued for a parent no longer authorizes a child merely because they share an ancestor.

`CapabilityRequested` records the grant ID. Together with `GrantDelegated` events, this makes the lineage of each child invocation reconstructable from the event log. A successfully derived namespace emits `NamespaceConstructed` for the child task and generation.

## Error handling

Unknown or unregistered tokens return `BrokerError::UnknownHandle`. Revoked registered tokens continue through normal grant denial so the denial is logged.

Namespace derivation reports either a missing parent mount, an attenuation failure, or a namespace construction failure. No partial child snapshot escapes on failure.

Parent-first reservation uses one consistent order across concurrent callers. A failed child reservation releases ancestor estimates. Revocation continues to cancel running work through each grant's cancellation token.

## Testing and demo

Security and unit tests cover:

- Registered tokens invoke successfully.
- Unregistered capabilities, fabricated tokens, and caller-selected targets cannot bypass the registry.
- Child namespaces contain only selected mounts and do not mutate parent snapshots.
- Missing parent paths and escalating derivations fail without returning a namespace.
- Omitted call and cost limits inherit finite parent limits.
- Parent limits remain enforced across concurrent sibling invocations.
- Dropped argument constraints are rejected, while staging-only narrowing is accepted.
- Parent approvals do not authorize child grant chains.
- Parent revocation blocks an already-resolved child token.
- Authorized child invocations expose grant lineage in the event log.

The `agent9d` demo constructs a parent namespace with editor and deploy capabilities, derives a child namespace containing only the editor, allows one child invocation, denies the second by call budget, demonstrates that deploy is absent, and shows that parent revocation blocks the child token. It prints the resulting event log and verifies its hash chain.

## Scope

This milestone changes the in-process broker, grant, namespace, event, and demo APIs plus their tests. It does not add IPC transport, remote providers, durable storage, sandboxing, or a general JSON Schema subsumption engine.
