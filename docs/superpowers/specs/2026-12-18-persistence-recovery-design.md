# Restart-safe persistence design

## Context

Slices 1-7 and the secure delegation hardening are implemented. Broker state, the event log, and artifact contents are currently in memory. A process restart therefore loses grants, capability registrations, approvals, budget counters, idempotency outcomes, and artifact data.

This milestone adds durable process-crash recovery without changing the established authority model. The selected requirements are:

- Committed operations survive a process kill and restart.
- One live writer owns a store. A later process can recover it after the previous process exits or is killed.
- Existing capability tokens work again after their original provider targets are rebound.
- Every interrupted invocation without a committed terminal outcome recovers as `Unknown` without executing its provider again.
- IDs and tokens are never reused.

Host power-loss guarantees, multiple live writers, online migration, replication, and authenticated control-plane identities are outside this milestone.

## Architecture

### Storage crate

Add an `agent9-store` crate containing:

- A `Store` trait for reading records and atomically committing a `WriteBatch`.
- A `SqliteStore` implementation backed by `rusqlite` with bundled SQLite.
- `WriteBatch` and typed record-namespace definitions shared by the event, artifact, and broker crates.
- A structured `StoreError` with source chaining for SQLite, serialization, schema-version, and event-chain failures.

SQLite stores:

- Schema version and an ID high-water mark in metadata.
- Typed records as JSON keyed by durable identity.
- Event entries by sequence number.
- Artifact bytes as BLOBs keyed by artifact ID and content digest.

A single SQLite database is shared by the broker, event log, and artifact store. A write batch can therefore commit broker state, event entries, artifact metadata, and idempotency state in one transaction. Every batch either commits completely or rolls back without changing any durable record.

`SqliteStore::open(path)` creates or opens schema v1. A newer schema version is rejected. There is no automatic migration in this milestone.

### Writer ownership

The SQLite connection uses exclusive locking with no busy wait and WAL journaling with `synchronous=NORMAL`. This targets process-crash recovery rather than host power-loss durability.

A second live writer is rejected before recovery or mutation. Process termination releases the SQLite locks, allowing the next process to open and recover the store. Store transactions and existing broker lock ordering also serialize multithreaded writers inside the owning process.

### Write-through caches

Event entries and artifact reads may use in-memory caches for fast access. A cache updates only after its durable commit succeeds. Broker in-memory state follows the same rule. A failed operation returns an error without exposing uncommitted state.

An ID allocation is the exception: its high-water mark is durably advanced before the ID is used. If the later operation fails or the process dies, that ID is skipped. ID gaps are valid, ID reuse is not.

## Durable records

### IDs and providers

The ID generator has in-memory and persistent modes. Allocation methods return `Result` in both modes so all call sites use one consistent API. Persistent allocation commits the high-water mark before returning the ID.

Provider registration persists the target ID and complete descriptor. The provider trait object itself is not serialized. `Broker::rebind_provider(target, provider)` checks the persisted target, capability ID, and version before installing the implementation. A mismatch is rejected. Tokens whose providers are not yet rebound remain unavailable without weakening grant or token checks.

### Grants and capabilities

Each grant record contains:

- Grant ID, parent ID, principal, rights, limits, and delegation depth.
- Revocation state, calls used, cost spent, and the cost-overflow latch.

Recovery rebuilds strong parent links and weak child links in two passes, then reconstructs each grant's runtime cancellation token. A grant revoked before shutdown is revoked and cancelled after recovery.

Each capability record contains its 256-bit token, target ID, grant ID, and task ID. Capability issuance checks persistent token uniqueness before commit. Recovery rebuilds the private capability registry without changing token values. Task and mount validation continue to apply.

### Approvals and idempotency

Approval records contain the complete binding: approval ID, principal, exact grant chain, capability ID and version, request digest, absolute expiry, nonce, and approver identity. Expired approvals remain expired after restart.

Idempotency records contain the grant/capability/key tuple, original invocation ID, request digest, and an explicit state:

- `InFlight`.
- `Completed` with a structured `CallError` or successful JSON value and a `TerminalState`.

`CallError` receives Serde support so replay preserves `Unknown`, `Deadline`, `Cancelled`, and provider errors after restart.

### Events and artifacts

The event log uses the same hash-chain format as the in-memory implementation. `EventLog::append` returns `Result<LoggedEvent, EventError>`. An internal batch-append path lets the broker include an event in the same `WriteBatch` as its state transition.

Artifact content remains content-addressed by BLAKE3. The artifact ID, digest, and bytes are durable. `ArtifactStore::put` commits bytes before returning the ID. An artifact written by an invocation that later recovers as `Unknown` remains content-addressed and unreferenced by any false success claim.

Progress events are persisted in invocation order. Existing terminal publication and idempotency-finalization ordering remains unchanged.

## Invocation transaction stages

An invocation record progresses through these durable stages:

1. **Requested:** invocation ID, task, capability, grant, principal, request digest, and declaration metadata are committed with `CapabilityRequested`.
2. **Reserved:** the declared estimate and call attempt are committed at every grant ancestor, any idempotency record becomes `InFlight`, and `InvocationAuthorized` is committed in the same batch.
3. **Started:** the invocation is marked started with its grant lineage and estimate before the provider task can execute.
4. **Completed:** actual-cost adjustments, terminal state and event, and completed idempotency outcome are committed atomically.

Approval, task, schema, timeout, and validation denials commit a completed denial record and its denial event without reserving budget. Reservation failure removes only the matching new in-flight record as part of the denial transaction. Completed idempotency replays also create completed invocation records with their replay terminal events, so no denial or replay is mistaken for an interrupted invocation.

A crash before the reserved commit cannot have started the provider through this broker. A crash after reserved or started but before completed has an uncertain provider outcome. A crash after completed has a durable terminal outcome and needs no reconciliation.

## Recovery algorithm

`Broker::recover(store)` performs these steps before returning a usable broker:

1. Acquire the exclusive writer lease.
2. Validate the schema version and the complete persisted event hash chain. Return an error without mutating state if validation fails.
3. Load metadata, grants, capabilities, providers, approvals, idempotency records, invocation records, events, and artifacts into their runtime structures.
4. Rebuild grant ancestry, cancellation state, the capability registry, and the persistent ID generator.
5. For each requested, reserved, or started invocation without a completed record, commit one recovery batch that:
   - Marks the invocation `Unknown`.
   - Appends one `InvocationFailed` event with `TerminalState::Unknown` and a restart-specific error.
   - Completes any matching idempotency record with `CallError::Unknown` and `Unknown` terminal state.
   - Leaves the already-reserved estimate and consumed call attempt unchanged. A requested-only invocation has no reserved estimate to preserve.
6. Return the recovered broker with no providers executing and no new capability tokens issued.

Recovery is idempotent. If a recovery batch commits but a later recovery step fails, the next open sees the committed terminal outcome and skips that invocation.

Actual provider cost is never inferred during recovery. If the process dies before the completed commit, only the declared estimate remains charged and the outcome is `Unknown`. Actual-cost adjustment occurs only in the completed transaction.

Rebinding a provider is a separate trusted operation. It does not issue a token or change a grant. Existing tokens become usable only after their target is rebound and all normal invocation checks pass.

## Public API and errors

Add:

- `SqliteStore::open(path) -> Result<Arc<SqliteStore>, StoreError>`.
- `Broker::recover(store) -> Result<Broker, BrokerError>`.
- `Broker::rebind_provider(target, provider) -> Result<(), BrokerError>`.

Existing in-memory constructors remain available. To keep behavior explicit across both storage modes:

- Provider registration, ID allocation, grant and capability issuance, delegation, revocation, approval insertion, and event append return `Result`.
- `ControlPlane` issuance, delegation, revocation, and namespace derivation errors include structured storage failures.
- `BrokerError` includes `Storage` and provider-binding variants.
- Event and artifact error types include persistent-storage variants.
- Existing invocation, approval, idempotency, and terminal-state error semantics remain intact.

A failed durable commit returns an error and leaves the affected in-memory state unchanged. An already-advanced ID remains skipped.

## Verification

### Store tests

- Write-batch commit and rollback leave matching durable records.
- Failed commits do not update event, artifact, or broker caches.
- A second live writer is rejected. Closing the first writer permits recovery.
- Newer schema versions and corrupted event chains are rejected.
- Events and artifact bytes survive reopen with identical IDs and hashes.

### Broker restart tests

Cover clean restart of:

- Root and descendant grants with rights, limits, depth, revocation, and budget counters.
- Capabilities with stable tokens, targets, grants, and tasks.
- Approval matching and absolute expiry.
- Successful and structured-error idempotency replay.
- Provider rebinding success and descriptor mismatch rejection.
- ID allocation without reuse.

### Crash-recovery tests

Use subprocess crash points enabled only by the `test-util` feature so the default production build contains no crash hooks. Exercise process termination:

- After requested.
- After reserved and authorized.
- After started.
- After completed.

For each interrupted case, assert exact budget accounting, one recovery terminal event, structured `Unknown` replay, no provider re-execution, and idempotent repeated recovery. Verify that a completed invocation receives no recovery event or extra charge.

### Property tests

Add property-based tests using `proptest` for:

- Supported parent and child schemas and generated JSON instances. If delegation accepts the child, every instance accepted by the child must also be accepted by the parent.
- Resource patterns and concrete paths. If `parent.covers(child)` is true, every path matched by the child must also match the parent.
- Checked reservation arithmetic and scope narrowing remain valid under generated boundary values.

Run all existing tests and these new tests, plus build, Clippy with warnings denied, documentation, demo, formatting, and diff checks using Forge.

## Documentation and acceptance

Update `README.md`, `DESIGN.md`, and the crate documentation to describe the durable store, recovery semantics, provider rebinding, writer exclusion, and process-crash boundary. Do not claim host power-loss durability, multi-writer coordination, or authenticated control-plane identities.

The milestone is accepted when a process can be killed at every persisted invocation stage and restarted with a verified event chain, stable grants and tokens, exact accounting, correct `Unknown` reconciliation, and no duplicate provider execution.
