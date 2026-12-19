# Restart-safe persistence design

## Context

Before this milestone, broker state, the event log, and artifact contents were
in memory. A process restart lost grants, capability registrations, approvals,
budget counters, idempotency outcomes, and artifact data.

The implemented milestone adds durable process-crash recovery without changing
the established authority model:

- Committed operations survive a process kill and restart.
- One live writer owns a store. A later process can recover it after the
  previous process exits or is killed.
- Existing capability tokens work again after their original provider targets
  are rebound.
- Every interrupted invocation without a committed terminal outcome recovers as
  `Unknown` without executing its provider again.
- Persistent IDs and capability tokens are not reused.

Host power-loss guarantees, multiple live writers, online migration,
replication, and authenticated control-plane identities are outside this
milestone.

## Architecture

### Storage crate

The `agent9-store` crate contains:

- A `Store` trait for reading records and atomically committing a `WriteBatch`.
- A `SqliteStore` implementation backed by `rusqlite` with bundled SQLite.
- `WriteBatch` and typed record-namespace definitions shared by the event,
  artifact, and broker crates.
- A structured `StoreError` covering SQLite, I/O, serialization, schema-version,
  writer-lock, event-chain, and invalid-record failures, with upstream sources
  preserved where applicable.

SQLite stores:

- Schema version and an ID high-water mark in metadata.
- Typed records as JSON in SQLite BLOB values, keyed by durable identity.
- Event entries by sequence number.
- Artifact records by artifact ID, including the content digest and bytes.

A single SQLite database is shared by the broker, event log, and artifact store.
A write batch can therefore commit broker state, event entries, artifact
metadata, and idempotency state in one transaction. Every batch either commits
completely or rolls back without changing any durable record.

`SqliteStore::open(path)` returns `Result<Arc<SqliteStore>, StoreError>`. It
creates parent directories as needed, creates or opens schema v1, initializes
metadata for a new store, and rejects a newer schema version. There is no
automatic or online migration.

### Writer ownership and durability boundary

The SQLite connection uses exclusive locking with no busy wait and WAL journaling
with `synchronous=NORMAL`. This targets process-crash recovery and does not claim
host power-loss durability.

A second live writer is rejected with `StoreError::WriterLocked` before recovery
or mutation. Process termination releases the SQLite locks, allowing the next
process to open and recover the store. Store transactions and broker lock
ordering serialize multithreaded writers inside the owning process. Multiple
live writers and replication are not supported.

### Write-through caches

Event entries and artifact reads use in-memory caches for fast access. A cache
updates only after its durable commit succeeds. Broker control-plane mutations
and budget counter publication follow the same store-first rule. A failed
operation returns an error without exposing the corresponding uncommitted
mutation. Terminal audit failures retain the previously committed estimates and
surface structured `Unknown`.

An ID allocation is the exception: its high-water mark is durably advanced
before the ID is used. If the later operation fails or the process dies, that ID
is skipped. ID gaps are valid, ID reuse is not.

## Durable records

### IDs and providers

The ID generator has in-memory and persistent modes. Allocation methods return
`Result` in both modes so all call sites use one consistent API. Persistent
allocation commits the high-water mark before returning the ID and reports
storage failures and ID-space exhaustion.

Provider registration persists the target ID and complete descriptor together
with its registration event. The provider trait object itself is not serialized.
`Broker::rebind_provider(target, provider)` requires complete descriptor equality
before installing the implementation: capability ID, version, input and output
schemas, all effect fields, approval requirement, idempotency semantics, and
declared cost must match. A mismatch returns
`BrokerError::ProviderBindingMismatch`. Tokens whose providers are not yet
rebound remain unavailable without weakening grant or token checks.

### Grants and capabilities

Each grant record contains:

- Grant ID, parent ID, principal, rights, limits, and delegation depth.
- Revocation state, calls used, cost spent, and the cost-overflow latch.

Recovery rebuilds strong parent links and weak child links in depth order, then
reconstructs each grant's runtime cancellation token. A grant revoked before
shutdown is revoked and cancelled after recovery, and revocation propagates to
restored descendants.

Each capability record contains its 256-bit token, target ID, grant ID, and task
ID. Capability issuance checks both the live registry and persistent records for
token uniqueness before commit. Recovery rebuilds the private capability
registry without changing token values and rejects duplicate persisted tokens.
Task and mount validation continue to apply.

### Approvals and idempotency

Approval records contain the complete binding: approval ID, principal, exact
grant chain, capability ID and version, request digest, absolute expiry, nonce,
and approver identity. Expired approvals remain expired after restart.

Idempotency records contain the grant/capability/key tuple, original invocation
ID, request digest, and an explicit state:

- `InFlight`.
- `Completed` with a structured `CallError` or successful JSON value and a
  `TerminalState`.

`CallError` supports Serde so replay preserves `Unknown`, `Deadline`,
`Cancelled`, and provider errors after restart. Completed keyed replay occurs
before the invocation budget check. A structured `Unknown` therefore remains
replayable after the original estimate exhausted the budget, without executing
the provider or adding another charge.

### Events and artifacts

The persistent event log uses the same hash-chain format as the in-memory
implementation. `EventLog::append` returns `Result<LoggedEvent, EventError>`.
Internal batch-append paths let the broker include one or more events in the
same `WriteBatch` as their state transition. Recovery validates every sequence
key, previous hash, and event hash before the broker reconciles invocations.

Artifact content is content-addressed by BLAKE3. The artifact ID, digest, and
bytes are durable. `ArtifactStore::put` returns `ArtifactResult<ArtifactId>` and
commits bytes before returning the ID or updating its caches. Recovery validates
IDs, digest uniqueness, and content digests. An artifact written by an invocation
that later recovers as `Unknown` remains content-addressed and unreferenced by
any false success claim.

Progress events are persisted in invocation order. Terminal publication and
idempotency-finalization ordering use the same completed transaction.

## Store-first grant transactions

Reservation and settlement operate on exact snapshots for the complete grant
chain, ordered from root to leaf. Per-grant budget locks serialize planning, the
durable commit, and publication of the resulting counters. A reservation commits
the declared estimate and one call attempt at every ancestor together with the
reserved invocation, any in-flight idempotency record, and authorization events.
Only a successful commit updates in-memory counters.

Settlement replaces the estimate with actual provider cost in the same completed
transaction as the terminal record, terminal event, and idempotency outcome.
Failed provider calls release estimated cost but retain the consumed call
attempt. Failed commits preserve the previously committed estimates and counters.
Checked arithmetic rejects representational overflow during reservation, while
settlement uses the persisted overflow latch to prevent later release from
reopening a saturated budget.

Revocation holds the shared grant-tree lock and the same per-grant budget locks
used by reservation and settlement. It commits exact snapshots for the selected
live tree before publishing revocation and cancellation. A racing budget
transaction therefore cannot restore stale counters or clear revocation. Failed
revocation commits leave in-memory revocation and cancellation unchanged.

## Invocation transaction stages

An invocation record progresses through these durable stages:

1. **Requested:** invocation ID, task, capability, grant, principal, request
   digest, declaration metadata, and any idempotency key are committed with
   `CapabilityRequested`. No budget or durable idempotency reservation exists at
   this stage.
2. **Reserved:** the declared estimate and call attempt are committed at every
   grant ancestor, any idempotency record becomes `InFlight`, and
   `InvocationAuthorized` is committed in the same batch. A selected approval's
   `ApprovalGranted` event is included in that batch.
3. **Started:** the invocation is marked started with its grant lineage and
   estimate before the provider task can execute.
4. **Completed:** actual-cost adjustments, terminal state and event, and
   completed idempotency outcome are committed atomically.

Approval, task, schema, timeout, and validation denials commit a completed denial
record and its denial event without reserving budget. Reservation failure removes
only the matching new in-flight record as part of denial cleanup. Completed
idempotency replays also create completed invocation records with their replay
terminal events, so no denial or replay is mistaken for an interrupted
invocation.

A crash before the reserved commit cannot have started the provider through this
broker. A crash after reserved or started but before completed has an uncertain
provider outcome. A crash after completed has a durable terminal outcome and
needs no reconciliation.

## Recovery algorithm

`SqliteStore::open` acquires the exclusive writer connection and validates the
schema. `Broker::recover(store)` then performs these steps before returning a
usable broker:

1. Validate the complete persisted event hash chain and recover artifact records.
   Return an error without reconciling invocations if validation fails.
2. Load grants, capabilities, provider descriptors, approvals, idempotency
   records, invocation records, events, and artifacts into runtime structures.
3. Rebuild grant ancestry, cancellation state, the capability registry, and the
   persistent ID generator.
4. For each requested, reserved, or started invocation without a completed
   record, commit one recovery batch that:
   - Marks the invocation `Completed` with `TerminalState::Unknown`.
   - Appends one `InvocationFailed` event with `TerminalState::Unknown` and a
     restart-specific error.
   - Completes the matching idempotency record with structured
     `CallError::Unknown` and `Unknown` terminal state.
   - Leaves the already-reserved estimate and consumed call attempt unchanged. A
     requested-only invocation has no reserved estimate to preserve.
5. Return the recovered broker with no providers executing and no new capability
   tokens issued.

Requested-only keyed recovery prevents provider re-execution: the key recorded
in the requested invocation becomes a completed structured `Unknown` outcome even
though no separate in-flight record or budget reservation was committed. If the
key now belongs to a different invocation, recovery leaves that invocation's
outcome untouched rather than overwriting a newer completed result.

Recovery is idempotent. If a recovery batch commits but a later recovery step
fails, the next open sees the committed terminal outcome and skips that
invocation. Repeated recovery adds no events or charges.

Actual provider cost is never inferred during recovery. If the process dies
before the completed commit, only the declared estimate remains charged and the
outcome is `Unknown`. Actual-cost adjustment occurs only in the completed
transaction.

Rebinding a provider is a separate trusted operation. It does not issue a token
or change a grant. Existing tokens become usable only after their target is
rebound with complete descriptor equality and all normal invocation checks pass.

## Public API and errors

The persistent entry points are:

- `SqliteStore::open(path) -> Result<Arc<SqliteStore>, StoreError>`.
- `Broker::recover(store) -> Result<Broker, BrokerError>`.
- `Broker::rebind_provider(target, provider) -> Result<(), BrokerError>`.

Existing in-memory constructors remain available. Across both storage modes:

- ID allocation, provider registration, grant and capability issuance,
  delegation, revocation, approval insertion, event append, and artifact commit
  return `Result`.
- `ControlPlane` issuance, delegation, revocation, and namespace derivation
  errors include structured ID, storage, event, namespace, and broker failures.
- `BrokerError` includes ID, event, storage, and provider-binding variants.
- Event and artifact error types include persistent-storage and serialization
  variants.
- Existing invocation, approval, idempotency, and terminal-state error semantics
  remain intact.

A failed durable commit returns an error without publishing the corresponding
new cache entry or control-plane mutation. Store-first budget transactions keep
the previously committed counters and revocation state. An already-advanced ID
remains skipped. Recovery itself is fallible: invalid records, unsupported
schemas, broken event chains, artifact mismatches, storage failures, and failed
reconciliation commits are returned to the caller.

## Verification

### Store and event tests

The tests cover:

- Write-batch commit and rollback with matching durable records.
- Failed commits that do not update event, artifact, or broker caches.
- Rejection of a second live writer and successful reopen after the first writer
  closes.
- Rejection of newer schema versions, corrupted event chains, incorrect event
  keys, and invalid artifact records.
- Events and artifact bytes surviving reopen with identical IDs and hashes.
- Persistent high-water allocation across reopen and interleaved generators.

### Broker restart and security tests

The restart and security suites cover:

- Root and descendant grants with rights, limits, depth, revocation, and budget
  counters.
- Capabilities with stable unique tokens, targets, grants, and tasks.
- Approval matching and absolute expiry.
- Successful and structured-error idempotency replay, including structured
  `Unknown` after call or cost budget exhaustion.
- Provider rebinding success and descriptor mismatch rejection, including
  capability identity, version, approval, and idempotency changes.
- ID allocation without reuse and durable gaps after failed operations.
- Store-first delegation, revocation, cancellation, and settlement behavior.

### Crash-recovery tests

The `test-util` feature enables a subprocess crash driver and gated crash
controls for `crates/agent9-broker/tests/recovery.rs`. The tests terminate real
child processes:

- After requested.
- After reserved and authorized.
- After started.
- After a provider side effect but before completion.
- After completed.

For each interrupted case, the tests assert exact budget accounting, one recovery
terminal event, structured `Unknown` replay, no provider re-execution, and
idempotent repeated recovery. They also verify requested-only keyed replay
prevention and that completed invocations receive no recovery event or extra
charge. These crash controls are test support, not production crash hooks.

### Property tests

Property-based tests use `proptest` for:

- Supported parent and child schemas and generated JSON instances. If delegation
  accepts the child, every generated instance accepted by the child must also be
  accepted by the parent.
- Generated resource patterns and concrete paths. If `parent.covers(child)` is
  true, every generated path matched by the child must also match the parent.
- Checked reservation arithmetic under generated boundary values, including
  overflow rejection and estimate release.

The complete verification gate runs all existing and new tests, build, Clippy
with warnings denied, documentation, demo, formatting, and diff checks using
Forge.

## Documentation and acceptance

`README.md`, `DESIGN.md`, and the crate documentation describe the durable store,
recovery semantics, complete-descriptor provider rebinding, writer exclusion,
and process-crash boundary. They do not claim host power-loss durability,
multi-writer coordination, online migration, replication, or authenticated
control-plane identities.

The milestone is accepted when a process can be killed at every persisted
invocation stage and restarted with a verified event chain, stable grants and
tokens, exact accounting, correct `Unknown` reconciliation, and no duplicate
provider execution.
