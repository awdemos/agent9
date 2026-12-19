# Restart-Safe Persistence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add single-writer SQLite persistence with stable provider/token rebinding, exact process-crash recovery, and property-tested delegation invariants.

**Architecture:** A shared `agent9-store` crate commits broker records, event entries, artifacts, and idempotency state in atomic write batches. Write-through caches update only after durable commits, while grant transactions hold root-to-leaf budget locks across persistence and apply counters only after commit. Recovery rebuilds runtime state and converts every nonterminal invocation to `Unknown` exactly once.

**Tech Stack:** Rust 2024, Tokio, Serde, rusqlite 0.43 with bundled SQLite, proptest 1.12, thiserror, Forge for every Rust command.

---

## File map

- Create `crates/agent9-store`: storage traits, write batches, SQLite implementation, and store tests.
- Modify `crates/agent9-types/src/ids.rs`: persistent ID allocation with structured errors.
- Modify `crates/agent9-event/src/lib.rs`: persistent event and artifact recovery and write-through commits.
- Create `crates/agent9-grant/src/snapshot.rs`: serializable grant state and restore support.
- Create `crates/agent9-broker/src/persistence.rs`: durable broker records, serialization, loading, and recovery batches.
- Modify `crates/agent9-namespace/src/lib.rs`: capability snapshots and unique-token registry restoration.
- Modify `crates/agent9-broker/src/lib.rs`: persistent control-plane and invocation transitions.
- Create `crates/agent9-broker/src/bin/persistence-crash.rs`: feature-gated subprocess crash driver.
- Create `crates/agent9-broker/tests/recovery.rs`: restart and crash-stage integration tests.
- Modify `crates/agent9-grant/src/lib.rs`: store-first reservation and settlement transactions.
- Modify `crates/agent9-types/src/pattern.rs`: scope property tests.
- Modify `Cargo.toml`, crate manifests, `README.md`, `DESIGN.md`, and the persistence design spec only where implementation behavior requires documentation updates.

## Execution controls

Tasks are sequential because later tasks consume earlier storage and snapshot APIs. One implementer owns one task. Every task requires RED evidence, GREEN evidence, specification review, and code-quality review. Use `CARGO_TARGET_DIR="$PWD/target" forge ...` for every Rust command. Never invoke cargo. Do not edit the environment-provided untracked `.cargo/config.toml`.

### Task 1: Add the transactional SQLite store

**Files:**
- Create: `crates/agent9-store/Cargo.toml`
- Create: `crates/agent9-store/src/lib.rs`
- Create: `crates/agent9-store/src/sqlite.rs`
- Create: `crates/agent9-store/tests/store.rs`
- Modify: `Cargo.toml`

- [ ] **Step 1: Add store contract tests**

Write tests named `commit_is_atomic_and_records_survive_reopen`, `second_live_writer_is_rejected`, and `newer_schema_is_rejected`. Use unique files under `std::env::temp_dir()` and remove them after each test. The atomic test must include:

```rust
let store = SqliteStore::open(&path).unwrap();
let mut batch = WriteBatch::new();
batch.put(Namespace::Meta, b"first".to_vec(), b"committed".to_vec());
store.commit(batch).unwrap();
assert_eq!(
    store.read(Namespace::Meta, b"first").unwrap(),
    Some(b"committed".to_vec())
);

let mut invalid = WriteBatch::new();
invalid.put(Namespace::Meta, b"rollback".to_vec(), b"yes".to_vec());
invalid.put(Namespace::Meta, vec![], b"invalid-empty-key".to_vec());
assert!(store.commit(invalid).is_err());
assert_eq!(store.read(Namespace::Meta, b"rollback").unwrap(), None);
drop(store);
let reopened = SqliteStore::open(&path).unwrap();
assert_eq!(
    reopened.read(Namespace::Meta, b"first").unwrap(),
    Some(b"committed".to_vec())
);
```

The writer test opens the same path twice while the first store is alive and requires `StoreError::WriterLocked`. The schema test writes version 2 with a direct SQLite connection and requires `StoreError::SchemaVersion(2)` on open.

- [ ] **Step 2: Verify RED**

Run:

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-store --test store
```

Expected: FAIL because the crate and `SqliteStore` API do not exist.

- [ ] **Step 3: Implement the store contract**

Add workspace dependencies:

```toml
agent9-store = { path = "crates/agent9-store" }
rusqlite = { version = "0.43", features = ["bundled"] }
```

Implement these public types in `agent9-store/src/lib.rs`:

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(i64)]
pub enum Namespace {
    Meta = 0,
    Events = 1,
    Artifacts = 2,
    Grants = 3,
    Capabilities = 4,
    Providers = 5,
    Approvals = 6,
    Idempotency = 7,
    Invocations = 8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    Put { namespace: Namespace, key: Vec<u8>, value: Vec<u8> },
    Delete { namespace: Namespace, key: Vec<u8> },
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WriteBatch {
    pub operations: Vec<Operation>,
}

impl WriteBatch {
    pub fn new() -> Self { Self::default() }
    pub fn put(&mut self, namespace: Namespace, key: Vec<u8>, value: Vec<u8>) {
        self.operations.push(Operation::Put { namespace, key, value });
    }
    pub fn delete(&mut self, namespace: Namespace, key: Vec<u8>) {
        self.operations.push(Operation::Delete { namespace, key });
    }
}

pub trait Store: Send + Sync + std::fmt::Debug {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;
    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError>;
    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError>;
}
```

Define `StoreError` with `Sqlite`, `Io`, `Serialization`, `SchemaVersion(u64)`, `WriterLocked`, `EventChain(String)`, and `InvalidRecord(String)` variants. Export `SqliteStore` from the crate root.

- [ ] **Step 4: Implement SQLite transactions and writer exclusion**

In `sqlite.rs`, hold `rusqlite::Connection` in a `Mutex`. `SqliteStore::open(path)` must:

```text
1. Create the parent directory when needed.
2. Open read/write/create with no busy timeout.
3. Set journal_mode=WAL, synchronous=NORMAL, foreign_keys=ON, locking_mode=EXCLUSIVE.
4. Create records(namespace INTEGER, key BLOB, value BLOB,
   PRIMARY KEY(namespace, key)).
5. Read or initialize schema_version = 1 in Namespace::Meta.
6. Reject a live second writer with WriterLocked and newer versions with SchemaVersion.
```

Map SQLite locked/busy errors during open to `WriterLocked`. `commit` starts one transaction, rejects an empty key with `InvalidRecord("empty key".into())`, applies every operation, and commits only after all succeed. `entries` returns records ordered by key. Keep all SQL strings static; keys and values are bound parameters.

- [ ] **Step 5: Verify GREEN and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-store
CARGO_TARGET_DIR="$PWD/target" forge clippy -p agent9-store --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="$PWD/target" forge fmt --all -- --check
git add Cargo.toml crates/agent9-store
git commit -m "Add transactional SQLite store"
```

Expected: all three store tests pass, including rollback and reopen behavior.

### Task 2: Persist IDs, events, and artifacts

**Files:**
- Modify: `crates/agent9-types/src/ids.rs`
- Modify: `crates/agent9-store/src/lib.rs`
- Modify: `crates/agent9-store/src/sqlite.rs`
- Modify: `crates/agent9-event/src/lib.rs`
- Modify: `crates/agent9-event/Cargo.toml`
- Create: `crates/agent9-event/tests/persistence.rs`
- Modify: workspace call sites that allocate IDs or append events

- [ ] **Step 1: Add failing persistence tests**

Add tests named `persistent_ids_advance_across_reopen`, `events_and_artifacts_survive_reopen`, and `failed_append_does_not_update_cache`.

The ID test must resemble:

```rust
let store = SqliteStore::open(&path).unwrap();
let ids = IdGen::persistent(store.clone()).unwrap();
let first = ids.capability().unwrap();
drop(ids);
let ids = IdGen::persistent(store).unwrap();
let second = ids.capability().unwrap();
assert!(second.get() > first.get());
```

The event/artifact test appends `NamespaceConstructed`, stores bytes, reopens through `EventLog::recover` and `ArtifactStore::recover`, and asserts identical event hashes, verified chain, artifact ID, digest, and bytes. The failed-commit test uses a small `FailingStore` implementing `Store` whose `commit` returns `StoreError::InvalidRecord("injected".into())`; append must return an error and `EventLog::len()` must remain zero.

- [ ] **Step 2: Verify RED**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-event --test persistence
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-types ids
```

Expected: persistent constructors and fallible allocation/recovery APIs are missing.

- [ ] **Step 3: Add persistent ID allocation**

In `agent9-types/src/ids.rs`, define:

```rust
pub trait IdAllocator: Send + Sync + std::fmt::Debug {
    fn next_id(&self) -> Result<u64, IdGenError>;
    fn reserve_next(&self, next: u64) -> Result<(), IdGenError>;
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdGenError {
    #[error("persistent ID allocation failed: {0}")]
    Storage(String),
    #[error("ID space exhausted")]
    Exhausted,
}
```

Change `IdGen` to a mutex-protected next counter with optional `Arc<dyn IdAllocator>`. Keep `IdGen::new()` for memory mode and add `IdGen::persistent(allocator)`. Every typed allocation (`task`, `grant`, `principal`, `capability`, `target`, `resource`, `invocation`, `artifact`, `approval`) returns `Result<Id, IdGenError>`. Each method advances and reserves the next value before returning. Use `checked_add` and return `Exhausted` rather than wrapping.

Implement `IdAllocator` for `SqliteStore` using the `next_id` metadata key and an atomic metadata write. Convert store failures to `IdGenError::Storage`. Migrate all workspace call sites to handle the new `Result` without discarding errors.

- [ ] **Step 4: Add write-through event and artifact recovery**

Add `agent9-store = { workspace = true }` to `agent9-event`.

For `EventLog`:

```rust
pub fn recover(store: Arc<dyn Store>) -> Result<Arc<EventLog>, EventError>;
pub fn append(&self, event: Event) -> Result<LoggedEvent, EventError>;
pub fn append_with(
    &self,
    event: Event,
    mut batch: WriteBatch,
) -> Result<LoggedEvent, EventError>;
```

`append_with` computes sequence and hash under the existing event lock, adds the serialized `LoggedEvent` to the batch, commits, and only then updates the cache. `append` uses an empty batch. Recovery loads events in sequence order and calls `verify()` before returning. Define `EventError` with `Storage(#[from] StoreError)` and `Serialization(#[from] serde_json::Error)` variants.

For `ArtifactStore`, add `recover(store)` and write-through `put`. Persist an `ArtifactRecord { id, digest, bytes }`, where `bytes` remains a BLOB-compatible `Vec<u8>` in the record's serialized representation or a separate raw-BLOB value. Commit before updating either index. Preserve content deduplication and stable IDs. Extend `ArtifactError` with storage and serialization variants.

Migrate broker, demo, provider, remote, MCP, and sandbox call sites to the fallible event/ID APIs without changing their assertions.

- [ ] **Step 5: Verify GREEN and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-types
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-event
CARGO_TARGET_DIR="$PWD/target" forge test --workspace
git add crates Cargo.toml
git commit -m "Persist identifiers events and artifacts"
```

Expected: all new persistence tests and the existing workspace suite pass.

### Task 3: Recover grants, capabilities, providers, and approvals

**Files:**
- Create: `crates/agent9-grant/src/snapshot.rs`
- Modify: `crates/agent9-grant/src/lib.rs`
- Modify: `crates/agent9-grant/Cargo.toml`
- Modify: `crates/agent9-namespace/src/lib.rs`
- Create: `crates/agent9-broker/src/persistence.rs`
- Modify: `crates/agent9-broker/src/lib.rs`
- Modify: `crates/agent9-broker/Cargo.toml`
- Create: `crates/agent9-broker/tests/restart.rs`
- Modify: `crates/agent9-capability/src/lib.rs`
- Modify: `crates/agent9d/src/main.rs`

- [ ] **Step 1: Add clean-restart tests**

Write `restart_restores_authority_and_idempotency` and `provider_rebind_requires_matching_descriptor`.

The first test must:

```text
1. Open a store, create a broker with persistent events/artifacts, and register echo.
2. Issue a parent and child grant, capability, and exact-chain approval.
3. Reserve and settle cost, complete one keyed invocation, and revoke a separate grant tree.
4. Drop the broker and recover with Broker::recover(store).
5. Assert parent/child rights, limits, depth, revocation and cancellation. Task 4 asserts calls and exact cost.
6. Assert the original token, target, grant, and task are identical.
7. Rebind echo and invoke with the original token.
8. Assert successful and structured-error idempotency replay without re-execution.
9. Assert the event chain verifies and newly allocated IDs exceed pre-restart IDs.
```

The provider test attempts to bind a descriptor with a different capability ID or version and requires `BrokerError::ProviderBindingMismatch`, leaving the correct target unavailable until the proper provider is bound.

- [ ] **Step 2: Verify RED**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test restart
```

Expected: snapshots, durable broker records, and `Broker::recover` are missing.

- [ ] **Step 3: Add grant and capability snapshots**

In `agent9-grant/src/snapshot.rs`, define a serializable `GrantSnapshot` with every field required by the spec:

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantSnapshot {
    pub id: GrantId,
    pub parent: Option<GrantId>,
    pub principal: PrincipalId,
    pub rights: Rights,
    pub limits: GrantLimits,
    pub depth: u8,
    pub revoked: bool,
    pub calls_used: u64,
    pub cost_spent: Money,
    pub cost_overflowed: bool,
}
```

Add `Grant::snapshot()`, `Grant::snapshot_chain()` ordered leaf-to-root, and `Grant::restore_snapshots(Vec<GrantSnapshot>) -> Result<HashMap<GrantId, Arc<Grant>>, GrantRestoreError>`. Restore in increasing depth, require each parent to exist, rebuild weak children, and cancel restored revoked grants. Reject duplicate IDs, missing parents, and invalid depth with structured errors.

In `agent9-namespace`, add serializable `CapSnapshot { token, target, grant, task }`, `Cap::snapshot()`, `CapRegistry::snapshots()`, and `CapRegistry::restore(snapshots, grants)`. Change registration to reject duplicate token values with `NamespaceError::DuplicateToken` and require every restored grant to exist.

- [ ] **Step 4: Persist broker control-plane state**

Create `agent9-broker/src/persistence.rs` for durable record serialization and loading. Add Serde to `Approval` and `CallError`. Define records for providers, approvals, and idempotency using the field lists in the design spec.

Add `store: Option<Arc<dyn Store>>` and persisted provider descriptors to `Broker`. Implement:

```rust
pub fn recover(store: Arc<dyn Store>) -> Result<Broker, BrokerError>;
pub fn rebind_provider(
    &self,
    target: TargetId,
    provider: Arc<dyn Capability>,
) -> Result<(), BrokerError>;
```

`recover` shares the store with `EventLog::recover` and `ArtifactStore::recover`, restores grants/capabilities/providers/approvals/idempotency, and leaves invocation reconciliation for Task 4. `rebind_provider` checks target existence, descriptor capability ID, and version before inserting the provider.

Make registration, grant/capability issuance, delegation, revocation, and approval insertion commit their complete records and event entries through `EventLog::append_with`. Return structured `BrokerError::Storage`, `BrokerError::Event`, and `BrokerError::ProviderBindingMismatch` errors. Add storage/event variants to `DeriveNamespaceError`. Apply in-memory changes only after successful commits. Capability issuance checks both registry and persistent token uniqueness.

Add `agent9-store = { workspace = true }` and `agent9-grant` snapshot dependencies as required. Update the demo and all call sites for the new `Result` APIs.

- [ ] **Step 5: Verify GREEN and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-namespace
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test restart
CARGO_TARGET_DIR="$PWD/target" forge test --workspace
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
git add crates Cargo.toml
git commit -m "Recover broker authority state"
```

Expected: clean restart preserves every authority and replay invariant, and existing tests remain green.

### Task 4: Persist invocation stages and reconcile crashes

**Files:**
- Modify: `crates/agent9-grant/src/lib.rs`
- Modify: `crates/agent9-broker/src/persistence.rs`
- Modify: `crates/agent9-broker/src/lib.rs`
- Modify: `crates/agent9-broker/Cargo.toml`
- Create: `crates/agent9-broker/src/bin/persistence-crash.rs`
- Create: `crates/agent9-broker/tests/recovery.rs`

- [ ] **Step 1: Add stage-recovery tests**

Create `recovery.rs` with tests named `requested_recovers_unknown_without_budget`, `reserved_recovers_unknown_with_estimate_once`, `started_recovers_unknown_without_reexecution`, `completed_restart_does_not_reconcile`, and `repeated_recovery_is_idempotent`.

Use a feature-gated subprocess driver that accepts a database path, stage, and optional provider-output path. Exercise `requested`, `reserved`, `started`, and `completed` through environment variables `AGENT9_CRASH_AFTER` and `AGENT9_PROVIDER_OUTPUT`. Terminate with `std::process::exit` only inside the `test-util` feature. Provide an empty `main` when the feature is disabled.

Each interrupted test reopens with `Broker::recover`, extracts the original request ID, and asserts:

```rust
let original_invocation = broker.events().entries().iter().find_map(|entry| {
    match entry.event {
        Event::CapabilityRequested { invocation, .. } => Some(invocation),
        _ => None,
    }
}).unwrap();
assert!(matches!(
    broker.invoke(&token, TaskId::new(1), args).await,
    Err(BrokerError::Provider(CallError::Unknown(_)))
));
assert_eq!(broker.events().entries().iter().filter(|entry| matches!(
    entry.event,
    Event::InvocationFailed {
        invocation: original_invocation,
        terminal: TerminalState::Unknown,
        ..
    }
)).count(), 1);
```

Also assert exact cost and calls, one provider-side effect at most, verified event chain, no new token, and no provider execution during `recover` itself. The completed test preserves its original success or error and adds no recovery terminal event. Reopening twice produces the same counts and costs.

- [ ] **Step 2: Verify RED**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --features test-util --test recovery
```

Expected: invocation records, crash points, and reconciliation are missing.

- [ ] **Step 3: Add store-first grant transactions**

Add `agent9-store = { workspace = true }` to `agent9-grant` and define:

```rust
#[derive(Debug, thiserror::Error)]
pub enum GrantTransactionError {
    #[error(transparent)]
    Check(#[from] GrantCheckError),
    #[error(transparent)]
    Store(#[from] agent9_store::StoreError),
}
```

Implement `reserve_with`, `Reservation::settle_with`, and `Reservation::release_with` taking `FnOnce(&[GrantSnapshot]) -> Result<(), StoreError>`. Keep the existing `reserve`, `settle`, and `release` as no-persistence wrappers.

For each operation:

```text
1. Collect the grant chain root-to-leaf.
2. Acquire every budget lock in that order and hold all guards through commit.
3. Recheck revocation, expiry, calls, and cost.
4. Compute planned post-operation GrantSnapshot values without mutating atomics.
5. Invoke the persistence closure with those planned snapshots.
6. Apply the checked counters only after the closure commits.
```

This replaces recursive partial reservation with one chain-wide transaction. It prevents ancestor rollback leaks and ensures failed commits leave counters unchanged. Use saturating/checked arithmetic rules from the hardened implementation and do not hold a lock across `.await`.

- [ ] **Step 4: Persist invocation stages and recovery**

In `agent9-broker/src/persistence.rs`, define:

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InvocationStage {
    Requested,
    Reserved,
    Started,
    Completed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvocationRecord {
    pub invocation: InvocationId,
    pub task: TaskId,
    pub capability: CapabilityId,
    pub grant: GrantId,
    pub principal: PrincipalId,
    pub request_digest: String,
    pub declared_cost: Money,
    pub idempotency_key: Option<String>,
    pub stage: InvocationStage,
    pub terminal: Option<TerminalState>,
}
```

Persist requested records with `CapabilityRequested`. Persist denial records as `Completed` with their denial event. Persist grant snapshots, idempotency `InFlight`, and `InvocationAuthorized` through `reserve_with`. Commit `Started` before spawning provider work. Commit terminal grant adjustments, invocation completion, terminal event, and completed idempotency outcome through `settle_with` or `release_with`.

Preserve progress shutdown, provider-result precedence, per-invocation cancellation, replay terminal events, and all existing error mappings. No provider code may run before the `Started` commit. Recovery skips `Completed`, converts every other invocation to `Unknown` in one batch per record, creates or completes keyed outcomes with structured `Unknown`, and leaves estimates untouched. Creating a keyed `Unknown` outcome for a requested-only record prevents an interrupted keyed request from executing during replay. Repeated recovery must skip those terminal records.

- [ ] **Step 5: Verify GREEN and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --features test-util --test recovery
CARGO_TARGET_DIR="$PWD/target" forge test --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
git add crates Cargo.toml
git commit -m "Reconcile interrupted invocations"
```

Expected: every crash stage recovers correctly, and all existing lifecycle and authority tests pass with all features.

### Task 5: Add schema, scope, and arithmetic property tests

**Files:**
- Modify: `Cargo.toml`
- Modify: `crates/agent9-grant/Cargo.toml`
- Modify: `crates/agent9-grant/src/lib.rs`
- Modify: `crates/agent9-types/Cargo.toml`
- Modify: `crates/agent9-types/src/pattern.rs`

- [ ] **Step 1: Add property tests**

Add `proptest = "1.12"` to workspace dependencies and `proptest = { workspace = true }` as crate dev-dependencies. Define these concrete strategies in the existing grant and pattern test modules:

```rust
#[derive(Clone, Debug)]
struct SchemaPair {
    parent: schemars::Schema,
    child: schemars::Schema,
}

fn schema_pair(parent: Value, child: Value) -> SchemaPair {
    SchemaPair {
        parent: serde_json::from_value(parent).unwrap(),
        child: serde_json::from_value(child).unwrap(),
    }
}

fn supported_schema_pairs() -> impl Strategy<Value = SchemaPair> {
    prop::sample::select(vec![
        schema_pair(json!(true), json!(false)),
        schema_pair(
            json!({
                "type": "object",
                "properties": {"environment": {"type": "string", "enum": ["staging", "production"]}},
                "required": ["environment"]
            }),
            json!({
                "type": "object",
                "properties": {"environment": {"type": "string", "const": "staging"}},
                "required": ["environment"]
            }),
        ),
        schema_pair(
            json!({"type": "object", "additionalProperties": false}),
            json!({"type": "object", "additionalProperties": false}),
        ),
        schema_pair(
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "array",
                "items": false
            }),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "array",
                "items": false
            }),
        ),
        schema_pair(
            json!({"$defs": {"strict": {"type": "string"}}, "$ref": "#/$defs/strict"}),
            json!({"$defs": {"strict": {"type": "string"}}, "$ref": "#/$defs/strict"}),
        ),
    ])
}

fn supported_json_instances() -> impl Strategy<Value = Value> {
    prop::sample::select(vec![
        json!(null),
        json!(true),
        json!(42),
        json!("staging"),
        json!(["safe", "unexpected"]),
        json!({"environment": "staging"}),
        json!({"environment": "production"}),
        json!({"environment": "staging", "privileged": true}),
    ])
}

fn resource_segment() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{1,4}",
        Just("*".to_string()),
        Just("**".to_string()),
    ]
}

fn resource_pattern() -> impl Strategy<Value = ResourcePattern> {
    prop::collection::vec(resource_segment(), 1..5).map(|segments| {
        ResourcePattern::parse(&format!("/{}", segments.join("/"))).unwrap()
    })
}

fn concrete_resource_path() -> impl Strategy<Value = String> {
    prop::collection::vec("[a-z]{1,4}", 1..5)
        .map(|segments| format!("/{}", segments.join("/")))
}
```

Use `proptest::prelude::*` and `serde_json::{json, Value}` in the grant tests. Add the properties with a fully constructed limits value:

```rust
proptest! {
    #[test]
    fn accepted_schema_narrowing_never_broadens_instances(
        pair in supported_schema_pairs(),
        instance in supported_json_instances(),
    ) {
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            GrantLimits {
                expires_at: in_seconds(3600),
                max_calls: None,
                max_cost: None,
                max_delegation_depth: 3,
                argument_schema: Some(pair.parent.clone()),
                scopes: vec![],
            },
        );
        let child_request = DelegationRequest {
            principal: PrincipalId::new(2),
            rights: Rights::INVOKE,
            expires_at: parent.limits().expires_at,
            argument_schema: Some(pair.child.clone()),
            ..Default::default()
        };
        if parent.delegate(GrantId::new(2), child_request).is_ok() {
            let parent_validator = jsonschema::validator_for(pair.parent.as_value()).unwrap();
            let child_validator = jsonschema::validator_for(pair.child.as_value()).unwrap();
            prop_assert!(!child_validator.is_valid(&instance) || parent_validator.is_valid(&instance));
        }
    }

    #[test]
    fn reservation_boundaries_are_conservative(first in any::<u64>(), second in any::<u64>()) {
        let grant = Grant::issue(
            GrantId::new(1), PrincipalId::new(1), Rights::INVOKE,
            limits(None, None, 0),
        );
        let first_reservation = grant.reserve(Money { micros: first }).unwrap();
        let before_calls = grant.calls_used();
        let before_cost = grant.cost_spent().micros;
        let second_reservation = grant.reserve(Money { micros: second });
        if first.checked_add(second).is_some() {
            let reservation = second_reservation.unwrap();
            reservation.release();
            prop_assert_eq!(grant.cost_spent().micros, before_cost);
        } else {
            prop_assert!(matches!(second_reservation, Err(GrantCheckError::CostExhausted)));
            prop_assert_eq!(grant.cost_spent().micros, before_cost);
            prop_assert_eq!(grant.calls_used(), before_calls);
        }
        first_reservation.release();
    }
}
```

Add the scope property to `pattern.rs`:

```rust
proptest! {
    #[test]
    fn covered_scopes_never_broaden_paths(
        parent in resource_pattern(),
        child in resource_pattern(),
        path in concrete_resource_path(),
    ) {
        if parent.covers(&child) {
            prop_assert!(!child.matches(&path) || parent.matches(&path));
        }
    }
}
```

- [ ] **Step 2: Run the properties and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant accepted_schema_narrowing_never_broadens_instances
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-types covered_scopes_never_broaden_paths
CARGO_TARGET_DIR="$PWD/target" forge test --workspace --all-features
git add Cargo.toml crates/agent9-grant crates/agent9-types
git commit -m "Property-test delegation invariants"
```

Expected: properties pass with deterministic seeds and existing regression witnesses remain green. Any real counterexample returns to the owning grant or types task before continuation.

### Task 6: Document persistence and run final verification

**Files:**
- Modify: `README.md`
- Modify: `DESIGN.md`
- Modify: `docs/superpowers/specs/2026-12-18-persistence-recovery-design.md`
- Modify: crate-level docs in files changed by this plan

- [ ] **Step 1: Align documentation with implementation**

Document `agent9-store`, `SqliteStore::open`, `Broker::recover`, provider rebinding, stable tokens, exclusive writer behavior, schema v1, and process-crash `Unknown` recovery. State that WAL `synchronous=NORMAL` targets process crashes and does not claim host power-loss durability. Keep multi-writer coordination, online migration, replication, and authenticated control-plane identities out of scope.

Update stale in-memory statements and fallible public API examples. Do not add em dash characters.

- [ ] **Step 2: Run the complete gate**

```bash
CARGO_TARGET_DIR="$PWD/target" forge fmt --all
CARGO_TARGET_DIR="$PWD/target" forge test --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge build --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge clippy --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="$PWD/target" forge doc --workspace --no-deps
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
CARGO_TARGET_DIR="$PWD/target" forge fmt --all -- --check
git diff --check
```

Expected: all tests, including subprocess recovery and properties, pass. The demo remains behaviorally correct.

- [ ] **Step 3: Commit and request final adversarial review**

```bash
git add README.md DESIGN.md docs crates
git commit -m "Document durable recovery"
```

Request independent reviews for storage transactions and writer ownership, broker/recovery correctness, and Rust/API/test quality. Confirmed Critical or Important findings return to the owning task. Completion requires clean reviews and the full Forge gate.
