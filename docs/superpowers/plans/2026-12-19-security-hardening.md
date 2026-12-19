# Security Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every confirmed issue in the adversarial review summary and prove each fix with its original attack or failure witness.

**Architecture:** Harden the existing crates in dependency order: storage and audit primitives, authority and invocation, artifact provenance, then remote, MCP, and sandbox adapters. Fail closed on incomplete identity, resources, outcomes, and persistence ownership. Preserve persisted v1 readability and use an authenticated remote wire protocol v2.

**Tech Stack:** Rust 2024, Tokio, SQLite through rusqlite, BLAKE3, Serde, JSON Schema, Forge, existing proptest and integration-test infrastructure.

---

### Task 1: Enforce SQLite ownership and append-only record identity

**Files:**
- Modify: `crates/agent9-store/src/lib.rs`
- Modify: `crates/agent9-store/src/sqlite.rs`
- Test: `crates/agent9-store/tests/store.rs`
- Modify: `crates/agent9-event/src/lib.rs`
- Test: `crates/agent9-event/tests/persistence.rs`

- [ ] **Step 1: Write failing ownership and stale-handle tests**

Add `existing_store_rejects_second_live_writer`, `dual_event_logs_cannot_overwrite_history`, `event_batches_cannot_mutate_event_namespace`, and `dual_artifact_stores_cannot_reuse_ids`. The ownership test creates and closes a store, opens one handle without writing, then requires the second open to return `StoreError::WriterLocked`. The dual-log test recovers two logs, appends different events, and requires the stale append to fail with the first durable event intact. The artifact test writes different bytes through two recovered handles and requires distinct stable IDs.

- [ ] **Step 2: Run the tests and verify the original failures**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-store --test store existing_store_rejects_second_live_writer
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-event --test persistence dual_
```

Expected: the second store open succeeds, the second event overwrites sequence history, and the second artifact reuses ID 0.

- [ ] **Step 3: Add conditional inserts and force ownership**

Add this operation and builder:

```rust
PutIfAbsent {
    namespace: Namespace,
    key: Vec<u8>,
    value: Vec<u8>,
},
```

```rust
pub fn put_if_absent(&mut self, namespace: Namespace, key: Vec<u8>, value: Vec<u8>) {
    self.operations.push(Operation::PutIfAbsent { namespace, key, value });
}
```

Map `PutIfAbsent` to `INSERT INTO records (namespace, key, value) VALUES (?1, ?2, ?3)` and map `SQLITE_CONSTRAINT` to `StoreError::InvalidRecord("record already exists")`. Wrap open-time DDL and `initialize_schema` in `transaction_with_behavior(TransactionBehavior::Exclusive)` and commit before returning. Reject empty and `:memory:` paths.

Reject caller operations whose namespace is `Namespace::Events` in `append_many_with`, then add new events with `put_if_absent`. Artifact writes use conditional insertion and on conflict read the winner: adopt identical bytes, otherwise refresh the candidate and retry with the next unused ID.

- [ ] **Step 4: Run focused and crate tests**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-store --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-event --all-features
```

Expected: all tests pass, including existing rollback and recovery tests.

- [ ] **Step 5: Commit**

```sh
git add crates/agent9-store crates/agent9-event && git commit -m "fix: enforce durable ownership and append-only identity"
```

### Task 2: Close delegation and provider identity escalation

**Files:**
- Modify: `crates/agent9-grant/src/lib.rs`
- Modify: `crates/agent9-broker/src/lib.rs`
- Modify: `crates/agent9-broker/src/persistence.rs`
- Test: `crates/agent9-broker/tests/security.rs`
- Test: `crates/agent9-broker/tests/restart.rs`

- [ ] **Step 1: Add failing schema, resource, identity, and descriptor tests**

Add the exact `minContains: 0` and Draft 7 `contentEncoding` witnesses from the spec to `schema_escalation_witnesses_are_rejected`. Assert with `jsonschema::validator_for` that each witness is parent-invalid and child-valid, then require `ArgumentSchemaEscalation`.

Add `scoped_invocation_requires_covered_resources`, using arguments such as:

```json
{"resources":["/repo/production/config"]}
```

Require denial under `/repo/staging/**`, success under `/repo/staging/config`, and denial of a side-effecting scoped call without `resources`.

Add `duplicate_capability_identity_is_rejected`, `descriptor_input_schema_is_enforced`, and `invalid_descriptor_output_is_unknown`. Count provider calls to prove invalid input never executes.

- [ ] **Step 2: Verify red**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant schema_escalation_witnesses_are_rejected
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security scoped_invocation_requires_covered_resources
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security descriptor_
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security duplicate_capability_identity_is_rejected
```

Expected: delegation accepts widening schemas, production resources execute, duplicate registration succeeds, and descriptor-invalid values reach or leave the provider.

- [ ] **Step 3: Implement conservative attenuation and exact identity**

Require equality for interacting keyword groups:

```rust
const CONTAINS_MODIFIERS: &[&str] = &["contains", "minContains", "maxContains"];
const CONTENT_MODIFIERS: &[&str] = &["contentEncoding", "contentMediaType"];
```

When a parent tree contains any member of a group, require every member of that group to be identical in the child tree. Apply recursively.

During registration and persisted provider loading, build a `BTreeMap<(CapabilityId, String), TargetId>` and reject duplicates before events or live state publication.

- [ ] **Step 4: Enforce resources and descriptor schemas**

Parse the reserved `resources` argument into concrete `AgentPath` values. Require each target to be covered by every scoped ancestor. Require at least one target for side-effecting invocation under scoped grants. Keep targets inside `args`, so request digests bind them.

Compile descriptor schemas at registration and rebinding. Validate input before approval and reservation. Validate successful output before finalization and map post-execution output validation failure to `CallError::Unknown`.

- [ ] **Step 5: Verify and commit**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features
git add crates/agent9-grant crates/agent9-broker && git commit -m "fix: close delegated authority escalation"
```

Expected: all grant and broker tests pass.

### Task 3: Correct approval, deadline, abort, progress, and token behavior

**Files:**
- Modify: `crates/agent9-broker/src/lib.rs`
- Test: `crates/agent9-broker/tests/security.rs`
- Modify: `crates/agent9-namespace/src/lib.rs`
- Modify: `crates/agent9-capability/src/lib.rs`
- Test: `crates/agent9-capability/src/lib.rs`

- [ ] **Step 1: Add failing timing and provenance tests**

Add deterministic tests named `approval_expiry_is_rechecked_under_budget_locks`, `expired_deadline_prevents_provider_entry`, `aborted_started_provider_is_unknown`, `provider_cannot_forge_progress_attribution`, and `cap_snapshot_debug_redacts_token`. Use barriers rather than sleeps for lock and completion ordering. The abort test records a side-effect marker, blocks, is cancelled, and requires `Unknown`, retained estimate, and keyed `Unknown` replay.

- [ ] **Step 2: Verify red**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security aborted_started_provider_is_unknown
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security expired_deadline_prevents_provider_entry
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security provider_cannot_forge_progress_attribution
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-namespace cap_snapshot_debug_redacts_token
```

Expected: aborted execution returns `Cancelled`, expired deadlines still spawn, forged IDs reach events, and token bytes appear in debug output.

- [ ] **Step 3: Implement fail-closed timing and outcomes**

Recheck the selected approval in the locked reservation closure. Check `Instant::now() >= deadline` before committing `Started` and at the first line of `invoke_provider`. Map `JoinError::is_cancelled()` after spawned execution to `CallError::Unknown` and retain `descriptor.declared_cost`.

In the progress drain, replace provider identity with the captured owner:

```rust
Event::InvocationProgress { invocation, note: note.note }
```

Implement manual `Debug` for `CapSnapshot`, exposing target, grant, and task but omitting `token`.

- [ ] **Step 4: Verify and commit**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-namespace --all-features
git add crates/agent9-broker crates/agent9-namespace && git commit -m "fix: preserve invocation timing and provenance"
```

Expected: all tests pass with deterministic race witnesses.

### Task 4: Make derivation and artifact provenance atomic

**Files:**
- Modify: `crates/agent9-capability/src/lib.rs`
- Modify: `crates/agent9-broker/src/lib.rs`
- Modify: `crates/agent9-broker/src/persistence.rs`
- Modify: `crates/agent9-broker/src/bin/persistence-crash.rs`
- Test: `crates/agent9-broker/tests/recovery.rs`
- Test: `crates/agent9-broker/tests/security.rs`
- Test: `crates/agent9-broker/tests/restart.rs`

- [ ] **Step 1: Add failing artifact and derivation tests**

Add `foreign_artifact_reference_is_unknown`, `retained_artifact_writer_closes_at_settlement`, `artifact_events_and_replay_survive_reopen`, and `typed_adapter_preserves_artifacts`. Require one `ArtifactCommitted` per returned artifact and identical references on immediate and recovered replay.

Add a subprocess `derivation_before_final_commit_recovers_no_partial_authority` crash point. After recovery, require no live child grant or capability and no derivation-success event.

- [ ] **Step 2: Verify red**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security artifact_
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features --test recovery derivation_before_final_commit_recovers_no_partial_authority
```

Expected: foreign IDs succeed, replay drops artifacts, retained writes succeed, and partial derivation authority recovers live.

- [ ] **Step 3: Add invocation-scoped artifact ledgers**

Give `ScopedArtifactWriter` shared state with a `BTreeSet<ArtifactId>` and closed flag. `put` records successful IDs and rejects writes after closure. Add broker-owned methods to list IDs and close the ledger. `TypedAdapter` populates `Output::artifacts` from that ledger.

Extend completed idempotency outcomes compatibly:

```rust
Completed {
    result: Result<Value, CallError>,
    terminal: TerminalState,
    #[serde(default)]
    artifacts: Vec<ArtifactId>,
},
```

Return the recorded vector on replay. Finalization rejects foreign IDs as `Unknown`, appends `ArtifactCommitted` events in the terminal batch, and closes the writer after settlement.

- [ ] **Step 4: Commit derivation as one transaction**

Use the existing pending-delegation mechanism to prepare grants privately. Accumulate every grant snapshot, capability snapshot, and both derivation events into one `WriteBatch`. Commit once, then link grants and register capabilities. On pre-commit crash no authority exists; on post-commit crash the complete derivation recovers.

- [ ] **Step 5: Verify and commit**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-capability --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features
git add crates/agent9-capability crates/agent9-broker && git commit -m "fix: atomicize derivation and artifact provenance"
```

Expected: all artifact, restart, security, and process-crash tests pass.

### Task 5: Upgrade remote providers to authenticated protocol v2

**Files:**
- Modify: `crates/agent9-remote/src/lib.rs`
- Modify: `crates/agent9-remote/Cargo.toml`
- Modify: `Cargo.toml`
- Test: `crates/agent9-remote/tests/remote.rs`

- [ ] **Step 1: Add failing protocol and semantic tests**

Use raw TCP clients for `unauthenticated_invoke_and_reconcile_are_rejected` and `oversized_frame_is_rejected_before_allocation`. Add `reconciliation_is_identity_scoped`, `duplicate_key_cannot_overwrite_outcome`, `remote_preserves_cost_errors_and_artifacts`, `remote_cancel_reaches_provider`, and `disconnect_cancels_server_invocation`. Include an honest provider with nonzero cost and a provider retaining a progress clone after completion.

- [ ] **Step 2: Verify red**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-remote --test remote unauthenticated_
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-remote --test remote remote_preserves_cost_errors_and_artifacts
```

Expected: unauthenticated operations execute or disclose outcomes, frames allocate by peer length, costs become zero, artifacts disappear, and cancellation is ignored.

- [ ] **Step 3: Implement authenticated bounded framing**

Add `RemoteCredentials { identity, key }` and server identity configuration. Implement versioned client/server hello nonces and keyed BLAKE3 proofs. Perform authentication before any `Describe`, `Invoke`, or `Reconcile`. Add a shared `MAX_FRAME_BYTES`, checked outbound `u32::try_from`, and pre-allocation inbound rejection.

Strictly deserialize descriptor schemas, approval, idempotency, and scopes with `Result<Descriptor, RemoteError>`.

- [ ] **Step 4: Implement owned invocation and complete outcomes**

Track active calls by invocation and authenticated identity. Register cancellation tokens, enforce admission limits, and cancel on `Cancel` or disconnect. Reserve reconciliation keys before execution and bind request digests. Replace global bare-key lookup with identity-scoped records.

Serialize structured errors, actual cost, and artifact bytes with expected digests. Finalize outcomes before draining bounded progress. Reconstitute artifacts through the caller's scoped writer and verify digests.

- [ ] **Step 5: Verify and commit**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-remote --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features
git add Cargo.toml Cargo.lock crates/agent9-remote && git commit -m "fix: authenticate and complete remote provider protocol"
```

Expected: all raw-peer, lifecycle, broker, and reconciliation tests pass.

### Task 6: Harden MCP protocol and process lifecycle

**Files:**
- Modify: `crates/agent9-mcp/src/lib.rs`
- Modify: `crates/agent9-mcp/src/bin/mock-mcp.rs`
- Test: `crates/agent9-mcp/tests/mcp.rs`

- [ ] **Step 1: Add failing MCP witnesses**

Add `colliding_server_request_does_not_complete_tool_call`, `malformed_response_is_not_success`, `eof_after_dispatch_is_unknown`, `oversized_response_line_is_bounded`, `cancelled_request_removes_waiter`, and `dropping_handles_kills_child`. The EOF test records a side effect before exit. The child test uses its PID as a termination witness.

- [ ] **Step 2: Verify red**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-mcp --test mcp colliding_server_request_does_not_complete_tool_call
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-mcp --test mcp eof_after_dispatch_is_unknown
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-mcp --test mcp dropping_handles_kills_child
```

Expected: null success, definite provider failure, and a surviving child.

- [ ] **Step 3: Implement strict messages and cleanup guards**

Reject `method` messages during response dispatch and require `jsonrpc == "2.0"` plus exactly one of `result` or `error`. Replace unbounded `lines()` with a length-checked newline reader. Introduce a pending-request guard whose `Drop` removes the matching ID.

Move pending state outside `McpConnection` or capture only `Weak` in the reader. Ensure the last external handle closes stdin and activates child cleanup.

- [ ] **Step 4: Preserve uncertainty**

Map only definitive server and tool errors to `CallError::Provider`. Map EOF, timeout, malformed terminal responses, channel loss, and potentially partial writes after dispatch to `CallError::Unknown`.

- [ ] **Step 5: Verify and commit**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-mcp --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features
git add crates/agent9-mcp && git commit -m "fix: harden MCP protocol and child lifecycle"
```

Expected: all MCP and broker integration tests pass.

### Task 7: Enforce sandbox resource and process bounds

**Files:**
- Modify: `crates/agent9-sandbox/src/lib.rs`
- Modify: `crates/agent9-sandbox/Cargo.toml`
- Modify: `Cargo.toml`
- Test: `crates/agent9-sandbox/tests/sandbox.rs`

- [ ] **Step 1: Add failing sandbox witnesses**

Add `surplus_arguments_are_rejected`, `pre_cancelled_invocation_does_not_spawn`, `output_cap_bounds_live_capture`, `cancellation_kills_process_group`, and `workdir_replacement_cannot_escape`. Use `/usr/bin/yes` or a bounded test helper for output, and a shell helper whose grandchild writes a heartbeat for process-group verification.

- [ ] **Step 2: Verify red**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-sandbox --test sandbox surplus_arguments_are_rejected
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-sandbox --test sandbox cancellation_kills_process_group
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-sandbox --test sandbox output_cap_bounds_live_capture
```

Expected: surplus arguments append, descendants survive, and output buffers before truncation.

- [ ] **Step 3: Implement exact arity and bounded streaming**

Reject remaining arguments after placeholder expansion. Check cancellation before resolving or spawning. Replace `wait_with_output` with concurrent stdout/stderr tasks that retain at most `cap + 1` bytes, mark truncation, and drain or terminate without unbounded retention.

- [ ] **Step 4: Pin directories and kill groups on Unix**

Open and verify the canonical directory by device and inode, retain its descriptor, and use `fchdir` in `pre_exec`. Start a new process group and signal the negative process-group ID on cancellation, timeout, and drop. Keep unsafe blocks minimal with safety comments. Map post-spawn kill, wait, and I/O failures to `Unknown`.

- [ ] **Step 5: Verify and commit**

Run:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-sandbox --all-features
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --all-features
git add Cargo.toml Cargo.lock crates/agent9-sandbox && git commit -m "fix: enforce sandbox memory and process bounds"
```

Expected: all sandbox and broker tests pass without leaked helper processes.

### Task 8: Update assurance documentation and verify the deliverable

**Files:**
- Modify: `README.md`
- Modify: `DESIGN.md`
- Modify: `docs/superpowers/specs/2026-12-19-security-hardening-design.md` only if implemented behavior differs

- [ ] **Step 1: Update guarantees and commands**

Document authenticated remote protocol v2, frame and progress limits, scoped `resources`, artifact provenance, conditional event inserts, atomic derivation, MCP uncertainty, and sandbox bounds. Use:

```sh
forge test --workspace --all-features
```

as the standard test command. Record any intentional API or persisted-format compatibility constraints.

- [ ] **Step 2: Run the complete Forge gate**

```sh
CARGO_TARGET_DIR="$PWD/target" forge test --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge build --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge clippy --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="$PWD/target" forge doc --workspace --no-deps
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
CARGO_TARGET_DIR="$PWD/target" forge fmt --all -- --check
git diff --check
git status --short
```

Expected: every command exits zero, the demo prints `event chain: valid`, and only intended files differ.

- [ ] **Step 3: Commit the verified milestone**

```sh
git add README.md DESIGN.md && git commit -m "docs: document hardened runtime boundaries"
```

- [ ] **Step 4: Run 10 fresh adversarial waves**

Review the final committed HEAD with independent lanes for architecture, SQLite, grants, invocation, concurrency, provider adapters, audit integrity, robustness, assurance, and cross-wave exploit validation. Require exact code evidence and regression witnesses for any new finding.

- [ ] **Step 5: Triage the final swarm**

Classify each result as confirmed, hypothesis, duplicate, documented non-goal, or rejected. Do not claim all findings fixed unless every original regression passes and the final swarm's confirmed release blockers are resolved.
