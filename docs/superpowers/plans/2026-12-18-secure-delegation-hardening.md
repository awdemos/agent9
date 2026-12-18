# Secure Delegation Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every unconditional Critical and Important finding from the three-lane adversarial review and prove each fix with regression tests.

**Architecture:** Keep the in-process trusted control plane specified for Slice 5. Strengthen grant attenuation and accounting, bind capabilities to task and capability identity, authenticate parent mounts, supervise invocation cleanup independently of caller cancellation, and make audit events reconstruct authority and derivation lineage.

**Tech Stack:** Rust 2024, Tokio, Serde JSON, schemars, jsonschema, thiserror, Forge for all Rust build, test, lint, documentation, formatting, and run commands.

---

## Scope and invariants

- Agents receive namespaces and opaque tokens. `ControlPlane`, provider registration, and approval insertion remain trusted in-process APIs. This plan does not add IPC or an authentication service.
- Every child schema accepts only arguments accepted by its parent. Exact schema inheritance remains valid, and the existing staging-only narrowing remains valid.
- Reservations never wrap or erase live reservations. Finite budgets remain aggregate across ancestors.
- A capability token is registered for exactly one provider target, grant, capability identity, and task.
- Approval and idempotency records cannot cross capability identities or canonical requests.
- Caller abandonment cannot skip provider settlement or terminal audit events.
- Denied, revoked, delegated, derived, and rolled-back operations have reconstructable event lineage.

### Task 1: Restore grant and scope invariants

**Files:**
- Modify: `crates/agent9-grant/src/lib.rs`
- Modify: `crates/agent9-grant/Cargo.toml` to use the existing workspace `jsonschema` dependency as a dev-dependency
- Modify: `crates/agent9-types/src/pattern.rs`

- [ ] **Step 1: Add arithmetic, identity, and scope regression tests**

Add tests with these concrete assertions to the existing test modules:

```rust
#[test]
fn reservation_rejects_representational_overflow() {
    let grant = Grant::issue(
        GrantId::new(1), PrincipalId::new(1), Rights::INVOKE,
        limits(None, None, 0),
    );
    let first = grant.reserve(Money { micros: u64::MAX }).unwrap();
    assert!(matches!(
        grant.reserve(Money { micros: 1 }),
        Err(GrantCheckError::CostExhausted)
    ));
    first.settle(Money { micros: 1 });
    assert_eq!(grant.cost_spent().micros, 1);
}

#[test]
fn revocation_uses_grant_identity_not_caller_supplied_ids() {
    let parent = root(Rights::INVOKE | Rights::DELEGATE);
    let child = parent.delegate(GrantId::new(1), req(Rights::INVOKE)).unwrap();
    parent.revoke();
    assert!(child.is_revoked());
    assert!(child.cancellation().is_cancelled());
}
```

Build a 255-level chain using the root's exact `limits().expires_at`, then assert that another delegation returns `AttenuationError::DepthExhausted` without panicking. In `pattern.rs`, assert all of:

```rust
assert!(!p("/repo/*").covers(&p("/repo/**")));
assert!(p("/repo/**").covers(&p("/repo/**")));
assert!(!p("/repo/*").matches("/repo/a/b"));
assert!(p("/repo/**").matches("/repo/a/b"));
```

- [ ] **Step 2: Add all six schema escalation witnesses**

Use a helper that creates a parent grant, attempts delegation with the child schema, and requires `ArgumentSchemaEscalation`. Cover these exact parent-to-child changes:

```text
1. Draft-07 staging-only object: child adds $ref = #/definitions/anything
   and definitions.anything = true.
2. Parent additionalProperties = false: child adds patternProperties.* = true.
3. Draft 2020-12 parent items = false: child adds prefixItems = [true].
4. Parent unevaluatedProperties = false: child adds properties.privileged = true.
5. Parent unevaluatedItems = false with prefixItems const safe: child adds items = true.
6. Parent tree containing $dynamicRef: child adds a root $dynamicAnchor = T
   and type = number while preserving the parent's $defs and $ref.
```

Add `jsonschema = { workspace = true }` under `[dev-dependencies]`. Name the table-driven regression `schema_escalation_witnesses_are_rejected`. For each pair, validate with `jsonschema::validator_for` that the supplied witness is rejected by the parent and accepted by the child before asserting that delegation rejects the child. Retain tests proving exact inheritance and staging-only `const` narrowing are accepted.

- [ ] **Step 3: Run each new test and verify its expected failure**

Run each new test separately with:

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant reservation_rejects_representational_overflow
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant revocation_uses_grant_identity_not_caller_supplied_ids
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant delegation_depth_never_overflows
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant schema_escalation_witnesses_are_rejected
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-types single_segment_wildcard_does_not_cover_recursive_wildcard
```

Expected: reservation overflow is accepted, duplicate-ID descendants remain live, depth 255 panics, `/repo/*` covers `/repo/**`, and each schema delegation returns `Ok`.

- [ ] **Step 4: Implement the minimal invariant fixes**

In `reserve_local`, hold the existing budget lock and replace saturating reservation with checked arithmetic before consuming a call:

```rust
let spent = self.state.cost_spent_micros.load(Ordering::Acquire);
let Some(next) = spent.checked_add(estimated_cost.micros) else {
    return Err(GrantCheckError::CostExhausted);
};
self.state.calls_used.fetch_add(1, Ordering::AcqRel);
self.state.cost_spent_micros.store(next, Ordering::Release);
```

Keep settlement's overflow latch so a provider-reported actual-cost overflow cannot later reopen a budget. Compute delegation depth once:

```rust
let depth = self.depth.checked_add(1)
    .filter(|depth| *depth <= self.limits.max_delegation_depth)
    .ok_or(AttenuationError::DepthExhausted)?;
```

Use `depth` in the child. Key revocation visitation by `Arc::as_ptr(&self.state)` instead of `GrantId`. Add `pub fn revocation_tree(&self) -> Vec<GrantId>` returning this grant and live descendants using the same identity-based traversal for Task 3 audit logging. In `seg_covers`, reject a child `**` unless the parent segment is also `**`.

For schemas, preserve exact-schema acceptance, then apply these conservative rules recursively:

```rust
if parent.get("$ref") != child.get("$ref") {
    return false;
}
if parent.get("additionalProperties").is_some()
    && parent.get("patternProperties") != child.get("patternProperties")
{
    return false;
}
if parent.get("items").is_some()
    && parent.get("prefixItems") != child.get("prefixItems")
{
    return false;
}
```

Require complete schema equality whenever the parent schema tree contains `unevaluatedProperties`, `unevaluatedItems`, `$dynamicRef`, or `$recursiveRef`, including inside `$defs`. Reject any child-added reference or dynamic-scope keyword that changes the meaning of a retained parent schema. Do not replace the checker with unconditional equality because safe staging-only narrowing is a required behavior.

- [ ] **Step 5: Verify and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-grant
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-types
CARGO_TARGET_DIR="$PWD/target" forge test --workspace
git add crates/agent9-grant crates/agent9-types/src/pattern.rs
git commit -m "Restore delegation and accounting invariants"
```

Expected: all new and existing tests pass. Stop for specification and quality review before Task 2.

### Task 2: Bind capability authority and request identity

**Files:**
- Modify: `crates/agent9-namespace/src/lib.rs`
- Modify: `crates/agent9-broker/src/lib.rs`
- Modify: `crates/agent9-event/src/lib.rs`
- Modify: `crates/agent9-broker/tests/security.rs`
- Modify: `crates/agent9d/src/main.rs`

- [ ] **Step 1: Add failing authority regression tests**

Add integration tests for these behaviors:

```text
- derivation_rejects_unregistered_parent_capability: direct Cap::new receives
  UnknownHandle and derive_namespace returns UnregisteredCapability without a
  GrantDelegated event.
- approval_does_not_cross_capabilities: same grant, version, and arguments,
  distinct CapabilityIds; approval for A leaves B denied, approval for B succeeds.
- idempotency_does_not_cross_capabilities_or_requests: B cannot receive A's
  cached output; same capability and key with altered digest returns
  IdempotencyConflict and does not execute again.
- child_token_rejects_parent_task: a task-2 derived token invoked as task 1 is
  denied before provider execution and the request event identifies the attempt.
- capability_mount_rejects_task_mismatch: a capability issued for task 1 cannot
  be mounted into a task-2 snapshot.
```

Use real providers that count executions and return distinct outputs. Assert both denial and lack of side effects.

- [ ] **Step 2: Verify RED before changing production APIs**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security derivation_rejects_unregistered_parent_capability
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security approval_does_not_cross_capabilities
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security idempotency_does_not_cross_capabilities_or_requests
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security child_token_rejects_parent_task
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-namespace capability_mount_rejects_task_mismatch
```

Expected: the new API is missing or the old implementation authorizes the attack. Update existing call sites only after the new behavior tests fail for the intended reason.

- [ ] **Step 3: Bind tasks into capabilities and mounts**

Change construction to `Cap::new(target, grant, task)` and `ControlPlane::issue_cap(target, grant, task)`. Add `Cap::task()`. In `NamespaceBuilder::mount_capability`, require `cap.task() == self.task` and return `NamespaceError::TaskMismatch { expected, actual }` on mismatch. During derivation, issue child capabilities for the child task.

Before delegating a capability mount, resolve the parent token through this broker's registry. Require matching target and `Arc::ptr_eq` on the registered and mounted grants, and require the provider target to exist. Add:

```rust
#[error("parent capability is not registered with this broker: {0}")]
UnregisteredCapability(agent9_types::AgentPath)
```

Do not delegate or emit `GrantDelegated` before these checks.

- [ ] **Step 4: Bind approvals and idempotency to capability identity and digest**

Add `CapabilityId` to `Approval` and `grant_approval`. Change the digest API to:

```rust
pub fn request_digest(
    capability: agent9_types::CapabilityId,
    capability_version: &str,
    args: &Value,
) -> String
```

Hash the capability ID bytes, a separator, version, a separator, and canonical JSON. Compare `a.capability == descriptor.id` during approval checks.

Key idempotency by `(GrantId, CapabilityId, String)` and store the request digest in each record. Completed records replay only when both capability and digest match. A different digest with the same grant, capability, and key returns `BrokerError::IdempotencyConflict`. An in-flight matching request returns without modifying the existing record. Extend `CapabilityRequested` with `task: TaskId` and populate it on every request.

- [ ] **Step 5: Verify and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-namespace
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker
CARGO_TARGET_DIR="$PWD/target" forge test --workspace
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
git add crates/agent9-namespace crates/agent9-broker crates/agent9-event crates/agent9d
git commit -m "Bind capability and request authority"
```

Expected: all authority regressions and the existing suite pass. Stop for specification and quality review before Task 3.

### Task 3: Supervise invocation cleanup and complete audit lineage

**Files:**
- Modify: `crates/agent9-broker/src/lib.rs`
- Modify: `crates/agent9-event/src/lib.rs`
- Modify: `crates/agent9-broker/tests/security.rs`
- Modify: `crates/agent9d/src/main.rs` only if invocation APIs changed in Task 2

- [ ] **Step 1: Add failing lifecycle, schema-error, cancellation, and audit tests**

Cover these concrete outcomes:

```text
- Abort the caller after a provider starts. Let the provider finish with actual
  cost greater than declared cost. Assert exact actual-cost settlement, one
  terminal event, and a finalized idempotency record.
- Hold a reservation that exhausts budget. Attempt a keyed invocation, release
  the other reservation, and retry the same key. Assert one real execution.
- Cancel grant A with cancel_in_flight while sibling grant B runs. Assert A is
  cancelled and B completes.
- Delegate malformed and unresolved-reference child schemas. Assert structured
  BrokerError, no panic, no provider call, no budget consumption, and a denial event.
- Revoke a child and exhaust another child's call budget. Join each denial to a
  CapabilityRequested event by invocation ID and assert grant and task identity.
- Derive from two parent snapshots and fail one derivation after issuing a grant.
  Reconstruct parent task/generation and issued grants for success and rollback
  solely from events.
- Race delegation with revocation. Assert every child revocation event follows
  that child's delegation event.
```

Use `tokio::sync::Notify` or another condition-based synchronization mechanism for caller-abortion tests. Do not use arbitrary sleeps as coordination.

- [ ] **Step 2: Verify each test fails for the reproduced root cause**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security caller_abandonment_settles_actual_cost
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security budget_denial_does_not_poison_idempotency
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security cancellation_is_grant_scoped
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security invalid_grant_schema_returns_error
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security early_denials_have_request_lineage
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security derivation_events_reconstruct_provenance
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker --test security delegation_and_revocation_events_are_ordered
```

Expected: detached execution skips settlement, denied keys remain poisoned, sibling work is cancelled, invalid schemas panic, early denials lack request identity, derivation provenance is absent, or event order is impossible.

- [ ] **Step 3: Supervise the complete invocation pipeline**

Change the public receiver to `self: &Arc<Self>` and move the existing pipeline into a private owned invocation future. Spawn that future with an `Arc<Broker>` clone and await its join handle in the public method. Dropping the caller's future must detach the supervisor, not the cleanup:

```rust
pub async fn invoke(
    self: &Arc<Self>,
    token: &[u8; 32],
    task_id: TaskId,
    args: Value,
) -> Result<Output, BrokerError> {
    let broker = self.clone();
    let token = *token;
    tokio::spawn(async move { broker.invoke_inner(token, task_id, args).await })
        .await
        .unwrap_or_else(|error| Err(BrokerError::Provider(
            agent9_capability::CallError::Unknown(format!("invocation supervisor failed: {error}"))
        )))
}
```

Keep provider panic isolation and terminal settlement inside the supervised future. On idempotency reservation failure after key insertion, remove only the matching in-flight record. Represent in-flight and completed outcomes explicitly so one request cannot overwrite another request's record.

Store each in-flight entry with `grant.grant_chain()` and its cancellation token. `cancel_in_flight(grant_id)` cancels only entries whose chain contains that ID.

- [ ] **Step 4: Handle invalid schemas and serialize control-plane state with events**

Replace `jsonschema::is_valid` for grant schemas with `jsonschema::validator_for`, map compilation failures to `BrokerError::InvalidGrantSchema`, and log denial without consuming budget. Validate the supplied task against `Cap::task()` before execution.

Append `CapabilityRequested` immediately after token/provider resolution and digest calculation, before grant pre-checks, so every resolved-token denial shares its invocation ID with a request event.

Add a broker-wide control-operation mutex. `ControlPlane::delegate` holds it across grant creation and event append. `ControlPlane::revoke` holds it across revocation and logging every ID returned by `revocation_tree()`. This makes state transitions and their audit order agree without test-only hooks.

Add `NamespaceDerived { task, generation, parent_task, parent_generation, grants }` and `NamespaceDerivationFailed { task, parent_task, parent_generation, grants, error }`. Emit success with the existing `NamespaceConstructed`, and emit failure after rolling back issued grants. Every event must carry enough fields to reconstruct lineage without relying on adjacency.

- [ ] **Step 5: Verify and commit**

```bash
CARGO_TARGET_DIR="$PWD/target" forge test -p agent9-broker
CARGO_TARGET_DIR="$PWD/target" forge test --workspace
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
git add crates/agent9-broker crates/agent9-event crates/agent9d
git commit -m "Supervise invocation and preserve audit lineage"
```

Expected: lifecycle and audit regressions pass, and all existing behavior remains green. Stop for specification and quality review before Task 4.

### Task 4: Align acceptance evidence and documentation

**Files:**
- Modify: `crates/agent9-broker/tests/security.rs`
- Modify: `crates/agent9d/src/main.rs`
- Modify: `README.md`
- Modify: `DESIGN.md`
- Modify: `docs/superpowers/specs/2026-12-18-secure-delegation-design.md`

- [ ] **Step 1: Strengthen the revocation acceptance test first**

Require the second child call to fail with `Denied("call budget exhausted")` and the post-revocation call to fail with `Denied("grant is revoked")`. Assert the child grant itself is revoked and cancelled. Current behavior should pass these stronger assertions; they close the masking gap identified by review. Apply the same exact assertions to the demo.

- [ ] **Step 2: Update the demo and user-facing invariants**

Use exact denial reasons in `agent9d`. Document task-bound tokens, capability-bound approvals and idempotency, schema compilation errors, supervised cleanup, and derivation provenance. Keep Forge commands. State explicitly that `ControlPlane`, provider registration, and approval insertion are trusted in-process APIs, while agents receive only namespaces and opaque tokens.

- [ ] **Step 3: Run the complete verification suite**

```bash
CARGO_TARGET_DIR="$PWD/target" forge fmt --all
CARGO_TARGET_DIR="$PWD/target" forge test --workspace
CARGO_TARGET_DIR="$PWD/target" forge build --workspace
CARGO_TARGET_DIR="$PWD/target" forge clippy --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="$PWD/target" forge doc --workspace --no-deps
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
CARGO_TARGET_DIR="$PWD/target" forge fmt --all -- --check
git diff --check
```

Expected: all commands pass. The demo shows one child success, exact call-budget denial, absent deploy mount, exact revocation denial, and a valid event chain.

- [ ] **Step 4: Commit and request final adversarial review**

```bash
git add README.md DESIGN.md docs/superpowers/specs crates/agent9-broker/tests/security.rs crates/agent9d
git commit -m "Document hardened delegation boundaries"
```

Expected: three independent reviewers recheck invocation authority, grant/schema invariants, and lifecycle/audit. Confirmed Critical or Important findings return to the owning task. Merge remains gated on a clean final review and the complete Forge suite.

## Execution controls

The graph is linear because Tasks 2 through 4 consume earlier APIs and share broker files. One implementer owns one task at a time. Every task has failing-test evidence, a passing Forge gate, a specification review, and a code-quality review. Review findings return only to the owning task. No persistent scheduler, autonomous trigger, durable run state, or unattended merge mechanism is assumed. Constraints are session-only unless recorded in project documentation.
