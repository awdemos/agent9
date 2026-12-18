# Secure Delegation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enforce registered-token invocation and deliver child namespaces with attenuated grants, aggregate parent budgets, exact approval lineage, and a working parent/child demo.

**Architecture:** The control plane mints and registers capabilities, while public broker invocation accepts only opaque tokens. Grants retain their parents so budget and approval logic can walk the live lineage, and the control plane derives immutable child snapshots by delegating selected parent mounts.

**Tech Stack:** Rust 2024, Tokio, Serde JSON, schemars, jsonschema, async-trait, thiserror, Cargo workspace tests.

---

## File map

- `crates/agent9-namespace/src/lib.rs`: registered capability storage and access to the grant handle for derivation.
- `crates/agent9-grant/src/lib.rs`: parent links, limit inheritance, conservative schema narrowing, and ancestor budget reservations.
- `crates/agent9-event/src/lib.rs`: grant identity on capability request events.
- `crates/agent9-broker/src/lib.rs`: token-only invocation, capability issuance, exact approval lineage, and namespace derivation.
- `crates/agent9-broker/tests/security.rs`: authority-boundary, delegation, budget, approval, and namespace integration tests.
- `crates/agent9d/src/main.rs`: parent/child vertical-slice demo.
- `README.md`: implemented slice status.

### Task 1: Require registered tokens for invocation

**Files:**
- Modify: `crates/agent9-broker/src/lib.rs:59-137,220-230,493-517`
- Modify: `crates/agent9-broker/tests/security.rs:45-87`
- Modify: `crates/agent9d/src/main.rs:47-67`

- [ ] **Step 1: Replace the forged-capability test with failing registry-boundary tests**

Replace `unmounted_capabilities_unreachable` with these tests, keeping the existing namespace absence assertions:

```rust
#[tokio::test]
async fn unregistered_capabilities_cannot_invoke() {
    let b = broker();
    let target = b.register(echo(b.ids().capability()));
    let grant = root_grant(&b, Rights::INVOKE);
    let unregistered = Cap::new(target, grant);

    let err = b
        .invoke(
            unregistered.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "x"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::UnknownHandle), "{err}");
}

#[tokio::test]
async fn registered_token_invokes_and_unmounted_names_are_absent() {
    let b = broker();
    let target = b.register(echo(b.ids().capability()));
    let grant = root_grant(&b, Rights::READ | Rights::INVOKE | Rights::MOUNT);
    let cap = ControlPlane::new(&b).issue_cap(target, grant.clone());
    let ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_resource("/task/goal", ResourceId::new(1), grant)
        .unwrap()
        .build();

    assert!(ns.resolve(&AgentPath::parse("/task/tools/deploy").unwrap()).is_none());
    assert!(ns.resolve(&AgentPath::parse("/task/credentials").unwrap()).is_none());
    let out = b
        .invoke(
            cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "hello"}),
        )
        .await
        .unwrap();
    assert_eq!(out.value["echoed"], "hello");
}
```

- [ ] **Step 2: Run the new tests and confirm compilation fails on the missing API**

Run: `cargo test -p agent9-broker --test security unregistered_capabilities_cannot_invoke`

Expected: FAIL because `Broker::invoke` expects `&Cap` and `ControlPlane::issue_cap` does not exist.

- [ ] **Step 3: Implement capability issuance and token resolution**

Add this method to `ControlPlane`:

```rust
pub fn issue_cap(
    &self,
    target: agent9_types::TargetId,
    grant: Arc<agent9_grant::Grant>,
) -> Cap {
    let cap = Cap::new(target, grant);
    self.broker.registry.register(cap.clone());
    cap
}
```

Remove the public `Broker::registry()` accessor and change `Broker::provider` to a private `fn provider` helper. Replace the invocation signature and initial lookup statements with:

```rust
pub async fn invoke(
    &self,
    token: &[u8; 32],
    task_id: TaskId,
    args: Value,
) -> Result<Output, BrokerError> {
    let (cap, _) = self
        .registry
        .resolve(token)
        .ok_or(BrokerError::UnknownHandle)?;
    let invocation = self.ids.invocation();
    let grant = cap.grant().clone();
    let provider = self.lookup(&cap)?;
    let descriptor = provider.descriptor();
```

Keep the remaining invocation pipeline unchanged. At all other test call sites, mint once with `ControlPlane::new(&b).issue_cap(target, grant)` and pass `cap.token_bytes()` instead of `&Cap::new(target, grant)`. For the demo, mint `editor_cap` through `cp.issue_cap`, mount that capability, extract its token after namespace resolution, and pass the token to both invocations:

```rust
let editor_cap = cp.issue_cap(editor_target, root.clone());
let ns = NamespaceBuilder::new(task, None)
    .mount_resource("/task/goal", ResourceId::new(1), root.clone())?
    .mount_capability("/task/tools/editor", editor_cap)?
    .build();
let path = agent9_types::AgentPath::parse("/task/tools/editor")?;
let token = match ns.resolve(&path) {
    Some(agent9_namespace::Mount::Capability(c)) => *c.token_bytes(),
    _ => panic!("editor not mounted"),
};
let out = broker
    .invoke(&token, task, serde_json::json!({"message": "hello agent9"}))
    .await?;
```

Use `broker.invoke(&token, task, serde_json::json!({"message": "x"}))` for the post-revocation call.

- [ ] **Step 4: Run formatting and the workspace tests**

Run: `cargo fmt --all && cargo test --workspace`

Expected: all tests PASS, including both registry-boundary tests.

- [ ] **Step 5: Commit the token boundary**

```bash
git add crates/agent9-broker/src/lib.rs crates/agent9-broker/tests/security.rs crates/agent9d/src/main.rs
git commit -m "Enforce registered capability tokens"
```

### Task 2: Make attenuation inherit limits and reject dropped constraints

**Files:**
- Modify: `crates/agent9-grant/src/lib.rs:239-316,390-477,640-696`

- [ ] **Step 1: Add failing inheritance and schema tests**

Add these tests to the grant test module:

```rust
#[test]
fn omitted_limits_inherit_parent_remaining_budget_and_scopes() {
    let parent = root(Rights::INVOKE | Rights::DELEGATE);
    let reservation = parent.reserve(Money::from_dollars(2)).unwrap();
    reservation.settle(Money::from_dollars(2));

    let child = parent
        .delegate(GrantId::new(2), req(Rights::INVOKE))
        .unwrap();
    assert_eq!(child.limits().max_calls, Some(9));
    assert_eq!(child.limits().max_cost, Some(Money::from_dollars(3)));
    assert_eq!(child.limits().scopes, parent.limits().scopes);
}

#[test]
fn unlimited_parent_allows_limited_child() {
    let parent = Grant::issue(
        GrantId::new(1),
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        limits(None, None, 3),
    );
    let mut request = req(Rights::INVOKE);
    request.max_calls = Some(2);
    request.max_cost = Some(Money::from_dollars(1));
    let child = parent.delegate(GrantId::new(2), request).unwrap();
    assert_eq!(child.limits().max_calls, Some(2));
    assert_eq!(child.limits().max_cost, Some(Money::from_dollars(1)));
}

#[test]
fn property_constraint_cannot_be_dropped() {
    let parent_schema: Schema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "environment": {"type": "string", "enum": ["staging", "production"]}
        },
        "required": ["environment"]
    }))
    .unwrap();
    let dropped: Schema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {"environment": {"type": "string"}}
    }))
    .unwrap();
    let parent = Grant::issue(
        GrantId::new(1),
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        GrantLimits {
            argument_schema: Some(parent_schema),
            ..limits(Some(10), None, 3)
        },
    );
    let mut request = req(Rights::INVOKE);
    request.argument_schema = Some(dropped);
    assert!(matches!(
        parent.delegate(GrantId::new(2), request),
        Err(AttenuationError::ArgumentSchemaEscalation)
    ));
}
```

- [ ] **Step 2: Run the tests and confirm the old attenuation logic fails**

Run these commands separately:

```bash
cargo test -p agent9-grant omitted_limits_inherit_parent_remaining_budget_and_scopes
cargo test -p agent9-grant unlimited_parent_allows_limited_child
cargo test -p agent9-grant property_constraint_cannot_be_dropped
```

Expected: each command FAILs on its respective missing behavior.

- [ ] **Step 3: Implement effective limits and scopes**

Before constructing the child in `delegate`, compute:

```rust
let max_calls = match (self.remaining_calls(), req.max_calls) {
    (Some(remaining), Some(child)) if child > remaining => {
        return Err(AttenuationError::BudgetEscalation);
    }
    (Some(remaining), None) => Some(remaining),
    (_, requested) => requested,
};
let max_cost = match (self.remaining_cost(), req.max_cost) {
    (Some(remaining), Some(child)) if child > remaining => {
        return Err(AttenuationError::BudgetEscalation);
    }
    (Some(remaining), None) => Some(remaining),
    (_, requested) => requested,
};
let scopes = if req.scopes.is_empty() {
    self.limits.scopes.clone()
} else {
    for scope in &req.scopes {
        if !self.limits.scopes.iter().any(|p| p.covers(scope)) {
            return Err(AttenuationError::ScopeEscalation);
        }
    }
    req.scopes.clone()
};
```

Remove the old independent `max_cost`, `max_calls`, and scope-validation blocks. Use the computed values in `GrantLimits`:

```rust
limits: GrantLimits {
    expires_at: req.expires_at,
    max_calls,
    max_cost,
    max_delegation_depth: self.limits.max_delegation_depth,
    argument_schema: req.argument_schema,
    scopes,
},
```

- [ ] **Step 4: Replace schema narrowing with conservative recursive checks**

Use one recursive function for top-level and property schemas. Preserve every parent constraint, require child coverage of constrained parent properties, and retain unknown parent keywords exactly:

```rust
fn subschema_narrows(parent: &serde_json::Value, child: &serde_json::Value) -> bool {
    if parent == child {
        return true;
    }
    if let Some(parent_const) = parent.get("const") {
        let narrowed = child.get("const") == Some(parent_const)
            || child.get("enum").and_then(|v| v.as_array()).is_some_and(|values| {
                !values.is_empty() && values.iter().all(|value| value == parent_const)
            });
        if !narrowed {
            return false;
        }
    }
    if let Some(parent_enum) = parent.get("enum").and_then(|v| v.as_array()) {
        let narrowed = if let Some(child_const) = child.get("const") {
            parent_enum.contains(child_const)
        } else if let Some(child_enum) = child.get("enum").and_then(|v| v.as_array()) {
            child_enum.iter().all(|value| parent_enum.contains(value))
        } else {
            false
        };
        if !narrowed {
            return false;
        }
    }
    if let Some(parent_type) = parent.get("type") {
        if child.get("type") != Some(parent_type) {
            return false;
        }
    }
    if let Some(parent_properties) = parent.get("properties").and_then(|v| v.as_object()) {
        let Some(child_properties) = child.get("properties").and_then(|v| v.as_object()) else {
            return parent_properties.is_empty();
        };
        for (name, parent_schema) in parent_properties {
            let Some(child_schema) = child_properties.get(name) else {
                return false;
            };
            if !subschema_narrows(parent_schema, child_schema) {
                return false;
            }
        }
        if parent.get("additionalProperties") == Some(&serde_json::Value::Bool(false)) {
            for name in child_properties.keys() {
                if !parent_properties.contains_key(name) {
                    return false;
                }
            }
        }
    }
    if let Some(parent_required) = parent.get("required").and_then(|v| v.as_array()) {
        let Some(child_required) = child.get("required").and_then(|v| v.as_array()) else {
            return parent_required.is_empty();
        };
        if parent_required.iter().any(|name| !child_required.contains(name)) {
            return false;
        }
    }
    if parent.get("additionalProperties") == Some(&serde_json::Value::Bool(false))
        && child.get("additionalProperties") != Some(&serde_json::Value::Bool(false))
    {
        return false;
    }
    const STRUCTURAL: &[&str] = &[
        "const", "enum", "type", "properties", "required", "additionalProperties",
    ];
    const ANNOTATIONS: &[&str] = &["$schema", "$id", "title", "description", "examples", "default"];
    parent.as_object().is_none_or(|object| {
        object.iter().all(|(key, value)| {
            STRUCTURAL.contains(&key.as_str())
                || ANNOTATIONS.contains(&key.as_str())
                || child.get(key) == Some(value)
        })
    })
}
```

Replace the body of `narrowing_ok` with:

```rust
fn narrowing_ok(parent: &serde_json::Value, child: &serde_json::Value) -> bool {
    subschema_narrows(parent, child)
}
```

- [ ] **Step 5: Run grant and workspace tests**

Run: `cargo fmt --all && cargo test -p agent9-grant && cargo test --workspace`

Expected: all existing narrowing tests and the three new tests PASS.

- [ ] **Step 6: Commit attenuation hardening**

```bash
git add crates/agent9-grant/src/lib.rs
git commit -m "Harden grant attenuation"
```

### Task 3: Share budget reservations across the grant chain

**Files:**
- Modify: `crates/agent9-grant/src/lib.rs:62-89,143-160,209-237,288-315,343-388`
- Modify: `crates/agent9-broker/tests/security.rs`

- [ ] **Step 1: Add failing ancestor-accounting tests**

Add to `crates/agent9-grant/src/lib.rs` tests:

```rust
#[test]
fn child_reservation_settles_at_every_ancestor() {
    let parent = root(Rights::INVOKE | Rights::DELEGATE);
    let mut request = req(Rights::INVOKE);
    request.max_cost = Some(Money::from_dollars(2));
    let child = parent.delegate(GrantId::new(2), request).unwrap();

    let reservation = child.reserve(Money::from_dollars(1)).unwrap();
    assert_eq!(parent.cost_spent(), Money::from_dollars(1));
    assert_eq!(child.cost_spent(), Money::from_dollars(1));
    reservation.settle(Money { micros: 500_000 });
    assert_eq!(parent.cost_spent(), Money { micros: 500_000 });
    assert_eq!(child.cost_spent(), Money { micros: 500_000 });
}
```

Add the concurrent sibling test with held reservations:

```rust
#[test]
fn concurrent_siblings_cannot_overspend_parent() {
    let parent = Grant::issue(
        GrantId::new(1),
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        limits(Some(100), Some(Money::from_dollars(3)), 3),
    );
    let mut first_request = req(Rights::INVOKE);
    first_request.max_cost = Some(Money::from_dollars(3));
    let first = parent.delegate(GrantId::new(2), first_request).unwrap();
    let mut second_request = req(Rights::INVOKE);
    second_request.max_cost = Some(Money::from_dollars(3));
    let second = parent.delegate(GrantId::new(3), second_request).unwrap();

    let reservations = Arc::new(Mutex::new(Vec::new()));
    let handles: Vec<_> = (0..10)
        .map(|index| {
            let child = if index % 2 == 0 { first.clone() } else { second.clone() };
            let reservations = reservations.clone();
            std::thread::spawn(move || {
                if let Ok(reservation) = child.reserve(Money::from_dollars(1)) {
                    reservations.lock().unwrap().push(reservation);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(reservations.lock().unwrap().len(), 3);
    assert_eq!(parent.cost_spent(), Money::from_dollars(3));
}
```

- [ ] **Step 2: Add a broker-level concurrent sibling invocation test**

Define a test capability whose declared and actual cost are both one dollar:

```rust
struct DollarProvider {
    descriptor: Arc<agent9_types::Descriptor>,
}

impl DollarProvider {
    fn new(id: agent9_types::CapabilityId) -> Self {
        let input_schema = serde_json::from_value(serde_json::json!({})).unwrap();
        let output_schema = serde_json::from_value(serde_json::json!({})).unwrap();
        Self {
            descriptor: Arc::new(agent9_types::Descriptor {
                id,
                version: "0.1.0".into(),
                input_schema,
                output_schema,
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::from_dollars(1),
            }),
        }
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for DollarProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        Ok(agent9_capability::Output {
            value: serde_json::json!({"ok": true}),
            artifacts: vec![],
            cost: Money::from_dollars(1),
        })
    }
}
```

Add the broker-level test:

```rust
#[tokio::test]
async fn concurrent_sibling_invocations_cannot_overspend_parent() {
    let b = broker();
    let target = b.register(Arc::new(DollarProvider::new(b.ids().capability())));
    let cp = ControlPlane::new(&b);
    let parent = cp.issue_grant(
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        limits(Some(100), Some(Money::from_dollars(3)), 3),
    );
    let first = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(100),
                max_cost: Some(Money::from_dollars(3)),
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let second = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(3),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(100),
                max_cost: Some(Money::from_dollars(3)),
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let first_token = *cp.issue_cap(target, first.clone()).token_bytes();
    let second_token = *cp.issue_cap(target, second.clone()).token_bytes();
    let tokens = [first_token, second_token];

    let handles: Vec<_> = (0..8)
        .map(|index| {
            let b = b.clone();
            let token = tokens[index % 2];
            tokio::spawn(async move {
                b.invoke(&token, TaskId::new(1), serde_json::json!({})).await
            })
        })
        .collect();
    let mut succeeded = 0;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            succeeded += 1;
        }
    }

    assert_eq!(succeeded, 3);
    assert_eq!(parent.cost_spent(), Money::from_dollars(3));
    assert_eq!(parent.calls_used(), 3);
    assert_eq!(first.calls_used() + second.calls_used(), 3);
}
```

- [ ] **Step 3: Run the new tests and confirm missing ancestor accounting fails**

Run: `cargo test -p agent9-grant child_reservation_settles_at_every_ancestor`

Expected: FAIL because the parent remains at zero cost. Run the new broker test separately and confirm it also fails before implementation.

- [ ] **Step 4: Store parent grants and expose lineage**

Change the stored field to `parent: Option<Arc<Grant>>`. Keep its public ID accessor and add a leaf-to-root chain accessor:

```rust
pub fn parent(&self) -> Option<GrantId> {
    self.parent.as_ref().map(|parent| parent.id())
}

pub fn grant_chain(&self) -> Vec<GrantId> {
    let mut chain = vec![self.id];
    let mut current = self;
    while let Some(parent) = &current.parent {
        chain.push(parent.id);
        current = parent;
    }
    chain
}
```

Change the existing delegation signature to the following, retaining its validation and child-construction body. Set `parent: Some(self.clone())` in the child and update the `Debug` implementation to call `self.parent()`:

```rust
pub fn delegate(
    self: &Arc<Self>,
    id: GrantId,
    req: DelegationRequest,
) -> Result<Arc<Grant>, AttenuationError>
```

- [ ] **Step 5: Reserve and settle recursively**

Add a parent reservation to the reservation record:

```rust
pub struct Reservation {
    grant: Grant,
    estimated: Money,
    parent: Option<Box<Reservation>>,
}
```

Implement parent-first reservation with local rechecks and rollback:

```rust
pub fn reserve(&self, estimated_cost: Money) -> Result<Reservation, GrantCheckError> {
    self.check_invoke()?;
    let parent = match &self.parent {
        Some(parent) => Some(Box::new(parent.reserve(estimated_cost)?)),
        None => None,
    };
    match self.reserve_local(estimated_cost) {
        Ok(()) => Ok(Reservation {
            grant: self.clone(),
            estimated: estimated_cost,
            parent,
        }),
        Err(error) => {
            if let Some(parent) = parent {
                parent.release();
            }
            Err(error)
        }
    }
}

fn reserve_local(&self, estimated_cost: Money) -> Result<(), GrantCheckError> {
    let _guard = self
        .state
        .budget_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    self.check_invoke()?;
    if let Some(remaining) = self.remaining_cost()
        && estimated_cost.micros > remaining.micros
    {
        return Err(GrantCheckError::CostExhausted);
    }
    self.state.calls_used.fetch_add(1, Ordering::AcqRel);
    self.state
        .cost_spent_micros
        .fetch_add(estimated_cost.micros, Ordering::AcqRel);
    Ok(())
}
```

Implement settlement and release recursively, using one local adjustment helper:

```rust
pub fn settle(self, actual: Money) {
    let Reservation {
        grant,
        estimated,
        parent,
    } = self;
    adjust_cost(&grant, estimated, actual);
    if let Some(parent) = parent {
        parent.settle(actual);
    }
}

pub fn release(self) {
    let Reservation {
        grant,
        estimated,
        parent,
    } = self;
    adjust_cost(&grant, estimated, Money::ZERO);
    if let Some(parent) = parent {
        parent.release();
    }
}

fn adjust_cost(grant: &Grant, estimated: Money, actual: Money) {
    let _guard = grant
        .state
        .budget_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    grant
        .state
        .cost_spent_micros
        .fetch_sub(estimated.micros, Ordering::AcqRel);
    grant
        .state
        .cost_spent_micros
        .fetch_add(actual.micros, Ordering::AcqRel);
}
```

Place `adjust_cost` beside the `Reservation` implementation. Update the reservation doc comment to state that actual cost and release apply at every ancestor.

- [ ] **Step 6: Run all budget and workspace tests**

Run: `cargo fmt --all && cargo test -p agent9-grant && cargo test -p agent9-broker --test security && cargo test --workspace`

Expected: all tests PASS, with three successful sibling invocations and exact ancestor accounting.

- [ ] **Step 7: Commit shared budgets**

```bash
git add crates/agent9-grant/src/lib.rs crates/agent9-broker/tests/security.rs
git commit -m "Share budgets across grant lineage"
```

### Task 4: Bind approvals to the exact lineage and log grant identity

**Files:**
- Modify: `crates/agent9-event/src/lib.rs:37-43`
- Modify: `crates/agent9-broker/src/lib.rs:59-90,171-205,239-245,473-536`
- Modify: `crates/agent9-broker/tests/security.rs`

- [ ] **Step 1: Add a failing parent-approval reuse test**

Add this complete test:

```rust
#[tokio::test]
async fn parent_approval_does_not_authorize_child() {
    let b = broker();
    let target = b.register(deploy(b.ids().capability()));
    let cp = ControlPlane::new(&b);
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: parent.principal(),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: None,
                max_cost: None,
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let child_cap = cp.issue_cap(target, child.clone());
    let task = TaskId::new(1);
    let staging = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "exact-chain"
    });

    let approval = b.grant_approval(
        parent.principal(),
        vec![parent.id()],
        "0.1.0".into(),
        Broker::request_digest("0.1.0", &staging),
        Duration::from_secs(60),
        PrincipalId::new(99),
    );
    assert!(approval.get() > 0);
    let err = b
        .invoke(child_cap.token_bytes(), task, staging.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");

    b.grant_approval(
        child.principal(),
        child.grant_chain(),
        "0.1.0".into(),
        Broker::request_digest("0.1.0", &staging),
        Duration::from_secs(60),
        PrincipalId::new(99),
    );
    let out = b
        .invoke(child_cap.token_bytes(), task, staging)
        .await
        .unwrap();
    assert_eq!(out.value["deployed"], "billing-api");
}
```

- [ ] **Step 2: Run the test and confirm the ancestor-only approval incorrectly authorizes**

Run: `cargo test -p agent9-broker --test security parent_approval_does_not_authorize_child`

Expected: the first child invocation succeeds before the fix, causing the test to FAIL.

- [ ] **Step 3: Use the grant lineage directly**

Remove `grant_parents` from `Broker`, its initializer, and `ControlPlane::delegate`. In `check_approval`, compute `let grant_chain = grant.grant_chain();` before inspecting approvals and replace the helper call with:

```rust
&& a.grant_chain == grant_chain
```

Delete `grant_chain_matches`. Add `grant: GrantId` to `Event::CapabilityRequested` and set `grant: grant.id()` at the request event append site.

Add an assertion to the child invocation test that the request event contains the child grant and a matching delegation event exists:

```rust
assert!(b.events().entries().iter().any(|entry| matches!(
    &entry.event,
    Event::CapabilityRequested { grant, .. } if *grant == child.id()
)));
assert!(b.events().entries().iter().any(|entry| matches!(
    &entry.event,
    Event::GrantDelegated { grant, parent: parent_id }
        if *grant == child.id() && *parent_id == parent.id()
)));
```

- [ ] **Step 4: Run approval and workspace tests**

Run: `cargo fmt --all && cargo test -p agent9-broker --test security && cargo test --workspace`

Expected: parent-only approval is denied, exact child approval succeeds, and all existing approval tests PASS.

- [ ] **Step 5: Commit approval lineage**

```bash
git add crates/agent9-event/src/lib.rs crates/agent9-broker/src/lib.rs crates/agent9-broker/tests/security.rs
git commit -m "Bind approvals to exact grant chains"
```

### Task 5: Derive child namespaces through the control plane

**Files:**
- Modify: `crates/agent9-namespace/src/lib.rs:36-46`
- Modify: `crates/agent9-broker/src/lib.rs:493-554`
- Modify: `crates/agent9-broker/tests/security.rs`

- [ ] **Step 1: Add failing derived-namespace tests**

Import `ChildMount` and `DeriveNamespaceError` from `agent9_broker`, then add these helpers and tests:

```rust
fn parent_with_tools(b: &Broker) -> (Arc<agent9_grant::Grant>, Arc<agent9_namespace::NamespaceSnapshot>) {
    let editor = b.register(echo(b.ids().capability()));
    let deploy = b.register(deploy(b.ids().capability()));
    let parent = root_grant(b, Rights::INVOKE | Rights::MOUNT | Rights::DELEGATE);
    let cp = ControlPlane::new(b);
    let namespace = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability("/task/tools/editor", cp.issue_cap(editor, parent.clone()))
        .unwrap()
        .mount_capability("/task/tools/deploy", cp.issue_cap(deploy, parent.clone()))
        .unwrap()
        .build();
    (parent, namespace)
}

fn selected(path: &str, rights: Rights) -> ChildMount {
    ChildMount {
        path: AgentPath::parse(path).unwrap(),
        delegation: DelegationRequest {
            principal: PrincipalId::new(2),
            rights,
            expires_at: in_seconds(60),
            max_calls: Some(1),
            max_cost: Some(Money::from_dollars(1)),
            argument_schema: None,
            scopes: vec![],
        },
    }
}

#[tokio::test]
async fn derived_namespace_limits_child_authority() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (parent, parent_ns) = parent_with_tools(&b);
    let editor_path = AgentPath::parse("/task/tools/editor").unwrap();
    let deploy_path = AgentPath::parse("/task/tools/deploy").unwrap();
    let child_ns = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected("/task/tools/editor", Rights::INVOKE)],
        )
        .unwrap();

    assert_eq!(child_ns.generation(), 1);
    assert!(child_ns.resolve(&editor_path).is_some());
    assert!(child_ns.resolve(&deploy_path).is_none());
    assert!(parent_ns.resolve(&editor_path).is_some());
    assert!(parent_ns.resolve(&deploy_path).is_some());
    let child_token = match child_ns.resolve(&editor_path) {
        Some(Mount::Capability(cap)) => *cap.token_bytes(),
        _ => panic!("child editor not mounted"),
    };

    let first = b
        .invoke(&child_token, TaskId::new(2), serde_json::json!({"message": "one"}))
        .await
        .unwrap();
    assert_eq!(first.value["echoed"], "one");
    let second = b
        .invoke(&child_token, TaskId::new(2), serde_json::json!({"message": "two"}))
        .await;
    assert!(matches!(second, Err(BrokerError::Denied(_))));

    cp.revoke(&parent);
    let revoked = b
        .invoke(&child_token, TaskId::new(2), serde_json::json!({"message": "three"}))
        .await;
    assert!(matches!(revoked, Err(BrokerError::Denied(_))));
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::NamespaceConstructed { task, generation: 1 } if *task == TaskId::new(2)
    )));
}

#[test]
fn derivation_rejects_missing_and_duplicate_paths() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (_parent, parent_ns) = parent_with_tools(&b);
    let missing = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected("/task/tools/missing", Rights::INVOKE)],
        )
        .unwrap_err();
    assert!(matches!(missing, DeriveNamespaceError::MissingMount(_)));

    let duplicate = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[
                selected("/task/tools/editor", Rights::INVOKE),
                selected("/task/tools/editor", Rights::INVOKE),
            ],
        )
        .unwrap_err();
    assert!(matches!(
        duplicate,
        DeriveNamespaceError::Namespace(agent9_namespace::NamespaceError::Duplicate(_))
    ));
}

#[test]
fn failed_derivation_revokes_grants_already_created() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (_parent, parent_ns) = parent_with_tools(&b);
    let event_start = b.events().len();
    let err = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[
                selected("/task/tools/editor", Rights::INVOKE),
                selected("/task/tools/deploy", Rights::INVOKE | Rights::WRITE),
            ],
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DeriveNamespaceError::Attenuation(agent9_grant::AttenuationError::RightsEscalation)
    ));

    let events = b.events().entries();
    let new_events = &events[event_start..];
    let delegated: Vec<GrantId> = new_events
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::GrantDelegated { grant, .. } => Some(*grant),
            _ => None,
        })
        .collect();
    assert_eq!(delegated.len(), 1);
    for grant in delegated {
        assert!(new_events.iter().any(|entry| matches!(
            &entry.event,
            Event::GrantRevoked { grant: revoked } if *revoked == grant
        )));
    }
}
```

- [ ] **Step 2: Run the derivation test and confirm the API is missing**

Run: `cargo test -p agent9-broker --test security derived_namespace_limits_child_authority`

Expected: FAIL because `ChildMount` and `derive_namespace` do not exist.

- [ ] **Step 3: Expose the capability grant handle**

Change the capability grant accessor in `agent9-namespace`:

```rust
pub fn grant(&self) -> &Arc<Grant> {
    &self.grant
}
```

Existing method calls continue through deref coercion, and `cap.grant().clone()` now preserves the shared `Arc<Grant>` identity.

- [ ] **Step 4: Implement selected-mount derivation**

Add these public broker types:

```rust
#[derive(Clone, Debug)]
pub struct ChildMount {
    pub path: agent9_types::AgentPath,
    pub delegation: agent9_grant::DelegationRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DeriveNamespaceError {
    #[error("parent mount not found: {0}")]
    MissingMount(agent9_types::AgentPath),
    #[error(transparent)]
    Attenuation(#[from] agent9_grant::AttenuationError),
    #[error(transparent)]
    Namespace(#[from] agent9_namespace::NamespaceError),
}
```

Add this control-plane method:

```rust
pub fn derive_namespace(
    &self,
    parent: &agent9_namespace::NamespaceSnapshot,
    task: TaskId,
    mounts: &[ChildMount],
) -> Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> {
    let mut issued = Vec::new();
    let result: Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> = (|| {
        let mut builder = agent9_namespace::NamespaceBuilder::new(task, None);
        for selected in mounts {
            let mount = parent
                .resolve(&selected.path)
                .ok_or_else(|| DeriveNamespaceError::MissingMount(selected.path.clone()))?;
            builder = match mount {
                agent9_namespace::Mount::Capability(parent_cap) => {
                    let grant = self.delegate(parent_cap.grant(), selected.delegation.clone())?;
                    issued.push(grant.clone());
                    let cap = self.issue_cap(parent_cap.target(), grant);
                    builder.mount_capability(selected.path.as_str(), cap)?
                }
                agent9_namespace::Mount::Resource { resource, grant: parent_grant } => {
                    let grant = self.delegate(parent_grant, selected.delegation.clone())?;
                    issued.push(grant.clone());
                    builder.mount_resource(selected.path.as_str(), *resource, grant)?
                }
            };
        }
        let snapshot = builder.build();
        self.broker.events.append(Event::NamespaceConstructed {
            task,
            generation: snapshot.generation(),
        });
        Ok(snapshot)
    })();
    if result.is_err() {
        for grant in issued {
            self.revoke(&grant);
        }
    }
    result
}
```

- [ ] **Step 5: Run derivation and workspace tests**

Run: `cargo fmt --all && cargo test -p agent9-broker --test security && cargo test --workspace`

Expected: all derivation, rollback, revocation, and existing tests PASS.

- [ ] **Step 6: Commit derived namespaces**

```bash
git add crates/agent9-namespace/src/lib.rs crates/agent9-broker/src/lib.rs crates/agent9-broker/tests/security.rs
git commit -m "Derive attenuated child namespaces"
```

### Task 6: Demonstrate Slice 5 and update project status

**Files:**
- Modify: `crates/agent9d/src/main.rs`
- Modify: `README.md:22-28`

- [ ] **Step 1: Replace the single-agent demo with the acceptance scenario**

Use this complete `crates/agent9d/src/main.rs`:

```rust
//! `agent9d`: control-plane and broker daemon in-process delegation demo.
//!
//! A parent namespace contains editor and deploy capabilities. The derived
//! child receives only editor authority, one call, and loses access when the
//! parent grant is revoked.

use agent9_broker::{Broker, BrokerError, ChildMount, ControlPlane};
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::{DelegationRequest, in_seconds};
use agent9_namespace::NamespaceBuilder;
use agent9_provider::{deploy, echo};
use agent9_types::{
    AgentPath, GrantLimits, Money, PrincipalId, Rights, TaskId,
};
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let events = EventLog::new();
    let artifacts = ArtifactStore::new();
    let broker = Arc::new(
        Broker::new(events.clone(), artifacts.clone()).with_timeout(Duration::from_secs(10)),
    );
    let cp = ControlPlane::new(&broker);
    let editor_target = broker.register(echo(broker.ids().capability()));
    let deploy_target = broker.register(deploy(broker.ids().capability()));

    let root = cp.issue_grant(
        PrincipalId::new(1),
        Rights::READ | Rights::INVOKE | Rights::MOUNT | Rights::DELEGATE,
        GrantLimits {
            expires_at: in_seconds(3600),
            max_calls: Some(100),
            max_cost: Some(Money::from_dollars(5)),
            max_delegation_depth: 2,
            argument_schema: None,
            scopes: vec![],
        },
    );
    let editor_path = AgentPath::parse("/task/tools/editor")?;
    let deploy_path = AgentPath::parse("/task/tools/deploy")?;
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            editor_path.as_str(),
            cp.issue_cap(editor_target, root.clone()),
        )?
        .mount_capability(
            deploy_path.as_str(),
            cp.issue_cap(deploy_target, root.clone()),
        )?
        .build();

    let child_task = TaskId::new(2);
    let child_ns = cp.derive_namespace(
        &parent_ns,
        child_task,
        &[ChildMount {
            path: editor_path.clone(),
            delegation: DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(600),
                max_calls: Some(1),
                max_cost: Some(Money::from_dollars(1)),
                argument_schema: None,
                scopes: vec![],
            },
        }],
    )?;
    let child_token = match child_ns.resolve(&editor_path) {
        Some(agent9_namespace::Mount::Capability(cap)) => *cap.token_bytes(),
        _ => panic!("child editor not mounted"),
    };

    let first = broker
        .invoke(&child_token, child_task, serde_json::json!({"message": "hello child"}))
        .await?;
    println!("child first invoke: {}", first.value);

    let second = broker
        .invoke(&child_token, child_task, serde_json::json!({"message": "second"}))
        .await;
    println!("child second invoke: {second:?}");
    assert!(matches!(second, Err(BrokerError::Denied(_))));

    assert!(child_ns.resolve(&deploy_path).is_none());
    println!("child deploy mount: absent");

    cp.revoke(&root);
    let after_revoke = broker
        .invoke(&child_token, child_task, serde_json::json!({"message": "revoked"}))
        .await;
    println!("child after parent revoke: {after_revoke:?}");
    assert!(matches!(after_revoke, Err(BrokerError::Denied(_))));

    println!("\n--- event log ({} entries) ---", events.len());
    for event in events.entries() {
        println!("{:>3} {:?}", event.seq, event.event);
    }
    assert!(events.verify().is_ok());
    Ok(())
}
```

- [ ] **Step 2: Update README status**

Replace the status paragraph with:

```markdown
Slices 1-5 of DESIGN.md section 10: in-process providers, immutable namespace
snapshots, broker-authenticated opaque tokens, grants with attenuation and
cascading revocation, derived child namespaces, aggregate ancestor budgets,
broker-mediated invocation with structured events, exact-chain approvals, and
idempotency-key reservation. Security tests live in
`crates/agent9-broker/tests/security.rs`.
```

- [ ] **Step 3: Run the demo and verify the complete workspace**

Run: `cargo fmt --all && cargo test --workspace && cargo run -p agent9d`

Expected: all tests PASS. The demo shows one successful child call, call-budget denial on the second, an absent deploy mount, revocation denial, and a valid event chain.

- [ ] **Step 4: Run final build and hygiene checks**

Run: `cargo build --workspace && cargo fmt --all -- --check && git diff --check && git status --short`

Expected: build and formatting checks PASS. `git status --short` shows only the planned demo and README modifications before commit.

- [ ] **Step 5: Commit the completed vertical slice**

```bash
git add crates/agent9d/src/main.rs README.md
git commit -m "Demonstrate secure child delegation"
```

## Execution controls

The graph is linear for inline execution: token invocation, attenuation, ancestor budgets, approval lineage, namespace derivation, then demo and documentation. Later tasks consume earlier APIs, and shared test files make concurrent edits unsafe without isolation. Each task has one owner and a deterministic Cargo test gate. A failing gate returns only that task for correction; passing tasks remain accepted. No autonomous trigger, durable run state, enforced budget, or unattended merge mechanism is assumed.

The topological order is Tasks 1 through 6. The graph is acyclic, files shared by tasks are written serially, and no worker runs after its gate fails. Constraints learned during execution are session-only unless recorded in project documentation.
