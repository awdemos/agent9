//! Security tests (DESIGN.md section 10 + secure-delegation spec):
//! - unmounted capabilities are unreachable; unregistered tokens fail
//! - child grants cannot escalate; omitted limits inherit parent remaining
//! - revoking a parent revokes descendants, beats resolved tokens
//! - approvals cannot be replayed with altered arguments or lifted to children
//! - concurrent calls cannot overspend; parent budget is aggregate
//! - provider crashes produce Unknown, not false failure
//! - derived namespaces carry only selected mounts, attenuated grants

use agent9_broker::{Broker, BrokerError, ControlPlane, DeriveError, DeriveSelection};
use agent9_capability::CallError;
use agent9_event::{ArtifactStore, Event, EventLog};
use agent9_grant::{DelegationRequest, in_seconds};
use agent9_namespace::{Cap, Mount, NamespaceBuilder};
use agent9_provider::{boom, deploy, echo, slow};
use agent9_types::{
    AgentPath, GrantId, GrantLimits, Money, PrincipalId, ResourceId, Rights, TaskId,
};
use std::sync::Arc;
use std::time::Duration;

fn broker() -> Arc<Broker> {
    Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()))
}

fn limits(calls: Option<u64>, cost: Option<Money>, depth: u8) -> GrantLimits {
    GrantLimits {
        expires_at: in_seconds(3600),
        max_calls: calls,
        max_cost: cost,
        max_delegation_depth: depth,
        argument_schema: None,
        scopes: vec![],
    }
}

fn root_grant(b: &Broker, rights: Rights) -> Arc<agent9_grant::Grant> {
    let cp = ControlPlane::new(b);
    cp.issue_grant(
        PrincipalId::new(1),
        rights,
        limits(Some(100), Some(Money::from_dollars(5)), 3),
    )
}

/// Mint a registered capability and return its token.
fn mint(
    b: &Broker,
    provider: Arc<dyn agent9_capability::Capability>,
    g: &Arc<agent9_grant::Grant>,
) -> [u8; 32] {
    let target = b.register(provider);
    let cap = ControlPlane::new(b).mint(target, g.clone());
    *cap.token_bytes()
}

fn delegate_req(rights: Rights, secs: u64) -> DelegationRequest {
    DelegationRequest {
        principal: PrincipalId::new(2),
        rights,
        expires_at: in_seconds(secs),
        ..Default::default()
    }
}

/// 1. Unmounted capabilities are unreachable, and unregistered or forged
///    tokens cannot bypass the registry.
#[tokio::test]
async fn unmounted_and_unregistered_tokens_unreachable() {
    let b = broker();
    let g = root_grant(&b, Rights::READ | Rights::INVOKE | Rights::MOUNT);
    let ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_resource("/task/goal", ResourceId::new(1), g.clone())
        .unwrap()
        .build();

    // /task/tools/deploy and /task/credentials were never mounted: the
    // namespace has no name for them.
    assert!(
        ns.resolve(&AgentPath::parse("/task/tools/deploy").unwrap())
            .is_none()
    );
    assert!(
        ns.resolve(&AgentPath::parse("/task/credentials").unwrap())
            .is_none()
    );

    // A correctly-shaped but *unregistered* cap (fabricated by an agent
    // that knows a target id) cannot invoke.
    let forged_target = b.register(echo(b.ids().capability()));
    let forged = Cap::new(forged_target, g.clone());
    let err = b
        .invoke(forged.token_bytes(), TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::UnknownHandle), "{err}");

    // Random garbage tokens fail too.
    let err = b
        .invoke(&[7u8; 32], TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::UnknownHandle), "{err}");

    // A *registered* (minted) token works.
    let token = mint(&b, echo(b.ids().capability()), &g);
    let out = b
        .invoke(&token, TaskId::new(1), serde_json::json!({"message": "hi"}))
        .await
        .unwrap();
    assert_eq!(out.value["echoed"], "hi");
}

/// 2. Child grants cannot escalate in any dimension.
#[tokio::test]
async fn child_grants_cannot_escalate() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);

    let err = cp
        .delegate(&parent, delegate_req(Rights::INVOKE | Rights::WRITE, 60))
        .unwrap_err();
    assert_eq!(err, agent9_grant::AttenuationError::RightsEscalation);

    let err = cp
        .delegate(&parent, delegate_req(Rights::INVOKE, 7200))
        .unwrap_err();
    assert_eq!(err, agent9_grant::AttenuationError::ExpiryEscalation);

    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                max_cost: Some(Money::from_dollars(999)),
                ..delegate_req(Rights::INVOKE, 60)
            },
        )
        .unwrap_err();
    assert_eq!(err, agent9_grant::AttenuationError::BudgetEscalation);

    // A valid child exists and is strictly narrower.
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                max_calls: Some(1),
                max_cost: Some(Money::from_dollars(1)),
                ..delegate_req(Rights::INVOKE, 60)
            },
        )
        .unwrap();
    assert!(child.rights().contains(Rights::INVOKE));
    assert!(!child.rights().contains(Rights::DELEGATE | Rights::WRITE));
    assert_eq!(child.depth(), 1);
    assert_eq!(child.parent(), Some(parent.id()));
}

/// Omitted call/cost limits inherit the parent's finite *remaining*
/// limits; an unlimited parent permits unlimited children.
#[tokio::test]
async fn omitted_limits_inherit_parent_remaining() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let parent = cp.issue_grant(
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        limits(Some(4), Some(Money::from_dollars(2)), 3),
    );
    // Spend one call and $1 at the parent first.
    let r = parent.reserve(Money::from_dollars(1)).unwrap();
    r.settle(Money::from_dollars(1));

    let child = cp
        .delegate(&parent, delegate_req(Rights::INVOKE, 60))
        .unwrap();
    // Inherited from parent's remaining: 3 calls, $1.
    assert_eq!(child.limits().max_calls, Some(3));
    assert_eq!(child.limits().max_cost, Some(Money::from_dollars(1)));

    // Unlimited parent -> unlimited child.
    let unlimited = cp.issue_grant(
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        limits(None, None, 3),
    );
    let child2 = cp
        .delegate(&unlimited, delegate_req(Rights::INVOKE, 60))
        .unwrap();
    assert_eq!(child2.limits().max_calls, None);
    assert_eq!(child2.limits().max_cost, None);
}

/// 3. Revoking a parent revokes descendants even if the agent already
///    resolved tokens (revocation removes authority, independent of names).
#[tokio::test]
async fn revocation_cascades_and_beats_resolved_tokens() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let target = b.register(echo(b.ids().capability()));
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let child = cp
        .delegate(&parent, delegate_req(Rights::INVOKE, 60))
        .unwrap();

    // Agent resolves tokens *before* revocation.
    let parent_tok = *cp.mint(target, parent.clone()).token_bytes();
    let child_tok = *cp.mint(target, child.clone()).token_bytes();

    cp.revoke(&parent);

    assert!(child.is_revoked());
    for tok in [&parent_tok, &child_tok] {
        let err = b
            .invoke(tok, TaskId::new(1), serde_json::json!({"message": "x"}))
            .await
            .unwrap_err();
        assert!(matches!(err, BrokerError::Denied(_)), "{err}");
    }

    // The denial is recorded, not silent.
    assert!(
        b.events()
            .entries()
            .iter()
            .any(|e| matches!(e.event, Event::InvocationDenied { .. }))
    );
}

/// 4. Approvals bind to principal + exact grant chain + capability version +
///    canonical arguments + digest + expiry. Altered arguments produce a
///    different digest; a parent approval does not authorize a child chain.
#[tokio::test]
async fn approvals_cannot_be_replayed_or_lifted() {
    let b = broker();
    let target = b.register(deploy(b.ids().capability()));
    let g = root_grant(&b, Rights::INVOKE | Rights::MOUNT | Rights::DELEGATE);
    let task = TaskId::new(1);
    let cp = ControlPlane::new(&b);

    let staging = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "k1",
    });
    let digest = Broker::request_digest("0.1.0", &staging);
    let token = *cp.mint(target, g.clone()).token_bytes();

    // No approval yet: denied.
    let err = b.invoke(&token, task, staging.clone()).await.unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");

    // Approve the *staging* request specifically, on the parent chain.
    let id = b.grant_approval(
        g.principal(),
        vec![g.id()],
        "0.1.0".into(),
        digest.clone(),
        Duration::from_secs(60),
        PrincipalId::new(99),
    );
    assert!(id.get() > 0);

    // Same approved request: allowed.
    let out = b.invoke(&token, task, staging.clone()).await;
    assert!(out.is_ok(), "{out:?}");

    // Altered arguments (production): different digest, approval does not carry.
    let production = serde_json::json!({
        "application": "billing-api",
        "environment": "production",
        "idempotency_key": "k1",
    });
    let err = b.invoke(&token, task, production).await.unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");

    // A child grant is NOT authorized by the parent-chain approval:
    // chains must match exactly.
    let child = cp.delegate(&g, delegate_req(Rights::INVOKE, 60)).unwrap();
    let child_tok = *cp.mint(target, child).token_bytes();
    let err = b
        .invoke(&child_tok, task, staging.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");
}

/// 5. Concurrent calls cannot overspend: reservation is atomic.
#[tokio::test]
async fn concurrent_calls_cannot_overspend() {
    let b = broker();
    let g = ControlPlane::new(&b).issue_grant(
        PrincipalId::new(1),
        Rights::INVOKE,
        GrantLimits {
            expires_at: in_seconds(60),
            max_calls: Some(100),
            max_cost: Some(Money::from_dollars(3)),
            max_delegation_depth: 0,
            argument_schema: None,
            scopes: vec![],
        },
    );
    let ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let g = g.clone();
        let ok = ok.clone();
        handles.push(tokio::spawn(async move {
            if g.reserve_chain(Money::from_dollars(1)).is_ok() {
                ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(ok.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert_eq!(g.cost_spent(), Money::from_dollars(3));
}

/// Parent budget is aggregate across children: chain reservation makes a
/// parent limit real across direct calls, children, and siblings.
#[tokio::test]
async fn parent_budget_is_aggregate_across_children() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let parent = cp.issue_grant(
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        limits(Some(100), Some(Money::from_dollars(2)), 3),
    );
    let child_a = cp
        .delegate(&parent, delegate_req(Rights::INVOKE, 60))
        .unwrap();
    let child_b = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(3),
                ..delegate_req(Rights::INVOKE, 60)
            },
        )
        .unwrap();

    // Each child reserves $1 through the chain: the parent sees both.
    let r1 = child_a.reserve_chain(Money::from_dollars(1)).unwrap();
    let r2 = child_b.reserve_chain(Money::from_dollars(1)).unwrap();
    assert_eq!(parent.cost_spent(), Money::from_dollars(2));
    // A third $1 fails at the parent even though neither child exceeded
    // its own inherited limit.
    assert!(child_a.reserve_chain(Money::from_dollars(1)).is_err());
    r1.settle(Money::from_dollars(1));
    r2.release();
}

/// 6. Provider crashes produce Unknown, never a false Failed.
#[tokio::test]
async fn provider_crash_is_unknown_not_failed() {
    let b = broker();
    let token = mint(
        &b,
        boom(b.ids().capability()),
        &root_grant(&b, Rights::INVOKE),
    );
    let err = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    match err {
        BrokerError::Provider(CallError::Unknown(msg)) => {
            assert!(msg.contains("panicked"), "{msg}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    assert!(b.events().entries().iter().any(
        |e| matches!(&e.event, Event::InvocationFailed { terminal, .. }
            if *terminal == agent9_types::TerminalState::Unknown)
    ));
    assert!(b.events().verify().is_ok());
}

/// Bonus: deadline enforcement cancels the provider task.
#[tokio::test]
async fn deadline_cancels_provider() {
    let b = Arc::new(
        Broker::new(EventLog::new(), ArtifactStore::new()).with_timeout(Duration::from_millis(50)),
    );
    let token = mint(
        &b,
        slow(b.ids().capability()),
        &root_grant(&b, Rights::INVOKE),
    );
    let err = b
        .invoke(&token, TaskId::new(1), serde_json::json!({"millis": 5000}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, BrokerError::Provider(CallError::Deadline)),
        "{err}"
    );
}

/// Bonus: idempotency key replay returns the recorded outcome without
/// re-executing.
#[tokio::test]
async fn idempotency_key_replays_outcome() {
    let b = broker();
    let target = b.register(deploy(b.ids().capability()));
    let g = root_grant(&b, Rights::INVOKE);
    let task = TaskId::new(1);
    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "dup-1",
    });
    let digest = Broker::request_digest("0.1.0", &args);
    b.grant_approval(
        g.principal(),
        vec![g.id()],
        "0.1.0".into(),
        digest,
        Duration::from_secs(60),
        PrincipalId::new(99),
    );
    let token = *ControlPlane::new(&b).mint(target, g.clone()).token_bytes();
    let first = b.invoke(&token, task, args.clone()).await.unwrap();
    let second = b.invoke(&token, task, args).await.unwrap();
    assert_eq!(first.value, second.value);
}

/// 7. Derived namespaces: only selected mounts, attenuated grants, own task
///    identity, generation one; parent snapshot untouched; lineage in the
///    event log.
#[tokio::test]
async fn derived_namespace_carries_only_selected_mounts() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let editor_target = b.register(echo(b.ids().capability()));
    let deploy_target = b.register(deploy(b.ids().capability()));
    let g = root_grant(&b, Rights::INVOKE | Rights::DELEGATE | Rights::MOUNT);

    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_resource("/task/goal", ResourceId::new(1), g.clone())
        .unwrap()
        .mount_capability("/task/tools/editor", Cap::new(editor_target, g.clone()))
        .unwrap()
        .mount_capability("/task/tools/deploy", Cap::new(deploy_target, g.clone()))
        .unwrap()
        .build();

    let child_task = TaskId::new(2);
    let child_ns = cp
        .derive_namespace(
            &parent_ns,
            child_task,
            vec![DeriveSelection {
                path: AgentPath::parse("/task/tools/editor").unwrap(),
                request: delegate_req(Rights::INVOKE, 60),
            }],
        )
        .unwrap();

    assert_eq!(child_ns.generation(), 1);
    let editor = AgentPath::parse("/task/tools/editor").unwrap();
    assert!(child_ns.resolve(&editor).is_some());
    assert!(
        child_ns
            .resolve(&AgentPath::parse("/task/tools/deploy").unwrap())
            .is_none()
    );
    assert!(
        child_ns
            .resolve(&AgentPath::parse("/task/goal").unwrap())
            .is_none()
    );
    // Parent untouched.
    assert!(
        parent_ns
            .resolve(&AgentPath::parse("/task/tools/deploy").unwrap())
            .is_some()
    );

    // Child token invokes under the attenuated grant.
    let child_grant_id = match child_ns.resolve(&editor) {
        Some(Mount::Capability(cap)) => {
            let tok = *cap.token_bytes();
            let gid = cap.grant_id();
            let out = b
                .invoke(&tok, child_task, serde_json::json!({"message": "child"}))
                .await
                .unwrap();
            assert_eq!(out.value["echoed"], "child");
            gid
        }
        _ => panic!("editor mount missing"),
    };

    // Lineage is reconstructable from the event log.
    assert!(b.events().entries().iter().any(
        |e| matches!(e.event, Event::NamespaceConstructed { task, .. } if task == child_task)
    ));
    assert!(b.events().entries().iter().any(
        |e| matches!(&e.event, Event::CapabilityRequested { grant, .. } if *grant == child_grant_id)
    ));
    assert!(b.events().verify().is_ok());
}

/// 8. Derivation failures leave no partial child namespace.
#[tokio::test]
async fn derivation_failure_returns_no_namespace() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let g = root_grant(&b, Rights::INVOKE | Rights::DELEGATE | Rights::MOUNT);
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            "/task/tools/editor",
            Cap::new(b.register(echo(b.ids().capability())), g.clone()),
        )
        .unwrap()
        .build();

    // Missing parent path.
    let err = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            vec![DeriveSelection {
                path: AgentPath::parse("/task/nope").unwrap(),
                request: DelegationRequest::default(),
            }],
        )
        .unwrap_err();
    assert!(matches!(err, DeriveError::MissingMount(_)), "{err}");

    // Escalating request on an existing path.
    let err = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            vec![DeriveSelection {
                path: AgentPath::parse("/task/tools/editor").unwrap(),
                request: delegate_req(Rights::all(), 60),
            }],
        )
        .unwrap_err();
    assert!(matches!(err, DeriveError::Attenuation(_)), "{err}");
    let _ = GrantId::new(0);
}

/// 9. Dropping an argument constraint is rejected; narrowing is accepted.
#[tokio::test]
async fn argument_constraints_cannot_be_dropped() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let staging_only: schemars::Schema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "environment": {"type": "string", "const": "staging"}
        }
    }))
    .unwrap();
    let g = Arc::new(agent9_grant::Grant::issue(
        b.ids().grant(),
        PrincipalId::new(1),
        Rights::INVOKE | Rights::DELEGATE,
        GrantLimits {
            argument_schema: Some(staging_only),
            ..limits(Some(10), None, 3)
        },
    ));

    // Dropping the constraint: rejected.
    let err = cp
        .delegate(&g, delegate_req(Rights::INVOKE, 60))
        .unwrap_err();
    assert_eq!(
        err,
        agent9_grant::AttenuationError::ArgumentSchemaEscalation
    );

    // Narrowing further (pin application too): accepted.
    let narrower: schemars::Schema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "environment": {"type": "string", "const": "staging"},
            "application": {"type": "string", "const": "billing-api"}
        }
    }))
    .unwrap();
    let child = cp
        .delegate(
            &g,
            DelegationRequest {
                argument_schema: Some(narrower),
                ..delegate_req(Rights::INVOKE, 60)
            },
        )
        .unwrap();
    assert!(child.limits().argument_schema.is_some());
}
