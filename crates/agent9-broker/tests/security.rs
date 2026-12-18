//! The first security tests (DESIGN.md section 10):
//! - unmounted capabilities are unreachable
//! - child grants cannot escalate
//! - revoking a parent revokes descendants
//! - approvals cannot be replayed with altered arguments
//! - concurrent calls cannot overspend
//! - provider crashes produce Unknown, not false failure

use agent9_broker::{Broker, BrokerError, ChildMount, ControlPlane, DeriveNamespaceError};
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

struct DollarProvider;

#[derive(schemars::JsonSchema, serde::Deserialize)]
struct DollarInput {}

#[derive(schemars::JsonSchema, serde::Serialize)]
struct DollarOutput {
    ok: bool,
}

#[async_trait::async_trait]
impl agent9_capability::TypedCapability for DollarProvider {
    type Input = DollarInput;
    type Output = DollarOutput;

    fn metadata() -> agent9_capability::CapabilityMetadata {
        agent9_capability::CapabilityMetadata {
            version: "0.1.0".into(),
            effects: Default::default(),
            approval: agent9_types::ApprovalRequirement::Never,
            idempotency: agent9_types::IdempotencySemantics::None,
            declared_cost: Money::from_dollars(1),
        }
    }

    async fn call(
        &self,
        _input: DollarInput,
        _cx: &agent9_capability::CallContext,
    ) -> Result<DollarOutput, agent9_capability::CallError> {
        Ok(DollarOutput { ok: true })
    }
}

struct SurpriseCostProvider {
    descriptor: Arc<agent9_types::Descriptor>,
}

impl SurpriseCostProvider {
    fn new(id: agent9_types::CapabilityId) -> Self {
        Self {
            descriptor: Arc::new(agent9_types::Descriptor {
                id,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }),
        }
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for SurpriseCostProvider {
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

    assert!(
        ns.resolve(&AgentPath::parse("/task/tools/deploy").unwrap())
            .is_none()
    );
    assert!(
        ns.resolve(&AgentPath::parse("/task/credentials").unwrap())
            .is_none()
    );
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

/// 2. Child grants cannot escalate in any dimension.
#[tokio::test]
async fn child_grants_cannot_escalate() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);

    // rights
    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE | Rights::WRITE,
                expires_at: in_seconds(60),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err, agent9_grant::AttenuationError::RightsEscalation);

    // expiry
    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(7200),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err, agent9_grant::AttenuationError::ExpiryEscalation);

    // budget
    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_cost: Some(Money::from_dollars(999)),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err, agent9_grant::AttenuationError::BudgetEscalation);

    // A valid child exists and is strictly narrower.
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(1),
                max_cost: Some(Money::from_dollars(1)),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(child.rights().contains(Rights::INVOKE));
    assert!(!child.rights().contains(Rights::DELEGATE | Rights::WRITE));
    assert_eq!(child.depth(), 1);
}

/// 3. Revoking a parent revokes descendants even if the agent already
///    resolved handles (unmounting removes names; revocation removes
///    authority — and revocation must not depend on names at all).
#[tokio::test]
async fn revocation_cascades_and_beats_resolved_handles() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let target = b.register(echo(b.ids().capability()));
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                ..Default::default()
            },
        )
        .unwrap();

    // Agent resolves handles before revocation.
    let parent_cap = cp.issue_cap(target, parent.clone());
    let child_cap = cp.issue_cap(target, child.clone());

    cp.revoke(&parent);

    assert!(child.is_revoked());
    let err = b
        .invoke(
            parent_cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "x"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Denied(_)), "{err}");
    let err = b
        .invoke(
            child_cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "x"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Denied(_)), "{err}");

    // The denial is recorded, not silent.
    assert!(
        b.events()
            .entries()
            .iter()
            .any(|e| matches!(e.event, Event::InvocationDenied { .. }))
    );
}

/// 4. Approvals bind to principal + grant chain + capability version +
///    canonical arguments + digest + expiry + nonce. Altered arguments
///    produce a different digest and the approval does not carry.
#[tokio::test]
async fn approvals_cannot_be_replayed_with_altered_arguments() {
    let b = broker();
    let target = b.register(deploy(b.ids().capability()));
    let g = root_grant(&b, Rights::INVOKE | Rights::MOUNT);
    let cap = ControlPlane::new(&b).issue_cap(target, g.clone());
    let task = TaskId::new(1);

    let staging = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "k1",
    });
    let digest = Broker::request_digest("0.1.0", &staging);

    // No approval yet: denied.
    let err = b
        .invoke(cap.token_bytes(), task, staging.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");

    // Approve the *staging* request specifically.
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
    let out = b.invoke(cap.token_bytes(), task, staging.clone()).await;
    assert!(out.is_ok(), "{out:?}");

    // Altered arguments (production instead of staging): different digest,
    // approval does not carry.
    let production = serde_json::json!({
        "application": "billing-api",
        "environment": "production",
        "idempotency_key": "k1",
    });
    let err = b
        .invoke(cap.token_bytes(), task, production)
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");
}

/// 5. Concurrent calls cannot overspend: budget reservation is atomic.
#[tokio::test]
async fn concurrent_calls_cannot_overspend() {
    let b = broker();
    let target = b.register(slow(b.ids().capability()));
    // Grant: $3 total, each call declares $1.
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
    // Make the slow provider charge $1 by reserving declared cost — instead
    // of changing the provider, reserve through the grant directly with the
    // same atomic path the broker uses, concurrently.
    let mut handles = Vec::new();
    let ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..10 {
        let g = g.clone();
        let ok = ok.clone();
        handles.push(tokio::spawn(async move {
            if g.reserve(Money::from_dollars(1)).is_ok() {
                ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(ok.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert_eq!(g.cost_spent(), Money::from_dollars(3));
    let _ = target;
}

/// 6. Provider crashes produce Unknown, never a false Failed, and the
///    budget charge is kept (the side effect may have committed).
#[tokio::test]
async fn provider_crash_is_unknown_not_failed() {
    let b = broker();
    let target = b.register(boom(b.ids().capability()));
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b).issue_cap(target, g);
    let err = b
        .invoke(cap.token_bytes(), TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    match err {
        BrokerError::Provider(CallError::Unknown(msg)) => {
            assert!(msg.contains("panicked"), "{msg}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    // Terminal state recorded as Unknown/Failed-with-unknown, and the log
    // verifies.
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
    let target = b.register(slow(b.ids().capability()));
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b).issue_cap(target, g);
    let err = b
        .invoke(
            cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"millis": 5000}),
        )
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
    let cap = ControlPlane::new(&b).issue_cap(target, g.clone());
    let task = TaskId::new(1);
    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "dup-1",
    });
    // Approve once.
    let digest = Broker::request_digest("0.1.0", &args);
    b.grant_approval(
        g.principal(),
        vec![g.id()],
        "0.1.0".into(),
        digest,
        Duration::from_secs(60),
        PrincipalId::new(99),
    );
    let first = b
        .invoke(cap.token_bytes(), task, args.clone())
        .await
        .unwrap();
    // Same key, same grant: replay, no second execution.
    let second = b.invoke(cap.token_bytes(), task, args).await.unwrap();
    assert_eq!(first.value, second.value);
}

#[tokio::test]
async fn concurrent_sibling_invocations_cannot_overspend_parent() {
    let b = broker();
    let target = b.register(Arc::new(agent9_capability::TypedAdapter::new(
        b.ids().capability(),
        DollarProvider,
    )));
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
                b.invoke(&token, TaskId::new(1), serde_json::json!({}))
                    .await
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
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::CapabilityRequested { grant, .. } if *grant == child.id()
    )));
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::GrantDelegated { grant, parent: parent_id }
            if *grant == child.id() && *parent_id == parent.id()
    )));
}

fn parent_with_tools(
    b: &Broker,
) -> (
    Arc<agent9_grant::Grant>,
    Arc<agent9_namespace::NamespaceSnapshot>,
) {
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

    assert_eq!(child_ns.task(), TaskId::new(2));
    assert_eq!(parent_ns.task(), TaskId::new(1));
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
        .invoke(
            &child_token,
            TaskId::new(2),
            serde_json::json!({"message": "one"}),
        )
        .await
        .unwrap();
    assert_eq!(first.value["echoed"], "one");
    let second = b
        .invoke(
            &child_token,
            TaskId::new(2),
            serde_json::json!({"message": "two"}),
        )
        .await;
    assert!(matches!(second, Err(BrokerError::Denied(_))));

    cp.revoke(&parent);
    let revoked = b
        .invoke(
            &child_token,
            TaskId::new(2),
            serde_json::json!({"message": "three"}),
        )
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

#[tokio::test]
async fn zero_estimate_provider_cannot_repeat_after_exhausting_budget() {
    let b = broker();
    let target = b.register(Arc::new(SurpriseCostProvider::new(b.ids().capability())));
    let cp = ControlPlane::new(&b);
    let grant = cp.issue_grant(
        PrincipalId::new(1),
        Rights::INVOKE,
        limits(Some(100), Some(Money::from_dollars(1)), 0),
    );
    let token = *cp.issue_cap(target, grant.clone()).token_bytes();

    let first = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(first.value["ok"], true);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));

    let err = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        BrokerError::Denied(ref reason) if reason.contains("cost budget exhausted")
    ));
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));
}
