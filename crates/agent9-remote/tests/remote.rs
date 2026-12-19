//! Slice 6 tests: remote providers through the real broker.

use agent9_broker::{Broker, ControlPlane};
use agent9_capability::CallError;
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::in_seconds;
use agent9_namespace::NamespaceBuilder;
use agent9_provider::deploy;
use agent9_remote::{RemoteCapability, RemoteServer, reconcile};
use agent9_types::{AgentPath, PrincipalId, Rights, TaskId};
use agent9_types::{GrantLimits, Money};
use std::sync::Arc;

fn limits() -> GrantLimits {
    GrantLimits {
        expires_at: in_seconds(3600),
        max_calls: Some(10),
        max_cost: Some(Money::from_dollars(5)),
        max_delegation_depth: 0,
        argument_schema: None,
        scopes: vec![],
    }
}

async fn serve(
    provider: Arc<dyn agent9_capability::Capability>,
    kill: bool,
) -> std::net::SocketAddr {
    let server = RemoteServer::new(provider).with_kill_after_commit(kill);
    server
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .addr()
}

/// A remote deploy tool, registered with the broker like any local one,
/// invoked through a namespace-resolved token.
#[tokio::test]
async fn remote_invoke_through_broker() {
    let addr = serve(deploy(agent9_types::CapabilityId::new(7)), false).await;
    let remote = RemoteCapability::connect(addr).await.unwrap();

    let events = EventLog::new();
    let broker = Arc::new(Broker::new(events.clone(), ArtifactStore::new()));
    let target = broker.register(remote).unwrap();
    let g = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits())
        .unwrap();
    let ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            "/task/tools/deploy",
            ControlPlane::new(&broker)
                .issue_cap(target, g.clone(), TaskId::new(1))
                .unwrap(),
        )
        .unwrap()
        .build();
    let token = match ns.resolve(&AgentPath::parse("/task/tools/deploy").unwrap()) {
        Some(agent9_namespace::Mount::Capability(c)) => *c.token_bytes(),
        _ => panic!("not mounted"),
    };

    // Destructive => approval required first.
    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "r1",
    });
    let digest = Broker::request_digest(agent9_types::CapabilityId::new(7), "0.1.0", &args);
    let err = broker
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, agent9_broker::BrokerError::ApprovalRequired(_)),
        "{err}"
    );

    broker
        .grant_approval(
            g.principal(),
            vec![g.id()],
            agent9_types::CapabilityId::new(7),
            "0.1.0".into(),
            digest,
            std::time::Duration::from_secs(60),
            PrincipalId::new(99),
        )
        .unwrap();
    let out = broker.invoke(&token, TaskId::new(1), args).await.unwrap();
    assert_eq!(out.value["deployed"], "billing-api");
    assert_eq!(out.value["revision"], "rev-staging");
    assert!(events.verify().is_ok());
}

/// Connection loss after the server committed the side effect must surface
/// as Unknown — never as a clean failure — and reconciliation must resolve
/// it from the server's recorded outcome.
#[tokio::test]
async fn crash_after_commit_is_unknown_and_reconciles() {
    let addr = serve(deploy(agent9_types::CapabilityId::new(8)), true).await;
    let remote = RemoteCapability::connect(addr).await.unwrap();
    let events = EventLog::new();
    let broker = Arc::new(Broker::new(events.clone(), ArtifactStore::new()));
    let target = broker.register(remote).unwrap();
    let g = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits())
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, g.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "production",
        "idempotency_key": "crash-1",
    });
    broker
        .grant_approval(
            g.principal(),
            vec![g.id()],
            agent9_types::CapabilityId::new(8),
            "0.1.0".into(),
            Broker::request_digest(agent9_types::CapabilityId::new(8), "0.1.0", &args),
            std::time::Duration::from_secs(60),
            PrincipalId::new(99),
        )
        .unwrap();
    let err = broker
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    match err {
        agent9_broker::BrokerError::Provider(CallError::Unknown(msg)) => {
            assert!(msg.contains("connection lost"), "{msg}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    // Terminal state recorded as Unknown, log verifies.
    assert!(events.entries().iter().any(
        |e| matches!(&e.event, agent9_event::Event::InvocationFailed { terminal, .. }
            if *terminal == agent9_types::TerminalState::Unknown)
    ));

    // Reconciliation: the server did commit.
    let outcome = reconcile(addr, "crash-1").await.unwrap();
    assert!(outcome.is_some(), "committed outcome must be recoverable");
    assert_eq!(outcome.unwrap()["deployed"], "billing-api");
}

/// Progress notes from the remote provider stream into the broker's event
/// log (via the provider's progress channel).
#[tokio::test]
async fn remote_progress_streams() {
    use agent9_capability::{CapabilityMetadata, TypedAdapter, TypedCapability};
    use agent9_types::{ApprovalRequirement, EffectSpec, IdempotencySemantics};
    use async_trait::async_trait;
    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};

    #[derive(JsonSchema, Deserialize, Serialize)]
    struct PingIn {
        times: u32,
    }
    #[derive(JsonSchema, Serialize)]
    struct PingOut {
        pings: u32,
    }
    struct Ping;
    #[async_trait]
    impl TypedCapability for Ping {
        type Input = PingIn;
        type Output = PingOut;
        fn metadata() -> CapabilityMetadata {
            CapabilityMetadata {
                version: "0.1.0".into(),
                effects: EffectSpec::default(),
                approval: ApprovalRequirement::Never,
                idempotency: IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }
        }
        async fn call(
            &self,
            input: PingIn,
            cx: &agent9_capability::CallContext,
        ) -> Result<PingOut, CallError> {
            for i in 0..input.times {
                cx.note(format!("ping {i}"));
            }
            Ok(PingOut { pings: input.times })
        }
    }

    let addr = serve(
        Arc::new(TypedAdapter::new(agent9_types::CapabilityId::new(9), Ping)),
        false,
    )
    .await;
    let remote = RemoteCapability::connect(addr).await.unwrap();
    let events = EventLog::new();
    let broker = Arc::new(Broker::new(events.clone(), ArtifactStore::new()));
    let target = broker.register(remote).unwrap();
    let g = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits())
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, g, TaskId::new(1))
        .unwrap()
        .token_bytes();
    let out = broker
        .invoke(&token, TaskId::new(1), serde_json::json!({"times": 3}))
        .await
        .unwrap();
    assert_eq!(out.value["pings"], 3);
    let notes = events
        .entries()
        .iter()
        .filter(|e| matches!(e.event, agent9_event::Event::InvocationProgress { .. }))
        .count();
    assert_eq!(notes, 3, "progress notes must reach the event log");
}
