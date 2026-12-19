//! `agent9d`: in-process control-plane and broker delegation demo.
//!
//! A parent namespace contains editor and deploy capabilities. The derived
//! child receives only editor authority, one call, and loses access when the
//! parent grant is revoked.

use agent9_broker::{Broker, BrokerError, ChildMount, ControlPlane};
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::{DelegationRequest, in_seconds};
use agent9_namespace::NamespaceBuilder;
use agent9_provider::{deploy, echo};
use agent9_types::{AgentPath, GrantLimits, Money, PrincipalId, Rights, TaskId};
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
    let editor_target = broker.register(echo(broker.ids().capability()?))?;
    let deploy_target = broker.register(deploy(broker.ids().capability()?))?;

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
    )?;
    let editor_path = AgentPath::parse("/task/tools/editor")?;
    let deploy_path = AgentPath::parse("/task/tools/deploy")?;
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            editor_path.as_str(),
            cp.issue_cap(editor_target, root.clone(), TaskId::new(1))?,
        )?
        .mount_capability(
            deploy_path.as_str(),
            cp.issue_cap(deploy_target, root.clone(), TaskId::new(1))?,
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
    let child_cap = match child_ns.resolve(&editor_path) {
        Some(agent9_namespace::Mount::Capability(cap)) => cap,
        _ => panic!("child editor not mounted"),
    };
    let child_grant = child_cap.grant().clone();
    let child_token = *child_cap.token_bytes();

    let first = broker
        .invoke(
            &child_token,
            child_task,
            serde_json::json!({"message": "hello child"}),
        )
        .await?;
    println!("child first invoke: {}", first.value);

    let second = broker
        .invoke(
            &child_token,
            child_task,
            serde_json::json!({"message": "second"}),
        )
        .await
        .unwrap_err();
    println!("child second invoke: {second:?}");
    assert_eq!(second, BrokerError::Denied("call budget exhausted".into()));

    assert!(child_ns.resolve(&deploy_path).is_none());
    println!("child deploy mount: absent");

    cp.revoke(&root)?;
    assert!(child_grant.is_revoked());
    assert!(child_grant.cancellation().is_cancelled());
    let after_revoke = broker
        .invoke(
            &child_token,
            child_task,
            serde_json::json!({"message": "revoked"}),
        )
        .await
        .unwrap_err();
    println!("child after parent revoke: {after_revoke:?}");
    assert_eq!(after_revoke, BrokerError::Denied("grant is revoked".into()));

    println!("\n--- event log ({} entries) ---", events.len());
    for event in events.entries() {
        println!("{:>3} {:?}", event.seq, event.event);
    }
    events.verify()?;
    println!("event chain: valid");
    Ok(())
}
