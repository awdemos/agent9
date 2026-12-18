//! `agent9d`: control-plane and broker daemon (in-process demo slice).
//!
//! Spec scenario (docs/superpowers/specs/2026-12-18-secure-delegation-design.md):
//! parent namespace with editor and deploy; derive a child namespace
//! containing only the editor; allow one child invocation; deny the second
//! by call budget; show deploy is absent from the child; show parent
//! revocation blocks the already-resolved child token. Print the event log
//! and verify its hash chain.

use agent9_broker::{Broker, ControlPlane, DeriveSelection};
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::{DelegationRequest, in_seconds};
use agent9_namespace::{Mount, NamespaceBuilder};
use agent9_provider::{deploy, echo};
use agent9_types::{AgentPath, GrantLimits, Money, PrincipalId, ResourceId, Rights, TaskId};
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

    // Providers: broker-private targets. Agents never see these objects.
    let editor_target = broker.register(echo(broker.ids().capability()));
    let deploy_target = broker.register(deploy(broker.ids().capability()));

    // Root grant: 2 calls, $1 budget, may delegate.
    let root = cp.issue_grant(
        PrincipalId::new(1),
        Rights::READ | Rights::INVOKE | Rights::MOUNT | Rights::DELEGATE,
        GrantLimits {
            expires_at: in_seconds(3600),
            max_calls: Some(2),
            max_cost: Some(Money::from_dollars(1)),
            max_delegation_depth: 2,
            argument_schema: None,
            scopes: vec![],
        },
    );

    // Parent namespace. Deliberate omissions: no /task/credentials, no
    // global service registry — omission beats an authz error.
    let parent_task = TaskId::new(1);
    let parent_ns = NamespaceBuilder::new(parent_task, None)
        .mount_resource("/task/goal", ResourceId::new(1), root.clone())?
        .mount_capability("/task/tools/editor", cp.mint(editor_target, root.clone()))?
        .mount_capability("/task/tools/deploy", cp.mint(deploy_target, root.clone()))?
        .build();

    // Child namespace: only the editor, attenuated to one call.
    let child_task = TaskId::new(2);
    let child_ns = cp.derive_namespace(
        &parent_ns,
        child_task,
        vec![DeriveSelection {
            path: AgentPath::parse("/task/tools/editor")?,
            request: DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(600),
                max_calls: Some(1),
                ..Default::default()
            },
        }],
    )?;

    let editor = AgentPath::parse("/task/tools/editor")?;
    let child_cap = match child_ns.resolve(&editor) {
        Some(Mount::Capability(c)) => c.clone(),
        _ => panic!("editor not mounted in child"),
    };
    let child_token = child_cap.token_bytes();

    // 1. Child invocation: allowed.
    let out = broker
        .invoke(
            child_token,
            child_task,
            serde_json::json!({"message": "hello from child"}),
        )
        .await?;
    println!("child invoke 1: ok -> {out:?}");

    // 2. Second child invocation: denied by the child's one-call budget.
    let err = broker
        .invoke(
            child_token,
            child_task,
            serde_json::json!({"message": "again"}),
        )
        .await
        .unwrap_err();
    println!("child invoke 2: {err}");

    // 3. Deploy is absent from the child namespace.
    let deploy_absent = child_ns
        .resolve(&AgentPath::parse("/task/tools/deploy")?)
        .is_none();
    println!("child sees deploy: {} (expected false)", !deploy_absent);

    // 4. Parent revocation blocks the already-resolved child token.
    cp.revoke(&root);
    let err = broker
        .invoke(
            child_token,
            child_task,
            serde_json::json!({"message": "after revoke"}),
        )
        .await
        .unwrap_err();
    println!("child invoke after parent revoke: {err}");

    println!("\n--- event log ({} entries) ---", events.len());
    for e in events.entries() {
        println!("{:>3} {:?}", e.seq, e.event);
    }
    assert!(events.verify().is_ok());
    println!("event chain verified");
    Ok(())
}
