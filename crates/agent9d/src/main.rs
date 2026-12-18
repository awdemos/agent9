//! `agent9d`: control-plane and broker daemon (in-process demo slice).
//!
//! Constructs the software-change namespace from DESIGN.md section 3,
//! registers providers, issues grants, and demonstrates one authorized
//! invocation plus one denied one — then prints the event log.

use agent9_broker::{Broker, ControlPlane};
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::in_seconds;
use agent9_namespace::NamespaceBuilder;
use agent9_provider::echo;
use agent9_types::{GrantLimits, PrincipalId, ResourceId, Rights, TaskId};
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

    // Grants.
    let agent = PrincipalId::new(1);
    let root = cp.issue_grant(
        agent,
        Rights::READ | Rights::INVOKE | Rights::MOUNT,
        GrantLimits {
            expires_at: in_seconds(3600),
            max_calls: Some(100),
            max_cost: Some(agent9_types::Money::from_dollars(5)),
            max_delegation_depth: 2,
            argument_schema: None,
            scopes: vec![],
        },
    );

    // Namespace: note the deliberate omissions — no /task/tools/deploy,
    // no /task/credentials. Omission beats an authz error: the agent
    // cannot even discover those interfaces.
    let task = TaskId::new(1);
    let ns = NamespaceBuilder::new(task, None)
        .mount_resource("/task/goal", ResourceId::new(1), root.clone())?
        .mount_capability(
            "/task/tools/editor",
            cp.issue_cap(editor_target, root.clone()),
        )?
        .build();

    // Authorized invocation through the namespace-resolved handle.
    let path = agent9_types::AgentPath::parse("/task/tools/editor")?;
    let token = match ns.resolve(&path) {
        Some(agent9_namespace::Mount::Capability(c)) => *c.token_bytes(),
        _ => panic!("editor not mounted"),
    };
    let out = broker
        .invoke(&token, task, serde_json::json!({"message": "hello agent9"}))
        .await?;
    println!("invoke ok: {}", out.value);

    // Denied: revoked grant.
    cp.revoke(&root);
    let err = broker
        .invoke(&token, task, serde_json::json!({"message": "x"}))
        .await;
    println!("after revoke: {err:?}");

    println!("\n--- event log ({} entries) ---", events.len());
    for e in events.entries() {
        println!("{:>3} {:?}", e.seq, e.event);
    }
    assert!(events.verify().is_ok());
    Ok(())
}
