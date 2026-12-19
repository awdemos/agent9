//! Slice 7 tests: MCP tools presented as capabilities, through the broker.

use agent9_broker::{Broker, ControlPlane};
use agent9_capability::CallError;
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::in_seconds;
use agent9_mcp::McpConnection;
use agent9_types::{CapabilityId, PrincipalId, Rights, TaskId};
use agent9_types::{GrantLimits, Money};
use std::sync::Arc;

async fn mock_conn() -> Arc<McpConnection> {
    McpConnection::spawn(
        env!("CARGO_BIN_EXE_mock-mcp"),
        &[],
        &[("PATH", "/usr/bin:/bin")],
    )
    .await
    .expect("mock mcp server spawns and initializes")
}

#[tokio::test]
async fn tools_list_becomes_capabilities() {
    let conn = mock_conn().await;
    let mut n = 0u64;
    let tools = conn
        .tools(|| {
            n += 1;
            CapabilityId::new(n)
        })
        .await
        .unwrap();
    assert_eq!(tools.len(), 2);
    let add = tools.iter().find(|t| t.name() == "add").unwrap();
    use agent9_capability::Capability;
    let d = add.descriptor();
    assert_eq!(d.version, "mcp");
    // The server's inputSchema became the descriptor's input schema.
    assert!(d.input_schema.as_value().get("required").is_some());
}

#[tokio::test]
async fn tool_call_roundtrips_and_errors_are_provider_failures() {
    let conn = mock_conn().await;
    let mut n = 0u64;
    let tools = conn
        .tools(|| {
            n += 1;
            CapabilityId::new(n)
        })
        .await
        .unwrap();
    let add = tools.iter().find(|t| t.name() == "add").unwrap().clone();
    let fail = tools.iter().find(|t| t.name() == "fail").unwrap().clone();

    use agent9_capability::Capability;
    let cx = || agent9_capability::CallContext {
        task_id: TaskId::new(0),
        invocation_id: agent9_types::InvocationId::new(0),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        cancellation: tokio_util::sync::CancellationToken::new(),
        artifacts: agent9_capability::ScopedArtifactWriter::new(
            ArtifactStore::new(),
            agent9_types::InvocationId::new(0),
        ),
        progress: tokio::sync::mpsc::unbounded_channel().0,
    };
    let out = add
        .invoke(serde_json::json!({"a": 2, "b": 40}), cx())
        .await
        .unwrap();
    assert_eq!(out.value[0]["text"], "42");

    let err = fail.invoke(serde_json::json!({}), cx()).await.unwrap_err();
    assert!(matches!(err, CallError::Provider(_)), "{err}");
    assert!(err.to_string().contains("deliberate failure"));
}

/// The full path: MCP tool registered with the broker, granted, invoked
/// through a token — broker authorization unchanged by the transport.
#[tokio::test]
async fn mcp_tool_through_broker() {
    let conn = mock_conn().await;
    let mut n = 0u64;
    let tools = conn
        .tools(|| {
            n += 1;
            CapabilityId::new(n)
        })
        .await
        .unwrap();
    let add = tools.iter().find(|t| t.name() == "add").unwrap().clone();

    let events = EventLog::new();
    let broker = Arc::new(Broker::new(events.clone(), ArtifactStore::new()));
    let target = broker.register(add).unwrap();
    let g = ControlPlane::new(&broker)
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE,
            GrantLimits {
                expires_at: in_seconds(60),
                max_calls: Some(5),
                max_cost: Some(Money::from_dollars(1)),
                max_delegation_depth: 0,
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, g, TaskId::new(1))
        .unwrap()
        .token_bytes();
    let out = broker
        .invoke(
            &token,
            TaskId::new(1),
            serde_json::json!({"a": 20, "b": 22}),
        )
        .await
        .unwrap();
    assert_eq!(out.value[0]["text"], "42");
    assert!(events.verify().is_ok());
}
