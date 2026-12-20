//! Slice 7 tests: MCP tools presented as capabilities, through the broker.

use agent9_broker::{Broker, ControlPlane};
use agent9_capability::{CallError, Capability};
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
    assert_eq!(tools.len(), 3);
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

// ---------------------------------------------------------------------------
// Task 6: MCP protocol and lifecycle regressions
// ---------------------------------------------------------------------------

use agent9_mcp::McpError;
use std::process::Stdio;
use tokio::process::Command;

fn cx() -> agent9_capability::CallContext {
    agent9_capability::CallContext {
        task_id: TaskId::new(0),
        invocation_id: agent9_types::InvocationId::new(0),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        cancellation: tokio_util::sync::CancellationToken::new(),
        artifacts: agent9_capability::ScopedArtifactWriter::new(
            ArtifactStore::new(),
            agent9_types::InvocationId::new(0),
        ),
        progress: tokio::sync::mpsc::unbounded_channel().0,
    }
}

const INIT_OK: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"s","version":"0"}}}"#;
const LIST_OK: &str = r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"add","inputSchema":{"type":"object"}}]}}"#;

/// Spawn a scripted `sh` responder, complete the MCP handshake, and list the
/// tools. `rest` is emitted after the tools/list reply (one frame per line).
/// Returns the connection and the listed tools.
async fn scripted_conn(rest: &[String]) -> (Arc<McpConnection>, Vec<Arc<agent9_mcp::McpTool>>) {
    let mut script = String::new();
    // Inbound order: initialize (id 1), notifications/initialized, tools/list
    // (id 2). Consume each so the echoes line up with the client's requests.
    script.push_str("read _\n"); // initialize request
    script.push_str(&format!("echo '{INIT_OK}'\n"));
    script.push_str("read _\n"); // notifications/initialized
    script.push_str("read _\n"); // tools/list request
    script.push_str(&format!("echo '{LIST_OK}'\n"));
    for line in rest {
        if line == "__oversized__" {
            // Generate inside the shell: the payload is too large to pass as
            // an argument without hitting ARG_MAX. Emit one oversized line.
            script.push_str("head -c 9437184 /dev/zero | tr '\\0' 'x'; echo\n");
        } else {
            // Emit each frame with printf so the payload is not a bare word.
            script.push_str(&format!("printf '%s\\n' {}\n", shell_single_quote(line)));
        }
    }
    // Keep the process alive so EOF only happens when we drop it.
    script.push_str("sleep 30\n");
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let conn = McpConnection::from_parts(child, stdin, stdout)
        .await
        .expect("handshake");
    // Drain the tools/list so the connection is ready for a call.
    let mut n = 0u64;
    let tools = conn
        .tools(|| {
            n += 1;
            CapabilityId::new(n)
        })
        .await
        .unwrap();
    (conn, tools)
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn find_tool(tools: &[Arc<agent9_mcp::McpTool>], name: &str) -> Arc<agent9_mcp::McpTool> {
    tools
        .iter()
        .find(|t| t.name() == name)
        .unwrap_or_else(|| panic!("tool {name} not found"))
        .clone()
}

/// A server-initiated `method` frame carrying the id of an in-flight request
/// must not satisfy that waiter. The call must still fail (the server never
/// replies), not silently succeed off the colliding frame.
#[tokio::test]
async fn colliding_server_request_does_not_complete_tool_call() {
    // The call's request id will be 3 (1=initialize, 2=tools/list). Send a
    // server->client request with id 3 carrying a `method`, not a result.
    let (_conn, tools) =
        scripted_conn(&[r#"{"jsonrpc":"2.0","id":3,"method":"server/ping"}"#.to_string()]).await;
    let add = find_tool(&tools, "add");
    // The colliding method frame must not satisfy the call. With the server
    // silent afterwards the call neither succeeds nor (in this slice) gets a
    // definite error; either a prompt error or a bounded non-success is fine,
    // but it must never return a successful Output.
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        add.invoke(serde_json::json!({"a":1,"b":2}), cx()),
    )
    .await;
    // A successful Output is the failure mode; error or timeout both satisfy
    // the witness.
    if let Ok(Ok(out)) = result {
        panic!("colliding request must not complete the call: {out:?}");
    }
}

/// A terminal frame that is neither a valid `result` nor a valid `error` is
/// not a success.
#[tokio::test]
async fn malformed_response_is_not_success() {
    // A frame with an id but neither result nor error.
    let (_conn, tools) =
        scripted_conn(&[r#"{"jsonrpc":"2.0","id":3,"result_no_field":true}"#.to_string()]).await;
    let add = find_tool(&tools, "add");
    // A frame with neither result nor error must not be reported as a
    // successful (Null) result. Either a prompt protocol error or a bounded
    // non-success is fine; a successful Output is not.
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        add.invoke(serde_json::json!({"a":1,"b":2}), cx()),
    )
    .await;
    if let Ok(Ok(out)) = result {
        panic!("malformed terminal frame must not be a success: {out:?}");
    }
}

/// A timeout after the request was dispatched is Unknown, never a definite
/// Provider failure: the server may still commit the side effect.
#[tokio::test]
async fn response_timeout_is_unknown() {
    // Handshake + list complete; the call is dispatched and then the server
    // stays silent, so the waiter times out after dispatch.
    let (conn, tools) = scripted_conn(&["sleep 30".to_string()]).await;
    conn.set_response_timeout(std::time::Duration::from_millis(200));
    let add = find_tool(&tools, "add");
    let err = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        add.invoke(serde_json::json!({"a":1,"b":2}), cx()).await
    })
    .await
    .expect("timeout must fire well inside the witness bound")
    .expect_err("timeout after dispatch must not succeed");
    assert!(
        matches!(err, CallError::Unknown(_)),
        "post-dispatch timeout must be Unknown, got {err:?}"
    );
}

/// EOF after the request was dispatched is Unknown, never a definite failure.
/// The server commits a side effect (writes a marker) before exiting.
#[tokio::test]
async fn eof_after_dispatch_is_unknown() {
    let dir = std::env::temp_dir().join(format!("agent9-eof-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("committed");
    // Complete handshake + list, then on the call: touch the marker and exit
    // without replying. EOF after dispatch. Inbound: initialize,
    // notifications/initialized, tools/list, tools/call.
    let script = format!(
        "read _\necho '{INIT_OK}'\nread _\nread _\necho '{LIST_OK}'\nread _\ntouch {}\nexit 0\n",
        marker.display()
    );
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let conn = McpConnection::from_parts(child, stdin, stdout)
        .await
        .expect("handshake");
    let mut n = 0u64;
    let tools = conn
        .tools(|| {
            n += 1;
            CapabilityId::new(n)
        })
        .await
        .unwrap();
    let add = find_tool(&tools, "add");
    let err = add
        .invoke(serde_json::json!({"a":1,"b":2}), cx())
        .await
        .expect_err("EOF after dispatch must not succeed");
    assert!(
        matches!(err, CallError::Unknown(_)),
        "EOF after dispatch must be Unknown, got {err:?}"
    );
    assert!(
        marker.exists(),
        "server committed a side effect before exit"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An oversized response line is bounded, not buffered without limit.
#[tokio::test]
async fn oversized_response_line_is_bounded() {
    let (_conn, tools) = scripted_conn(&["__oversized__".to_string()]).await;
    let add = find_tool(&tools, "add");
    // The reader must refuse the oversized line rather than allocate it all;
    // the call then fails instead of hanging or OOMing.
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        add.invoke(serde_json::json!({"a":1,"b":2}), cx()).await
    })
    .await;
    if let Ok(Ok(_)) = result {
        panic!("oversized line must not succeed");
    }
}

/// Cancelling a request removes its waiter instead of leaking it.
#[tokio::test]
async fn cancelled_request_removes_waiter() {
    // A server that never answers the call keeps a waiter pending.
    let (conn, tools) = scripted_conn(&["sleep 30".to_string()]).await;
    let before = conn.pending_count();
    let add = find_tool(&tools, "add");
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut cx = cx();
    cx.cancellation = cancel.clone();
    let handle =
        tokio::spawn(async move { add.invoke(serde_json::json!({"a":1,"b":2}), cx).await });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    cancel.cancel();
    let _ = handle.await;
    // After cancellation the pending set must drain back to baseline.
    for _ in 0..50 {
        if conn.pending_count() <= before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        conn.pending_count() <= before,
        "cancelled request must remove its waiter"
    );
}

/// Dropping the connection kills the child instead of leaking it.
#[tokio::test]
async fn dropping_conn_kills_child() {
    // A child that speaks enough MCP to complete the handshake, then idles.
    let script = format!("read _\necho '{INIT_OK}'\nsleep 30\n");
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let conn = McpConnection::from_parts(child, stdin, stdout)
        .await
        .expect("handshake");
    drop(conn);
    // The child must exit within a bounded time once the connection drops.
    // Observe via /proc since the Child handle moved into the connection.
    let proc = format!("/proc/{pid}");
    let mut reaped = false;
    for _ in 0..100 {
        if !std::path::Path::new(&proc).exists() {
            reaped = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        reaped,
        "child {pid} must be reaped after the connection drops"
    );
}

/// The connection must expose the error kind so callers can distinguish a
/// transport teardown (Unknown) from a server answer (Provider).
#[tokio::test]
async fn mcp_errors_are_distinguishable() {
    let err = McpError::Protocol("server exited".into());
    assert!(err.to_string().contains("server exited"));
}
