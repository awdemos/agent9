//! MCP interoperability (DESIGN.md section 8, item 3).
//!
//! An adapter that speaks MCP over stdio (newline-delimited JSON-RPC 2.0)
//! and presents each server tool as an ordinary `Capability`. The broker
//! still owns grants, approval, budgets, provenance, and revocation — MCP
//! contributes nothing to authorization. Server credentials (env, argv)
//! stay inside this boundary and never appear in events or descriptors.
//!
//! Slice scope: `initialize`, `tools/list`, `tools/call`. MCP resources
//! become namespace resources in the control plane in a later slice.

use agent9_capability::{CallContext, CallError, Capability, Output};
use agent9_types::{
    ApprovalRequirement, CapabilityId, Descriptor, EffectSpec, IdempotencySemantics, Money,
};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

#[derive(thiserror::Error, Debug)]
pub enum McpError {
    #[error("transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("server error {code}: {message}")]
    Server { code: i64, message: String },
    #[error("protocol: {0}")]
    Protocol(String),
}

type Waiter = (tokio::sync::oneshot::Sender<Result<Value, McpError>>, u64);

/// A spawned MCP server process with a JSON-RPC request/response loop.
/// One connection is shared by all tools it exposes; the child is killed
/// on drop.
pub struct McpConnection {
    /// tokio Mutex: held across awaits in write_line; must not block the
    /// executor thread.
    stdin: tokio::sync::Mutex<ChildStdin>,
    pending: Mutex<Vec<Waiter>>,
    next_id: AtomicU64,
    /// Held so the child lives as long as the connection; kill_on_drop
    /// reaps it.
    #[allow(dead_code)]
    child: Mutex<Child>,
}

impl McpConnection {
    /// Spawn `program args...` with the given env and perform `initialize`.
    pub async fn spawn(
        program: &str,
        args: &[String],
        env: &[(&str, &str)],
    ) -> Result<Arc<McpConnection>, McpError> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or(McpError::Protocol("no stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(McpError::Protocol("no stdout".into()))?;

        let conn = Arc::new(McpConnection {
            stdin: tokio::sync::Mutex::new(stdin),
            pending: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            child: Mutex::new(child),
        });

        // Reader loop: dispatch responses to the waiter with matching id.
        let conn_for_reader = conn.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                // Notifications (no id) are ignored in this slice.
                let Some(id) = msg.get("id").and_then(Value::as_u64) else {
                    continue;
                };
                let waiter = {
                    let mut pending = conn_for_reader.pending.lock().expect("pending poisoned");
                    match pending.iter().position(|(_, wid)| *wid == id) {
                        Some(i) => pending.remove(i).0,
                        None => continue,
                    }
                };
                let reply = if let Some(err) = msg.get("error") {
                    Err(McpError::Server {
                        code: err.get("code").and_then(Value::as_i64).unwrap_or(-1),
                        message: err
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_string(),
                    })
                } else {
                    Ok(msg.get("result").cloned().unwrap_or(Value::Null))
                };
                let _ = waiter.send(reply);
            }
            // Server died: fail every outstanding waiter.
            let waiters: Vec<Waiter> =
                std::mem::take(&mut *conn_for_reader.pending.lock().expect("pending poisoned"));
            for (tx, _) in waiters {
                let _ = tx.send(Err(McpError::Protocol("server exited".into())));
            }
        });

        // Initialize handshake.
        let _init = conn
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "agent9", "version": env!("CARGO_PKG_VERSION")}
                }),
            )
            .await?;
        conn.notify("notifications/initialized", json!({})).await?;
        Ok(conn)
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), McpError> {
        self.write_line(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
    }

    async fn write_line(&self, msg: &Value) -> Result<(), McpError> {
        let mut line = serde_json::to_string(msg).map_err(|e| McpError::Protocol(e.to_string()))?;
        line.push('\n');
        let mut stdin = self.stdin.lock().await;
        stdin.write_all(line.as_bytes()).await?;
        stdin.flush().await?;
        Ok(())
    }

    /// Send a request and wait for the response with the same id.
    async fn request(&self, method: &str, params: Value) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending
            .lock()
            .expect("pending poisoned")
            .push((tx, id));
        self.write_line(&json!({
            "jsonrpc": "2.0", "id": id, "method": method, "params": params
        }))
        .await?;
        tokio::time::timeout(std::time::Duration::from_secs(30), rx)
            .await
            .map_err(|_| McpError::Protocol("response timeout".into()))?
            .map_err(|_| McpError::Protocol("response channel closed".into()))?
    }

    /// List tools and wrap each as a `Capability` sharing this connection.
    pub async fn tools(
        self: &Arc<Self>,
        mut ids: impl FnMut() -> CapabilityId,
    ) -> Result<Vec<Arc<McpTool>>, McpError> {
        let resp = self.request("tools/list", json!({})).await?;
        let tools = resp
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for t in tools {
            let name = t
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| McpError::Protocol("tool without name".into()))?
                .to_string();
            let input_schema = t
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"}));
            let schema: schemars::Schema = serde_json::from_value(input_schema.clone())
                .map_err(|e| McpError::Protocol(format!("bad inputSchema: {e}")))?;
            let id = ids();
            out.push(Arc::new(McpTool {
                id,
                name,
                input_schema,
                conn: self.clone(),
                descriptor: Arc::new(Descriptor {
                    id,
                    version: "mcp".into(),
                    input_schema: schema,
                    output_schema: serde_json::from_value(json!({"type": "object"}))
                        .expect("static schema"),
                    effects: EffectSpec {
                        mutates_state: true,
                        external_side_effects: true,
                        potentially_irreversible: false,
                        declared_write_scopes: vec![],
                        compensation: None,
                    },
                    // An MCP tool is an external service; the control plane
                    // can tighten this per mount via grant argument schemas.
                    approval: ApprovalRequirement::WhenDestructive,
                    idempotency: IdempotencySemantics::None,
                    declared_cost: Money::ZERO,
                }),
            }));
        }
        Ok(out)
    }

    async fn call_tool(&self, name: &str, args: Value) -> Result<Value, McpError> {
        let resp = self
            .request("tools/call", json!({"name": name, "arguments": args}))
            .await?;
        // MCP result: {content: [...], isError?: bool}
        if resp
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let text = resp
                .get("content")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("tool error")
                .to_string();
            return Err(McpError::Server {
                code: -1,
                message: text,
            });
        }
        Ok(resp.get("content").cloned().unwrap_or(resp))
    }
}

/// One MCP tool, wrapped as a broker capability.
pub struct McpTool {
    /// Tool name as registered with the MCP server.

    #[allow(dead_code)]
    id: CapabilityId,
    name: String,
    #[allow(dead_code)]
    input_schema: Value,
    conn: Arc<McpConnection>,
    descriptor: Arc<Descriptor>,
}

impl McpTool {
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[async_trait]
impl Capability for McpTool {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, args: Value, cx: CallContext) -> Result<Output, CallError> {
        let result = tokio::select! {
            biased;
            _ = cx.cancellation.cancelled() => return Err(CallError::Cancelled),
            r = self.conn.call_tool(&self.name, args) => r,
        };
        match result {
            Ok(v) => Ok(Output {
                value: v,
                artifacts: vec![],
                cost: Money::ZERO,
            }),
            // A tool error is a provider failure, not an Unknown: the
            // server answered definitively over a live connection.
            Err(e) => Err(CallError::Provider(e.to_string())),
        }
    }
}
