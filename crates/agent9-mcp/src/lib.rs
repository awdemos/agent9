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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};

/// Maximum size of a single inbound JSON-RPC line. A peer-controlled frame
/// larger than this is refused before it is fully buffered, closing the
/// unbounded-read memory DoS.
const MAX_LINE_BYTES: usize = 1 << 20;

#[derive(thiserror::Error, Debug)]
pub enum McpError {
    #[error("transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("server error {code}: {message}")]
    Server { code: i64, message: String },
    #[error("protocol: {0}")]
    Protocol(String),
    /// The caller cancelled the request before the server replied.
    #[error("cancelled")]
    Cancelled,
    /// The request was dispatched but the transport tore down before a
    /// terminal frame arrived. The side effect may or may not have committed,
    /// so the outcome is unknown and must not be reported as a plain failure.
    #[error("outcome unknown: {0}")]
    Unknown(String),
}

type Waiter = (tokio::sync::oneshot::Sender<Result<Value, McpError>>, u64);

/// A spawned MCP server process with a JSON-RPC request/response loop.
/// One connection is shared by all tools it exposes; the child is killed
/// on drop.
pub struct McpConnection {
    /// tokio Mutex: held across awaits in write_line; must not block the
    /// executor thread.
    stdin: tokio::sync::Mutex<ChildStdin>,
    pending: Arc<Mutex<Vec<Waiter>>>,
    next_id: AtomicU64,
    /// How long a dispatched request waits for its reply before being
    /// classified Unknown, in milliseconds. Production default 30 s; the
    /// test seam may lower it so timeout witnesses do not wait half a
    /// minute. Interior mutability because the connection is shared by Arc.
    response_timeout_ms: AtomicU64,
    /// Held so the child lives as long as the connection; kill_on_drop
    /// reaps it.
    #[allow(dead_code)]
    child: Mutex<Child>,
    /// Notified when the connection is dropped so the reader task exits. The
    /// reader holds its own clone of this and of `pending`, so it never pins
    /// the connection: dropping the last external handle runs `Drop`, wakes
    /// the reader, and the child is reaped.
    shutdown: Arc<tokio::sync::Notify>,
}

impl Drop for McpConnection {
    fn drop(&mut self) {
        // Wake the reader so it can exit and let the child be reaped.
        self.shutdown.notify_waiters();
    }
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
        Self::new_with_pipes(child, stdin, stdout).await
    }

    /// Build a connection from already-spawned child + pipes, run the
    /// `initialize` handshake, and start the bounded reader loop. Shared by
    /// `spawn` and the test seam. Public only under `test-util`: production
    /// code must go through `spawn`, which owns the process lifecycle.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub async fn from_parts(
        child: Child,
        stdin: ChildStdin,
        stdout: impl AsyncRead + Send + Unpin + 'static,
    ) -> Result<Arc<McpConnection>, McpError> {
        Self::new_with_pipes(child, stdin, stdout).await
    }

    /// Lower the response timeout so timeout witnesses run fast. Only under
    /// `test-util`: production keeps the 30 s default.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn set_response_timeout(&self, timeout: std::time::Duration) {
        self.response_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// Internal construction shared by `spawn` and the `test-util` seam.
    async fn new_with_pipes(
        child: Child,
        stdin: ChildStdin,
        stdout: impl AsyncRead + Send + Unpin + 'static,
    ) -> Result<Arc<McpConnection>, McpError> {
        let pending = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let conn = Arc::new(McpConnection {
            stdin: tokio::sync::Mutex::new(stdin),
            pending: pending.clone(),
            next_id: AtomicU64::new(1),
            response_timeout_ms: AtomicU64::new(30_000),
            child: Mutex::new(child),
            shutdown: shutdown.clone(),
        });

        // Reader loop: dispatch responses to the waiter with matching id. It
        // owns clones of `pending` and `shutdown` only, never the connection,
        // so dropping the connection can actually free it.
        tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::with_capacity(8 * 1024, stdout);
            let mut buf: Vec<u8> = Vec::with_capacity(8 * 1024);
            // Register the shutdown waiter once, before the loop, so a notify
            // that fires during a read is never missed.
            let shutdown_fut = shutdown.notified();
            tokio::pin!(shutdown_fut);
            loop {
                // Bounded read: refuse a line larger than MAX_LINE_BYTES
                // before buffering it, instead of allocating whatever the peer
                // claims. On an oversized or malformed line the connection is
                // torn down (waiters below see the teardown), so a hostile or
                // corrupt peer cannot make us buffer unbounded data. The read
                // is also interruptible: when the connection is dropped the
                // shutdown notify wakes us so the task can exit and the child
                // is reaped.
                let read = tokio::select! {
                    biased;
                    _ = &mut shutdown_fut => break,
                    r = read_bounded_line(&mut reader, &mut buf) => r,
                };
                let line = match read {
                    Ok(Some(line)) => line,
                    Ok(None) => break, // clean EOF
                    Err(_) => break,   // oversized / io error: tear down
                };
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                // A response must carry an integer id. A server-initiated
                // request or notification (a `method` frame) is not a response
                // and must never satisfy a waiter, even if it reuses an id.
                let Some(id) = msg.get("id").and_then(Value::as_u64) else {
                    continue;
                };
                if msg.get("method").is_some() {
                    // Server->client request: not a terminal frame for our
                    // waiter. Ignored in this slice; never completes a call.
                    continue;
                }
                let waiter = {
                    let mut pending = pending.lock().expect("pending poisoned");
                    match pending.iter().position(|(_, wid)| *wid == id) {
                        Some(i) => pending.remove(i).0,
                        None => continue,
                    }
                };
                // Strict: a terminal frame must carry exactly one of `result`
                // or `error`. A frame with neither is a protocol violation and
                // must not be reported as a successful (Null) result.
                let reply = if let Some(err) = msg.get("error") {
                    Err(McpError::Server {
                        code: err.get("code").and_then(Value::as_i64).unwrap_or(-1),
                        message: err
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_string(),
                    })
                } else if let Some(result) = msg.get("result") {
                    Ok(result.clone())
                } else {
                    Err(McpError::Protocol(
                        "response frame has neither result nor error".into(),
                    ))
                };
                let _ = waiter.send(reply);
            }
            // Transport torn down (EOF, bounded-read failure, or connection
            // dropped). Any request already dispatched may or may not have
            // committed, so fail every outstanding waiter as Unknown, never as
            // a definite failure.
            let waiters: Vec<Waiter> =
                std::mem::take(&mut *pending.lock().expect("pending poisoned"));
            for (tx, _) in waiters {
                let _ = tx.send(Err(McpError::Unknown(
                    "server exited before replying".into(),
                )));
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
                None,
            )
            .await?;
        conn.notify("notifications/initialized", json!({})).await?;
        Ok(conn)
    }

    /// Number of requests currently awaiting a response. Used by lifecycle
    /// tests to assert that cancelled requests remove their waiter.
    pub fn pending_count(&self) -> usize {
        self.pending.lock().expect("pending poisoned").len()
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

    /// Send a request and wait for the response with the same id. On timeout,
    /// channel close, or cancellation the waiter is removed from the pending
    /// set so a cancelled or stale request does not leak.
    async fn request(
        &self,
        method: &str,
        params: Value,
        cancel: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending
            .lock()
            .expect("pending poisoned")
            .push((tx, id));
        if let Err(e) = self
            .write_line(&json!({
                "jsonrpc": "2.0", "id": id, "method": method, "params": params
            }))
            .await
        {
            self.remove_waiter(id);
            return Err(e);
        }
        let waited = async {
            tokio::time::timeout(
                std::time::Duration::from_millis(self.response_timeout_ms.load(Ordering::Relaxed)),
                rx,
            )
            .await
        };
        let outcome = match cancel {
            Some(token) => {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => Ok(Ok(Err(McpError::Cancelled))),
                    w = waited => w,
                }
            }
            None => waited.await,
        };
        // `outcome` is Result<Result<Result<Value, McpError>, RecvError>,
        // Elapsed>: outer = timeout, middle = channel recv, inner = server
        // reply. Flatten and classify, removing the waiter on every path.
        match outcome {
            Err(_) => {
                // Timeout after dispatch: the side effect may still be
                // running or committed on the server, so this is Unknown,
                // never a definite Provider failure (DESIGN.md section 6).
                self.remove_waiter(id);
                Err(McpError::Unknown("response timeout".into()))
            }
            Ok(Ok(Ok(value))) => Ok(value),
            Ok(Ok(Err(McpError::Cancelled))) => {
                self.remove_waiter(id);
                Err(McpError::Cancelled)
            }
            Ok(Ok(Err(server_err))) => Err(server_err),
            Ok(Err(_)) => {
                // Reader dropped the waiter without sending (should not
                // happen); treat as transport teardown.
                self.remove_waiter(id);
                Err(McpError::Unknown("response channel closed".into()))
            }
        }
    }

    fn remove_waiter(&self, id: u64) {
        let mut pending = self.pending.lock().expect("pending poisoned");
        if let Some(i) = pending.iter().position(|(_, wid)| *wid == id) {
            pending.remove(i);
        }
    }

    /// List tools and wrap each as a `Capability` sharing this connection.
    pub async fn tools(
        self: &Arc<Self>,
        mut ids: impl FnMut() -> CapabilityId,
    ) -> Result<Vec<Arc<McpTool>>, McpError> {
        let resp = self.request("tools/list", json!({}), None).await?;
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
                    // MCP `tools/call` returns a `content` array; the broker
                    // validates the provider output against this schema, so it
                    // must describe an array, not an object.
                    output_schema: serde_json::from_value(json!({"type": "array"}))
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

    async fn call_tool(
        &self,
        name: &str,
        args: Value,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<Value, McpError> {
        let resp = self
            .request(
                "tools/call",
                json!({"name": name, "arguments": args}),
                Some(cancel),
            )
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
        let result = self
            .conn
            .call_tool(&self.name, args, &cx.cancellation)
            .await;
        match result {
            Ok(v) => Ok(Output {
                value: v,
                artifacts: vec![],
                cost: Money::ZERO,
            }),
            // The caller cancelled before the server replied; no side effect
            // is known to have been dispatched to completion.
            Err(McpError::Cancelled) => Err(CallError::Cancelled),
            // A transport teardown after dispatch leaves the side effect
            // uncertain; report Unknown so the broker can reconcile rather
            // than charge a definite failure.
            Err(McpError::Unknown(msg)) => Err(CallError::Unknown(msg)),
            // A tool error is a provider failure, not an Unknown: the
            // server answered definitively over a live connection.
            Err(e) => Err(CallError::Provider(e.to_string())),
        }
    }
}

/// Read one line, refusing any line longer than `MAX_LINE_BYTES` before it is
/// fully buffered. Returns `Ok(None)` at clean EOF and `Err` on an oversized
/// line or an IO error, so the caller tears the connection down instead of
/// buffering an unbounded peer-controlled frame.
async fn read_bounded_line<R>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Option<String>>
where
    R: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 8 * 1024];
    loop {
        // Look for a newline already in the buffer.
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let mut line = line;
            line.pop(); // strip '\n'
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
        // Buffer full without a newline: the peer is streaming an oversized
        // frame. Refuse it rather than grow without bound.
        if buf.len() >= MAX_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response line exceeds bound",
            ));
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            // EOF. If a partial line remains, treat it as a final line.
            if buf.is_empty() {
                return Ok(None);
            }
            let line = std::mem::take(buf);
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}
