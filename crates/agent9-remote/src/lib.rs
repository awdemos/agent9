//! Remote provider transport (DESIGN.md sections 6 and 8, item 3).
//!
//! Length-prefixed JSON frames over a byte stream. The broker still owns
//! grants, approval, budgets, provenance, and revocation: a `RemoteCapability`
//! is an ordinary in-broker provider whose `invoke` forwards one call over
//! the wire. Credentials never cross the boundary — they live on the server
//! side only.
//!
//! Failure semantics (DESIGN.md section 6): if the request was sent and the
//! connection then breaks before a terminal result arrives, the client
//! reports `CallError::Unknown` — the server may or may not have committed
//! the side effect. Reconciliation resolves those outcomes by idempotency
//! key via [`reconcile`].

use agent9_capability::{CallContext, CallError, Capability, Output};
use agent9_types::{
    ApprovalRequirement, CapabilityId, Descriptor, EffectSpec, IdempotencySemantics, InvocationId,
    Money, ResourcePattern,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// One JSON value per frame, prefixed by a big-endian u32 length.
async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &Value) -> std::io::Result<()> {
    let buf = serde_json::to_vec(msg).map_err(|e| std::io::Error::other(e.to_string()))?;
    let len = (buf.len() as u32).to_be_bytes();
    w.write_all(&len).await?;
    w.write_all(&buf).await?;
    w.flush().await
}

async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    r.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| std::io::Error::other(e.to_string()))
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ClientOp {
    Describe,
    Invoke {
        invocation: u64,
        args: Value,
        idempotency_key: Option<String>,
    },
    Cancel {
        invocation: u64,
    },
    Reconcile {
        key: String,
    },
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ServerMsg {
    Descriptor {
        descriptor: WireDescriptor,
    },
    Progress {
        invocation: u64,
        note: String,
    },
    Result {
        invocation: u64,
        ok: bool,
        value: Option<Value>,
        error: Option<String>,
    },
    Outcome {
        key: String,
        committed: bool,
        value: Option<Value>,
    },
    Err {
        message: String,
    },
}

/// Wire form of [`Descriptor`]: plain JSON, no schemars/serde leakage of
/// internal types. Enums travel as strings; scopes as globs.
#[derive(Serialize, Deserialize, Clone)]
struct WireDescriptor {
    id: u64,
    version: String,
    input_schema: Value,
    output_schema: Value,
    mutates_state: bool,
    external_side_effects: bool,
    potentially_irreversible: bool,
    write_scopes: Vec<String>,
    approval: String,
    idempotency: String,
    cost_micros: u64,
}

fn wire_descriptor(d: &Descriptor) -> WireDescriptor {
    WireDescriptor {
        id: d.id.get(),
        version: d.version.clone(),
        input_schema: d.input_schema.as_value().clone(),
        output_schema: d.output_schema.as_value().clone(),
        mutates_state: d.effects.mutates_state,
        external_side_effects: d.effects.external_side_effects,
        potentially_irreversible: d.effects.potentially_irreversible,
        write_scopes: d
            .effects
            .declared_write_scopes
            .iter()
            .map(ToString::to_string)
            .collect(),
        approval: match d.approval {
            ApprovalRequirement::Never => "never".into(),
            ApprovalRequirement::Always => "always".into(),
            ApprovalRequirement::WhenDestructive => "when_destructive".into(),
            ApprovalRequirement::WhenCostExceeds => "when_cost_exceeds".into(),
        },
        idempotency: match d.idempotency {
            IdempotencySemantics::None => "none".into(),
            IdempotencySemantics::KeyRequired => "key_required".into(),
        },
        cost_micros: d.declared_cost.micros,
    }
}

fn descriptor_from_wire(w: &WireDescriptor) -> Descriptor {
    Descriptor {
        id: CapabilityId::new(w.id),
        version: w.version.clone(),
        input_schema: serde_json::from_value(w.input_schema.clone())
            .expect("schema round-trips through JSON"),
        output_schema: serde_json::from_value(w.output_schema.clone())
            .expect("schema round-trips through JSON"),
        effects: EffectSpec {
            mutates_state: w.mutates_state,
            external_side_effects: w.external_side_effects,
            potentially_irreversible: w.potentially_irreversible,
            declared_write_scopes: w
                .write_scopes
                .iter()
                .filter_map(|s| ResourcePattern::parse(s).ok())
                .collect(),
            compensation: None,
        },
        approval: match w.approval.as_str() {
            "always" => ApprovalRequirement::Always,
            "when_destructive" => ApprovalRequirement::WhenDestructive,
            "when_cost_exceeds" => ApprovalRequirement::WhenCostExceeds,
            _ => ApprovalRequirement::Never,
        },
        idempotency: match w.idempotency.as_str() {
            "key_required" => IdempotencySemantics::KeyRequired,
            _ => IdempotencySemantics::None,
        },
        declared_cost: Money {
            micros: w.cost_micros,
        },
    }
}

#[derive(thiserror::Error, Debug)]
pub enum RemoteError {
    #[error("transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("server error: {0}")]
    Server(String),
    #[error("protocol: {0}")]
    Protocol(String),
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct OutcomeRecord {
    committed: bool,
    value: Option<Value>,
}

/// Hosts one in-process provider behind the wire. Per connection it serves
/// `describe`, `invoke`, `cancel`, and `reconcile`. Outcomes of
/// idempotency-keyed calls are recorded so a client whose connection broke
/// mid-call can reconcile instead of guessing.
pub struct RemoteServer {
    provider: Arc<dyn Capability>,
    outcomes: Arc<Mutex<HashMap<String, OutcomeRecord>>>,
    /// Test knob: after committing a keyed call, drop the connection
    /// without sending the result (simulates a crash-after-commit).
    kill_after_commit: bool,
}

impl RemoteServer {
    pub fn new(provider: Arc<dyn Capability>) -> Self {
        RemoteServer {
            provider,
            outcomes: Arc::new(Mutex::new(HashMap::new())),
            kill_after_commit: false,
        }
    }

    #[doc(hidden)]
    pub fn with_kill_after_commit(mut self, yes: bool) -> Self {
        self.kill_after_commit = yes;
        self
    }

    /// Bind and serve until the process exits. Returns the bound address.
    pub async fn serve(self, addr: std::net::SocketAddr) -> std::io::Result<SocketHandle> {
        let listener = TcpListener::bind(addr).await?;
        let bound = listener.local_addr()?;
        let me = Arc::new(self);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let me = me.clone();
                tokio::spawn(async move {
                    if let Err(e) = me.serve_connection(stream).await {
                        let _ = e; // connection-level failures are the client's Unknown to handle
                    }
                });
            }
        });
        Ok(SocketHandle(bound))
    }

    async fn serve_connection(self: Arc<Self>, stream: TcpStream) -> std::io::Result<()> {
        // Safe fd clone so the crash path can really shut the socket down
        // (dropping a split half does not send FIN while the other lives).
        let kill_fd = stream
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let (reader, writer) = tokio::io::split(stream);
        let mut reader = reader;
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        loop {
            let Ok(msg) = read_frame(&mut reader).await else {
                return Ok(());
            };
            let op: ClientOp = match serde_json::from_value(msg) {
                Ok(op) => op,
                Err(e) => {
                    let _ = write_frame(
                        &mut *writer.lock().await,
                        &serde_json::json!({"op": "err", "message": e.to_string()}),
                    )
                    .await;
                    return Ok(());
                }
            };
            match op {
                ClientOp::Describe => {
                    let w = wire_descriptor(&self.provider.descriptor());
                    write_frame(
                        &mut *writer.lock().await,
                        &serde_json::to_value(ServerMsg::Descriptor { descriptor: w })
                            .expect("serializes"),
                    )
                    .await?;
                }
                ClientOp::Invoke {
                    invocation,
                    args,
                    idempotency_key,
                } => {
                    let cancel = CancellationToken::new();
                    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel();
                    let cx = CallContext {
                        task_id: agent9_types::TaskId::new(0),
                        invocation_id: InvocationId::new(invocation),
                        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(300),
                        cancellation: cancel.clone(),
                        artifacts: agent9_capability::ScopedArtifactWriter::new(
                            agent9_event::ArtifactStore::new(),
                            InvocationId::new(invocation),
                        ),
                        progress: progress_tx,
                    };
                    let provider = self.provider.clone();
                    let outcomes = self.outcomes.clone();
                    let kill_after_commit = self.kill_after_commit;
                    let kill_fd = kill_fd.try_clone().ok();
                    let writer_for_task = writer.clone();
                    tokio::spawn(async move {
                        // Forward progress notes as frames.
                        let w = writer_for_task.clone();
                        let forwarder = tokio::spawn(async move {
                            while let Some(note) = progress_rx.recv().await {
                                let msg = serde_json::to_value(ServerMsg::Progress {
                                    invocation: note.invocation.get(),
                                    note: note.note,
                                })
                                .expect("serializes");
                                if write_frame(&mut *w.lock().await, &msg).await.is_err() {
                                    break;
                                }
                            }
                        });
                        let outcome = provider.invoke(args, cx).await;
                        // cx (and its progress sender) is dropped here; wait
                        // for the forwarder to flush every note before the
                        // terminal frame, so the client sees them in order.
                        let _ = forwarder.await;
                        // Record for reconciliation when keyed.
                        if let Some(key) = &idempotency_key {
                            let rec = match &outcome {
                                Ok(o) => OutcomeRecord {
                                    committed: true,
                                    value: Some(o.value.clone()),
                                },
                                Err(CallError::Unknown(_)) => OutcomeRecord {
                                    committed: false,
                                    value: None,
                                },
                                Err(_) => OutcomeRecord {
                                    committed: false,
                                    value: None,
                                },
                            };
                            outcomes
                                .lock()
                                .expect("outcomes poisoned")
                                .insert(key.clone(), rec.clone());
                        }
                        let msg = match (&outcome, kill_after_commit && idempotency_key.is_some()) {
                            // Crash-after-commit: the outcome is recorded
                            // for reconciliation, but the connection dies
                            // before any result reaches the client.
                            (_, true) => ServerMsg::Outcome {
                                key: String::new(),
                                committed: false,
                                value: None,
                            },
                            (Ok(o), false) => ServerMsg::Result {
                                invocation,
                                ok: true,
                                value: Some(o.value.clone()),
                                error: None,
                            },
                            (Err(e), false) => ServerMsg::Result {
                                invocation,
                                ok: false,
                                value: None,
                                error: Some(e.to_string()),
                            },
                        };
                        if kill_after_commit && idempotency_key.is_some() {
                            if let Some(fd) = kill_fd {
                                let s: std::net::TcpStream = fd.into();
                                let _ = s.shutdown(std::net::Shutdown::Both);
                            }
                            return;
                        }
                        let _ = write_frame(
                            &mut *writer_for_task.lock().await,
                            &serde_json::to_value(msg).expect("serializes"),
                        )
                        .await;
                    });
                }
                ClientOp::Cancel { invocation } => {
                    // The server cancels via the per-invocation token; the
                    // client's cancel frame is advisory because connections
                    // are per-call in this slice.
                    let _ = invocation;
                }
                ClientOp::Reconcile { key } => {
                    let rec = self
                        .outcomes
                        .lock()
                        .expect("outcomes poisoned")
                        .get(&key)
                        .cloned();
                    let msg = match rec {
                        Some(r) => ServerMsg::Outcome {
                            key,
                            committed: r.committed,
                            value: r.value,
                        },
                        None => ServerMsg::Err {
                            message: format!("no outcome recorded for key {key}"),
                        },
                    };
                    write_frame(
                        &mut *writer.lock().await,
                        &serde_json::to_value(msg).expect("serializes"),
                    )
                    .await?;
                }
            }
        }
    }
}

pub struct SocketHandle(std::net::SocketAddr);

impl SocketHandle {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A broker-registered provider that forwards invocations over the wire.
/// From the broker's point of view this is an ordinary capability; grants,
/// approval, budgets, and provenance stay local.
pub struct RemoteCapability {
    addr: std::net::SocketAddr,
    descriptor: Arc<Descriptor>,
}

impl RemoteCapability {
    /// Connect, fetch the descriptor, and wrap it as a `Capability`.
    pub async fn connect(addr: std::net::SocketAddr) -> Result<Arc<dyn Capability>, RemoteError> {
        let mut stream = TcpStream::connect(addr).await?;
        write_frame(&mut stream, &serde_json::json!({"op": "describe"})).await?;
        let msg = read_frame(&mut stream).await?;
        let descriptor = match serde_json::from_value::<ServerMsg>(msg)? {
            ServerMsg::Descriptor { descriptor } => descriptor,
            ServerMsg::Err { message } => return Err(RemoteError::Server(message)),
            _ => return Err(RemoteError::Protocol("expected descriptor".into())),
        };
        Ok(Arc::new(RemoteCapability {
            addr,
            descriptor: Arc::new(descriptor_from_wire(&descriptor)),
        }))
    }
}

#[async_trait]
impl Capability for RemoteCapability {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, args: Value, cx: CallContext) -> Result<Output, CallError> {
        let idem = if matches!(
            self.descriptor.idempotency,
            IdempotencySemantics::KeyRequired
        ) {
            args.get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::to_string)
        } else {
            None
        };
        let stream = TcpStream::connect(self.addr)
            .await
            .map_err(|e| CallError::Unknown(format!("connect failed: {e}")))?;
        let (mut reader, mut writer) = stream.into_split();
        let op = serde_json::to_value(ClientOp::Invoke {
            invocation: cx.invocation_id.get(),
            args,
            idempotency_key: idem,
        })
        .map_err(|e| CallError::Provider(e.to_string()))?;
        write_frame(&mut writer, &op)
            .await
            .map_err(|e| CallError::Unknown(format!("send failed: {e}")))?;

        // Read frames until a terminal result, forwarding progress notes;
        // cancellation and connection loss both race the result.
        loop {
            tokio::select! {
                biased;
                _ = cx.cancellation.cancelled() => {
                    if let Ok(msg) = serde_json::to_value(ClientOp::Cancel {
                        invocation: cx.invocation_id.get(),
                    }) {
                        let _ = write_frame(&mut writer, &msg).await;
                    }
                    return Err(CallError::Cancelled);
                }
                r = tokio::time::timeout(
                    cx.deadline.saturating_duration_since(tokio::time::Instant::now()),
                    read_frame(&mut reader),
                ) => {
                    match r {
                        Err(_) => return Err(CallError::Unknown("deadline before result".into())),
                        Ok(Err(e)) => {
                            // Request was sent; the server may or may not
                            // have committed. Never claim a clean failure.
                            return Err(CallError::Unknown(format!("connection lost: {e}")));
                        }
                        Ok(Ok(msg)) => {
                            match serde_json::from_value::<ServerMsg>(msg) {
                                Ok(ServerMsg::Progress { note, .. }) => cx.note(note),
                                Ok(ServerMsg::Result { ok: true, value, .. }) => {
                                    return Ok(Output {
                                        value: value.unwrap_or(Value::Null),
                                        artifacts: vec![],
                                        cost: Money::ZERO,
                                    })
                                }
                                Ok(ServerMsg::Result { ok: false, error, .. }) => {
                                    let text = error.unwrap_or_else(|| "provider error".into());
                                    // A server-reported Unknown stays Unknown.
                                    if text.starts_with("outcome unknown") {
                                        return Err(CallError::Unknown(text));
                                    }
                                    return Err(CallError::Provider(text));
                                }
                                Ok(ServerMsg::Err { message }) => {
                                    return Err(CallError::Provider(message))
                                }
                                Ok(_) => continue,
                                Err(e) => return Err(CallError::Unknown(format!("bad frame: {e}"))),
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Ask the server whether a keyed call committed. This is the reconciliation
/// path for `CallError::Unknown` outcomes (DESIGN.md section 6).
pub async fn reconcile(
    addr: std::net::SocketAddr,
    key: &str,
) -> Result<Option<Value>, RemoteError> {
    let mut stream = TcpStream::connect(addr).await?;
    write_frame(
        &mut stream,
        &serde_json::to_value(ClientOp::Reconcile {
            key: key.to_string(),
        })?,
    )
    .await?;
    let msg = read_frame(&mut stream).await?;
    match serde_json::from_value::<ServerMsg>(msg)? {
        ServerMsg::Outcome {
            committed, value, ..
        } => Ok(if committed { value } else { None }),
        ServerMsg::Err { .. } => Ok(None),
        _ => Err(RemoteError::Protocol("expected outcome".into())),
    }
}
