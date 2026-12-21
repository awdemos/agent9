//! Remote provider transport (DESIGN.md sections 6 and 8, item 3).
//!
//! Protocol v2: length-prefixed JSON frames over a byte stream, gated by a
//! challenge/response handshake. Every connection must authenticate with a
//! [`RemoteCredentials`] pair before `describe`, `invoke`, `reconcile`, or
//! `cancel` is served; unauthenticated peers get a protocol error and nothing
//! else. The broker still owns grants, approval, budgets, provenance, and
//! revocation: a `RemoteCapability` is an ordinary in-broker provider whose
//! `invoke` forwards one call over the wire. Credentials never cross the
//! boundary — they live on both endpoints, never in the wire payload.
//!
//! Failure semantics (DESIGN.md section 6): if the request was sent and the
//! connection then breaks before a terminal result arrives, the client
//! reports `CallError::Unknown` — the server may or may not have committed
//! the side effect. Reconciliation resolves those outcomes by idempotency
//! key, scoped to the authenticated identity that reserved the key.
//!
//! Bounds (adversarial review, waves 8-9): frames are capped at
//! [`MAX_FRAME_BYTES`] and rejected before allocation; server-side invocations
//! are owned by their connection (admission-capped, cancelled on `cancel` or
//! disconnect); outcomes are reserved before execution and bound to the
//! request digest, so keys cannot be replayed across identities or overwritten.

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
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Hard cap on one frame. Peer-supplied lengths above this are rejected
/// before any allocation happens.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Protocol version spoken by both endpoints.
pub const PROTOCOL_VERSION: u32 = 2;

/// Concurrent in-flight invocations one server connection may hold.
const MAX_INFLIGHT_PER_CONNECTION: usize = 16;

/// How long a reserved idempotency key stays reserved before its call can
/// still finish; reserved-but-never-committed keys are evicted after this.
const KEY_RESERVATION_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Maximum committed outcome records retained per identity. Beyond this the
/// oldest are evicted so a long-lived identity cannot grow the server's
/// memory without bound. Reconciliation is only meaningful for recent keys;
/// an evicted key simply stops being reconcilable and would be refused as a
/// fresh (unknown) key, never answered with a wrong outcome.
const MAX_COMMITTED_OUTCOMES_PER_IDENTITY: usize = 1024;

/// Credentials shared by a client and a server. The key never travels on the
/// wire; it only proves possession via BLAKE3 challenge-response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RemoteCredentials {
    pub identity: &'static str,
    pub key: &'static str,
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Hex-encode raw bytes (the nonce on the wire is an encoding, not a digest).
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn nonce_bytes(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn random_nonce() -> [u8; 32] {
    use rand::Rng;
    let mut out = [0u8; 32];
    rand::rng().fill_bytes(&mut out);
    out
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &Value) -> std::io::Result<()> {
    let buf = serde_json::to_vec(msg).map_err(|e| std::io::Error::other(e.to_string()))?;
    let len = u32::try_from(buf.len())
        .map_err(|_| std::io::Error::other("frame exceeds MAX_FRAME_BYTES"))?;
    if buf.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::other("frame exceeds MAX_FRAME_BYTES"));
    }
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&buf).await?;
    w.flush().await
}

/// Reads one frame, rejecting peer-controlled lengths before allocating.
async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::other(format!(
            "frame length {len} exceeds MAX_FRAME_BYTES"
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| std::io::Error::other(e.to_string()))
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ClientOp {
    Hello {
        version: u32,
        identity: String,
        client_nonce: String,
        client_proof: String,
    },
    Describe,
    Invoke {
        invocation: u64,
        args: Value,
        idempotency_key: Option<String>,
        request_digest: String,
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
    HelloOk {
        server_nonce: String,
        server_proof: String,
    },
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
        error: Option<WireError>,
        cost_micros: u64,
        artifacts: Vec<WireArtifact>,
    },
    Outcome {
        key: String,
        committed: bool,
        value: Option<Value>,
        cost_micros: u64,
        artifacts: Vec<WireArtifact>,
    },
    Err {
        message: String,
    },
}

/// Structured `CallError` on the wire: the variant survives, the message rides
/// inside it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct WireError {
    kind: String,
    message: String,
}

impl From<&CallError> for WireError {
    fn from(e: &CallError) -> WireError {
        let kind = match e {
            CallError::Validation(_) => "validation",
            CallError::Constraint(_) => "constraint",
            CallError::Denied(_) => "denied",
            CallError::Budget => "budget",
            CallError::ApprovalRequired => "approval_required",
            CallError::DuplicateKey => "duplicate_key",
            CallError::Deadline => "deadline",
            CallError::Cancelled => "cancelled",
            CallError::Provider(_) => "provider",
            CallError::Unknown(_) => "unknown",
        };
        WireError {
            kind: kind.into(),
            message: e.to_string(),
        }
    }
}

fn call_error_from_wire(w: &WireError) -> CallError {
    match w.kind.as_str() {
        "validation" => CallError::Validation(w.message.clone()),
        "constraint" => CallError::Constraint(w.message.clone()),
        "denied" => CallError::Denied(w.message.clone()),
        "budget" => CallError::Budget,
        "approval_required" => CallError::ApprovalRequired,
        "duplicate_key" => CallError::DuplicateKey,
        "deadline" => CallError::Deadline,
        "cancelled" => CallError::Cancelled,
        "unknown" => CallError::Unknown(w.message.clone()),
        _ => CallError::Provider(w.message.clone()),
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct WireArtifact {
    id: u64,
    digest: String,
    bytes: Vec<u8>,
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

/// Strict decode: unknown enum strings, unparsable scopes, and malformed
/// schemas are protocol errors, never silent defaults.
fn descriptor_from_wire(w: &WireDescriptor) -> Result<Descriptor, RemoteError> {
    let approval = match w.approval.as_str() {
        "never" => ApprovalRequirement::Never,
        "always" => ApprovalRequirement::Always,
        "when_destructive" => ApprovalRequirement::WhenDestructive,
        "when_cost_exceeds" => ApprovalRequirement::WhenCostExceeds,
        other => {
            return Err(RemoteError::Protocol(format!(
                "unknown approval requirement {other:?}"
            )));
        }
    };
    let idempotency = match w.idempotency.as_str() {
        "none" => IdempotencySemantics::None,
        "key_required" => IdempotencySemantics::KeyRequired,
        other => {
            return Err(RemoteError::Protocol(format!(
                "unknown idempotency semantics {other:?}"
            )));
        }
    };
    let mut declared_write_scopes = Vec::with_capacity(w.write_scopes.len());
    for scope in &w.write_scopes {
        declared_write_scopes.push(
            ResourcePattern::parse(scope).map_err(|e| {
                RemoteError::Protocol(format!("invalid write scope {scope:?}: {e}"))
            })?,
        );
    }
    Ok(Descriptor {
        id: CapabilityId::new(w.id),
        version: w.version.clone(),
        input_schema: serde_json::from_value(w.input_schema.clone())
            .map_err(|e| RemoteError::Protocol(format!("input schema: {e}")))?,
        output_schema: serde_json::from_value(w.output_schema.clone())
            .map_err(|e| RemoteError::Protocol(format!("output schema: {e}")))?,
        effects: EffectSpec {
            mutates_state: w.mutates_state,
            external_side_effects: w.external_side_effects,
            potentially_irreversible: w.potentially_irreversible,
            declared_write_scopes,
            compensation: None,
        },
        approval,
        idempotency,
        declared_cost: Money {
            micros: w.cost_micros,
        },
    })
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
    #[error("authentication failed: {0}")]
    Auth(String),
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// One recorded outcome of a keyed call, scoped to the identity that ran it.
#[derive(Clone)]
struct OutcomeRecord {
    request_digest: String,
    committed: bool,
    value: Option<Value>,
    cost_micros: u64,
    artifacts: Vec<WireArtifact>,
}

#[derive(Clone, Copy)]
enum KeyState {
    /// Reserved before execution; evictable if the call never completes.
    Reserved(Instant),
    /// A definite outcome is recorded; reconciliation may read it.
    Committed,
}

struct IdentityState {
    outcomes: HashMap<String, OutcomeRecord>,
    keys: HashMap<String, KeyState>,
}

struct ServerState {
    provider: Arc<dyn Capability>,
    /// Accepted identities and their shared keys. A connection authenticates
    /// as exactly one of these; outcome records are scoped per identity.
    creds: HashMap<String, String>,
    artifact_store: Arc<agent9_event::ArtifactStore>,
    identities: Mutex<HashMap<String, IdentityState>>,
}

impl ServerState {
    /// Reserves an idempotency key for `identity`. Returns whether the caller
    /// may run the provider.
    fn reserve_key(
        &self,
        identity: &str,
        key: &str,
        digest: &str,
    ) -> Result<KeyReservation, String> {
        let mut identities = self.identities.lock().expect("identities poisoned");
        let state = identities
            .entry(identity.to_string())
            .or_insert_with(|| IdentityState {
                outcomes: HashMap::new(),
                keys: HashMap::new(),
            });
        // Evict stale reservations whose call never completed.
        let now = Instant::now();
        state.keys.retain(|_, st| match st {
            KeyState::Reserved(at) => now.duration_since(*at) < KEY_RESERVATION_TTL,
            KeyState::Committed => true,
        });
        match state.keys.get(key) {
            Some(KeyState::Committed) => {
                // The key is spent. Reuse with a different request is a key
                // replay and must be refused, not silently re-run or answered.
                match state.outcomes.get(key) {
                    Some(record) if record.request_digest == digest => {
                        Err("idempotency key already used".into())
                    }
                    _ => Err("idempotency key replayed with a different request".into()),
                }
            }
            Some(KeyState::Reserved(_)) => Err("idempotency key already in flight".into()),
            None => {
                state.keys.insert(key.to_string(), KeyState::Reserved(now));
                Ok(KeyReservation {
                    digest: digest.to_string(),
                })
            }
        }
    }

    /// Records the terminal outcome of a keyed call.
    fn commit_key(&self, identity: &str, key: &str, record: OutcomeRecord, cap: usize) {
        let mut identities = self.identities.lock().expect("identities poisoned");
        if let Some(state) = identities.get_mut(identity) {
            state.keys.insert(key.to_string(), KeyState::Committed);
            state.outcomes.insert(key.to_string(), record);
            // Bound memory: drop committed records until the map fits the
            // cap. HashMap order is not insertion order, so the dropped keys
            // are arbitrary; the key just committed is never dropped (it must
            // stay reconcilable), and an evicted older key becomes unknown
            // (refused as a fresh key), never answered with a wrong outcome.
            let excess = state.outcomes.len().saturating_sub(cap);
            if excess > 0 {
                let doomed = state
                    .outcomes
                    .keys()
                    .filter(|k| k.as_str() != key)
                    .take(excess)
                    .cloned()
                    .collect::<Vec<_>>();
                for old in doomed {
                    state.outcomes.remove(&old);
                    state.keys.remove(&old);
                }
            }
        }
    }

    fn read_outcome(&self, identity: &str, key: &str) -> Option<OutcomeRecord> {
        let identities = self.identities.lock().expect("identities poisoned");
        identities.get(identity)?.outcomes.get(key).cloned()
    }
}

/// Proof of holding the key over a two-sided transcript: the client proves
/// (protocol version, identity, client_nonce) keyed by the server key; the
/// server proves (protocol version, identity, client_nonce, server_nonce)
/// keyed by the same key. The version binds the proof to the protocol the
/// peers actually negotiated, so a captured proof cannot be replayed against
/// a different version's handshake.
fn client_proof(identity: &str, key: &str, client_nonce: &[u8; 32]) -> String {
    let mut t = Vec::with_capacity(4 + 64 + 32);
    t.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    t.extend_from_slice(identity.as_bytes());
    t.extend_from_slice(client_nonce);
    keyed_hash(key, &t)
}

fn server_proof(
    identity: &str,
    key: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> String {
    let mut t = Vec::with_capacity(4 + 64 + 32 + 32);
    t.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    t.extend_from_slice(identity.as_bytes());
    t.extend_from_slice(client_nonce);
    t.extend_from_slice(server_nonce);
    keyed_hash(key, &t)
}

/// BLAKE3 keyed hash over an arbitrary-length transcript with a key of any
/// length; `blake3::keyed_hash` only accepts a 32-byte key, so shorter keys
/// are extended deterministically first.
fn keyed_hash(key: &str, data: &[u8]) -> String {
    let mut key_bytes = [0u8; 32];
    key_bytes[..key.len().min(32)].copy_from_slice(&key.as_bytes()[..key.len().min(32)]);
    blake3::keyed_hash(&key_bytes, data).to_hex().to_string()
}

/// Hosts one in-process provider behind the wire. Per connection it serves
/// `describe`, `invoke`, `cancel`, and `reconcile`, all gated by a credential
/// handshake. Outcomes of idempotency-keyed calls are recorded per identity
/// so a client whose connection broke mid-call can reconcile instead of
/// guessing, and so one identity can never read or overwrite another's.
pub struct RemoteServer {
    state: Arc<ServerState>,
    /// Test knob: after committing a keyed call, drop the connection
    /// without sending the result (simulates a crash-after-commit).
    kill_after_commit: bool,
    /// Test knob: committed-outcome cap per identity. Production code never
    /// lowers this; witnesses set it small to observe eviction quickly.
    #[cfg(feature = "test-util")]
    outcome_cap: usize,
}

struct KeyReservation {
    digest: String,
}

/// Releases one in-flight connection slot when dropped, so every task exit
/// path (normal, cancelled, crash-after-commit) frees the cap.
struct InflightGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl RemoteServer {
    /// Server requiring callers to present `creds` at the hello step.
    /// There is deliberately no default-credentials constructor: a server
    /// must be given real credentials, never a shipped placeholder.
    pub fn new(provider: Arc<dyn Capability>, creds: RemoteCredentials) -> Self {
        RemoteServer::with_credentials(provider, creds)
    }

    /// Server requiring callers to present `creds` at the hello step.
    pub fn with_credentials(provider: Arc<dyn Capability>, creds: RemoteCredentials) -> Self {
        let mut map = HashMap::new();
        map.insert(creds.identity.to_string(), creds.key.to_string());
        RemoteServer::with_credentials_map(provider, map)
    }

    /// Server accepting any of `creds` (identity -> key). Outcome records are
    /// scoped per identity, so one identity cannot read or overwrite another's.
    pub fn with_credentials_map(
        provider: Arc<dyn Capability>,
        creds: HashMap<String, String>,
    ) -> Self {
        RemoteServer {
            state: Arc::new(ServerState {
                provider,
                creds,
                artifact_store: agent9_event::ArtifactStore::new(),
                identities: Mutex::new(HashMap::new()),
            }),
            kill_after_commit: false,
            #[cfg(feature = "test-util")]
            outcome_cap: MAX_COMMITTED_OUTCOMES_PER_IDENTITY,
        }
    }

    #[doc(hidden)]
    pub fn with_kill_after_commit(mut self, yes: bool) -> Self {
        self.kill_after_commit = yes;
        self
    }

    /// Test seam (test-util only): lower the per-identity committed-outcome
    /// cap so eviction can be witnessed without 1000+ live calls.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn with_outcome_cap(mut self, cap: usize) -> Self {
        self.outcome_cap = cap;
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
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(tokio::sync::Mutex::new(writer));

        // Handshake first: nothing is served before authentication. Unauthenticated
        // frames are answered with a protocol error and the connection stays open,
        // so a peer cannot use close-on-first-error as an oracle and every op is
        // individually refused.
        let identity = loop {
            let msg = match read_frame(&mut reader).await {
                Ok(msg) => msg,
                Err(e) => {
                    // Oversized or malformed length: refuse before allocating,
                    // answer once, then close. The peer never gets the body
                    // read or a 4 GiB allocation.
                    let _ = write_frame(
                        &mut *writer.lock().await,
                        &serde_json::json!({"op": "err", "message": e.to_string()}),
                    )
                    .await;
                    return Ok(());
                }
            };
            match serde_json::from_value::<ClientOp>(msg) {
                Ok(ClientOp::Hello {
                    version,
                    identity,
                    client_nonce,
                    client_proof: client_proof_value,
                }) => {
                    if version != PROTOCOL_VERSION {
                        let _ = write_frame(
                            &mut *writer.lock().await,
                            &serde_json::json!({
                                "op": "err",
                                "message": format!("protocol version {version} not supported"),
                            }),
                        )
                        .await;
                        continue;
                    }
                    let Some(key) = self.state.creds.get(&identity).cloned() else {
                        let _ = write_frame(
                            &mut *writer.lock().await,
                            &serde_json::json!({"op": "err", "message": "authentication failed"}),
                        )
                        .await;
                        continue;
                    };
                    let Some(client_nonce_bytes) = nonce_bytes(&client_nonce) else {
                        let _ = write_frame(
                            &mut *writer.lock().await,
                            &serde_json::json!({"op": "err", "message": "bad client nonce"}),
                        )
                        .await;
                        continue;
                    };
                    // Client proves the key over (identity, client_nonce); the
                    // server nonce it has not sent yet cannot be part of it.
                    if client_proof_value != client_proof(&identity, &key, &client_nonce_bytes) {
                        let _ = write_frame(
                            &mut *writer.lock().await,
                            &serde_json::json!({"op": "err", "message": "authentication failed"}),
                        )
                        .await;
                        continue;
                    }
                    let server_nonce = random_nonce();
                    let server_proof_value =
                        server_proof(&identity, &key, &client_nonce_bytes, &server_nonce);
                    write_frame(
                        &mut *writer.lock().await,
                        &serde_json::to_value(ServerMsg::HelloOk {
                            server_nonce: to_hex(&server_nonce),
                            server_proof: server_proof_value,
                        })
                        .expect("serializes"),
                    )
                    .await?;
                    break identity;
                }
                Ok(_) => {
                    let _ = write_frame(
                        &mut *writer.lock().await,
                        &serde_json::json!({
                            "op": "err",
                            "message": "authentication required",
                        }),
                    )
                    .await;
                }
                Err(e) => {
                    let _ = write_frame(
                        &mut *writer.lock().await,
                        &serde_json::json!({"op": "err", "message": e.to_string()}),
                    )
                    .await;
                }
            }
        };

        // Invocations owned by this connection: cancelled when the client
        // sends `cancel` or the connection drops. No detached tasks.
        let active: Arc<Mutex<HashMap<u64, CancellationToken>>> =
            Arc::new(Mutex::new(HashMap::new()));
        // Shared with the invocation tasks so the cap reflects live work:
        // every task decrements on exit, including the crash-after-commit
        // path, or the connection locks out permanently.
        let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        loop {
            let Ok(msg) = read_frame(&mut reader).await else {
                // Disconnect: cancel everything still in flight.
                let tokens: Vec<CancellationToken> = {
                    let mut active = active.lock().expect("active poisoned");
                    active.drain().map(|(_, t)| t).collect()
                };
                for token in tokens {
                    token.cancel();
                }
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
            // Only the hello op may arrive before authentication; after it,
            // any second hello is a protocol error.
            match op {
                ClientOp::Hello { .. } => {
                    let _ = write_frame(
                        &mut *writer.lock().await,
                        &serde_json::json!({"op": "err", "message": "already authenticated"}),
                    )
                    .await;
                    return Ok(());
                }
                ClientOp::Describe => {
                    let w = wire_descriptor(&self.state.provider.descriptor());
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
                    request_digest,
                } => {
                    if inflight.load(std::sync::atomic::Ordering::SeqCst)
                        >= MAX_INFLIGHT_PER_CONNECTION
                    {
                        let _ = write_frame(
                            &mut *writer.lock().await,
                            &serde_json::json!({
                                "op": "err",
                                "message": "too many in-flight invocations",
                            }),
                        )
                        .await;
                        continue;
                    }
                    // Reserve the key before execution so a concurrent or
                    // replayed request can never run the provider twice.
                    let reservation = match &idempotency_key {
                        Some(key) => {
                            match self.state.reserve_key(&identity, key, &request_digest) {
                                Ok(r) => Some(r),
                                Err(msg) => {
                                    let _ = write_frame(
                                        &mut *writer.lock().await,
                                        &serde_json::json!({"op": "err", "message": msg}),
                                    )
                                    .await;
                                    continue;
                                }
                            }
                        }
                        None => None,
                    };
                    let reserved_digest = reservation.map(|r| r.digest);
                    inflight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let cancel = CancellationToken::new();
                    active
                        .lock()
                        .expect("active poisoned")
                        .insert(invocation, cancel.clone());
                    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel();
                    let cx = CallContext {
                        task_id: agent9_types::TaskId::new(0),
                        invocation_id: InvocationId::new(invocation),
                        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(300),
                        cancellation: cancel.clone(),
                        artifacts: agent9_capability::ScopedArtifactWriter::new(
                            self.state.artifact_store.clone(),
                            InvocationId::new(invocation),
                        ),
                        progress: progress_tx,
                    };
                    let provider = self.state.provider.clone();
                    let state = self.state.clone();
                    let identity_owned = identity.clone();
                    let key_owned = idempotency_key;
                    let kill_after_commit = self.kill_after_commit;
                    #[cfg(feature = "test-util")]
                    let outcome_cap = self.outcome_cap;
                    #[cfg(not(feature = "test-util"))]
                    let outcome_cap = MAX_COMMITTED_OUTCOMES_PER_IDENTITY;
                    let kill_fd = kill_fd.try_clone().ok();
                    let writer_for_task = writer.clone();
                    let active_for_task = active.clone();
                    let inflight_for_task = inflight.clone();
                    tokio::spawn(async move {
                        // Release the connection slot exactly once, no matter
                        // which exit path this task takes (including the
                        // crash-after-commit shutdown below).
                        let _inflight_guard = InflightGuard(inflight_for_task);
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
                        active_for_task
                            .lock()
                            .expect("active poisoned")
                            .remove(&invocation);
                        let (committed, value, cost_micros, artifacts, error) = match &outcome {
                            Ok(o) => {
                                let artifacts: Vec<WireArtifact> = o
                                    .artifacts
                                    .iter()
                                    .filter_map(|id| {
                                        let bytes = state.artifact_store.get(*id)?;
                                        Some(WireArtifact {
                                            id: id.get(),
                                            digest: blake3_hex(&bytes),
                                            bytes,
                                        })
                                    })
                                    .collect();
                                (true, Some(o.value.clone()), o.cost.micros, artifacts, None)
                            }
                            Err(CallError::Unknown(_)) => (false, None, 0, vec![], None),
                            Err(e) => (false, None, 0, vec![], Some(WireError::from(e))),
                        };
                        // Record for reconciliation when keyed. The outcome
                        // is committed before the terminal frame drains.
                        if let Some(key) = &key_owned {
                            state.commit_key(
                                &identity_owned,
                                key,
                                OutcomeRecord {
                                    request_digest: reserved_digest.unwrap_or_default(),
                                    committed,
                                    value: value.clone(),
                                    cost_micros,
                                    artifacts: artifacts.clone(),
                                },
                                outcome_cap,
                            );
                        }
                        let msg = match (&outcome, kill_after_commit && key_owned.is_some()) {
                            // Crash-after-commit: the outcome is recorded
                            // for reconciliation, but the connection dies
                            // before any result reaches the client.
                            (_, true) => ServerMsg::Outcome {
                                key: String::new(),
                                committed: false,
                                value: None,
                                cost_micros: 0,
                                artifacts: vec![],
                            },
                            (Ok(o), false) => ServerMsg::Result {
                                invocation,
                                ok: true,
                                value: Some(o.value.clone()),
                                error: None,
                                cost_micros: o.cost.micros,
                                artifacts: artifacts.clone(),
                            },
                            (Err(_), false) => ServerMsg::Result {
                                invocation,
                                ok: false,
                                value: None,
                                error,
                                cost_micros: 0,
                                artifacts: vec![],
                            },
                        };
                        if kill_after_commit && key_owned.is_some() {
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
                    if let Some(token) = active
                        .lock()
                        .expect("active poisoned")
                        .get(&invocation)
                        .cloned()
                    {
                        token.cancel();
                    }
                }
                ClientOp::Reconcile { key } => {
                    let rec = self.state.read_outcome(&identity, &key);
                    let msg = match rec {
                        Some(r) => ServerMsg::Outcome {
                            key,
                            committed: r.committed,
                            value: r.value,
                            cost_micros: r.cost_micros,
                            artifacts: r.artifacts,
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
    creds: RemoteCredentials,
    descriptor: Arc<Descriptor>,
}

impl RemoteCapability {
    /// Connect, authenticate, fetch the descriptor, and wrap it as a
    /// `Capability`.
    pub async fn connect(
        addr: std::net::SocketAddr,
        creds: &RemoteCredentials,
    ) -> Result<Arc<dyn Capability>, RemoteError> {
        let mut stream = TcpStream::connect(addr).await?;
        handshake(&mut stream, creds).await?;
        write_frame(&mut stream, &serde_json::json!({"op": "describe"})).await?;
        let msg = read_frame(&mut stream).await?;
        let descriptor = match serde_json::from_value::<ServerMsg>(msg)? {
            ServerMsg::Descriptor { descriptor } => descriptor,
            ServerMsg::Err { message } => return Err(RemoteError::Server(message)),
            _ => return Err(RemoteError::Protocol("expected descriptor".into())),
        };
        Ok(Arc::new(RemoteCapability {
            addr,
            creds: creds.clone(),
            descriptor: Arc::new(descriptor_from_wire(&descriptor)?),
        }))
    }
}

/// Connect and authenticate a fresh connection. Returns the stream.
async fn handshake(stream: &mut TcpStream, creds: &RemoteCredentials) -> Result<(), RemoteError> {
    let mut client_nonce = [0u8; 32];
    use rand::Rng;
    rand::rng().fill_bytes(&mut client_nonce);
    let proof = client_proof(creds.identity, creds.key, &client_nonce);
    write_frame(
        stream,
        &serde_json::to_value(ClientOp::Hello {
            version: PROTOCOL_VERSION,
            identity: creds.identity.to_string(),
            client_nonce: to_hex(&client_nonce),
            client_proof: proof,
        })
        .map_err(|e| RemoteError::Protocol(e.to_string()))?,
    )
    .await?;
    let msg = read_frame(stream).await?;
    match serde_json::from_value::<ServerMsg>(msg)? {
        ServerMsg::HelloOk {
            server_nonce,
            server_proof: server_proof_value,
        } => {
            // Two-sided authentication: the server must prove the shared
            // key over (identity, client_nonce, server_nonce). Without this
            // check the handshake is one-way and any on-path peer could
            // impersonate the provider.
            let Some(server_nonce_bytes) = nonce_bytes(&server_nonce) else {
                return Err(RemoteError::Auth("bad server nonce".into()));
            };
            let expected = server_proof(
                creds.identity,
                creds.key,
                &client_nonce,
                &server_nonce_bytes,
            );
            if server_proof_value != expected {
                return Err(RemoteError::Auth("server proof mismatch".into()));
            }
            Ok(())
        }
        ServerMsg::Err { message } => Err(RemoteError::Auth(message)),
        _ => Err(RemoteError::Protocol("expected hello_ok".into())),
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
        let request_digest =
            blake3_hex(&serde_json::to_vec(&args).map_err(|e| CallError::Provider(e.to_string()))?);
        let mut stream = TcpStream::connect(self.addr)
            .await
            .map_err(|e| CallError::Unknown(format!("connect failed: {e}")))?;
        handshake(&mut stream, &self.creds)
            .await
            .map_err(|e| CallError::Unknown(format!("handshake failed: {e}")))?;
        let (mut reader, mut writer) = stream.into_split();
        let op = serde_json::to_value(ClientOp::Invoke {
            invocation: cx.invocation_id.get(),
            args,
            idempotency_key: idem,
            request_digest,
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
                                Ok(ServerMsg::Result { ok: true, value, cost_micros, artifacts, .. }) => {
                                    let mut out_artifacts = Vec::with_capacity(artifacts.len());
                                    for wire in artifacts {
                                        if blake3_hex(&wire.bytes) != wire.digest {
                                            return Err(CallError::Unknown(format!(
                                                "artifact digest mismatch for artifact {}",
                                                wire.id
                                            )));
                                        }
                                        // Reconstitute through the caller's
                                        // scoped writer; content addressing
                                        // keeps the local id authoritative.
                                        let id = cx.artifacts.put(wire.bytes)?;
                                        out_artifacts.push(id);
                                    }
                                    return Ok(Output {
                                        value: value.unwrap_or(Value::Null),
                                        artifacts: out_artifacts,
                                        cost: Money { micros: cost_micros },
                                    });
                                }
                                Ok(ServerMsg::Result { ok: false, error, .. }) => {
                                    let Some(wire) = error else {
                                        return Err(CallError::Unknown("provider error without detail".into()));
                                    };
                                    return Err(call_error_from_wire(&wire));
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
/// path for `CallError::Unknown` outcomes (DESIGN.md section 6). Records are
/// scoped to the authenticated identity, so this client must present the same
/// credentials the call was made with.
pub async fn reconcile(
    addr: std::net::SocketAddr,
    creds: &RemoteCredentials,
    key: &str,
) -> Result<Option<Value>, RemoteError> {
    let mut stream = TcpStream::connect(addr).await?;
    handshake(&mut stream, creds).await?;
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
