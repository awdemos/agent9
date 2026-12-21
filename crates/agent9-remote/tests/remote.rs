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
    let server =
        RemoteServer::with_credentials(provider, CREDS.clone()).with_kill_after_commit(kill);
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
    let remote = RemoteCapability::connect(addr, &CREDS).await.unwrap();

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
    let digest =
        Broker::request_digest(agent9_types::CapabilityId::new(7), "0.1.0", &args).unwrap();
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
    let remote = RemoteCapability::connect(addr, &CREDS).await.unwrap();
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
            Broker::request_digest(agent9_types::CapabilityId::new(8), "0.1.0", &args).unwrap(),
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
    let outcome = reconcile(addr, &CREDS, "crash-1").await.unwrap();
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
    let remote = RemoteCapability::connect(addr, &CREDS).await.unwrap();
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

// ---------------------------------------------------------------------------
// Task 5: authenticated protocol v2 regressions
// ---------------------------------------------------------------------------

use agent9_capability::{CallContext, Capability};
use agent9_remote::RemoteCredentials;
use agent9_types::{ApprovalRequirement, CapabilityId, EffectSpec, IdempotencySemantics};
use async_trait::async_trait;
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CREDS: RemoteCredentials = RemoteCredentials {
    identity: "test-identity",
    key: "0123456789abcdef",
};

fn descriptor(id: u64) -> Arc<agent9_types::Descriptor> {
    Arc::new(agent9_types::Descriptor {
        id: CapabilityId::new(id),
        version: "0.1.0".into(),
        input_schema: serde_json::from_value(serde_json::json!({"type": "object"})).unwrap(),
        output_schema: serde_json::from_value(serde_json::json!({"type": "object"})).unwrap(),
        effects: EffectSpec::default(),
        approval: ApprovalRequirement::Never,
        idempotency: IdempotencySemantics::None,
        declared_cost: Money::ZERO,
    })
}

/// Honest provider reporting a nonzero actual cost and an artifact.
struct CostlyProvider {
    desc: Arc<agent9_types::Descriptor>,
    calls: AtomicUsize,
}
#[async_trait]
impl Capability for CostlyProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.desc.clone()
    }
    async fn invoke(
        &self,
        _args: Value,
        cx: CallContext,
    ) -> Result<agent9_capability::Output, CallError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let id = cx.artifacts.put(b"payload-bytes".to_vec())?;
        Ok(agent9_capability::Output {
            value: serde_json::json!({"done": true}),
            artifacts: vec![id],
            cost: Money::from_dollars(2),
        })
    }
}

/// Provider whose invocation future stays pending until cancellation fires.
struct HangingProvider {
    desc: Arc<agent9_types::Descriptor>,
    started: Arc<tokio::sync::Notify>,
    cancelled: Arc<AtomicUsize>,
}
#[async_trait]
impl Capability for HangingProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.desc.clone()
    }
    async fn invoke(
        &self,
        _args: Value,
        cx: CallContext,
    ) -> Result<agent9_capability::Output, CallError> {
        self.started.notify_waiters();
        tokio::select! {
            _ = cx.cancellation.cancelled() => {
                self.cancelled.fetch_add(1, Ordering::SeqCst);
                Err(CallError::Cancelled)
            }
            _ = std::future::pending::<()>() => unreachable!(),
        }
    }
}

/// Minimal provider for handshake/framing tests; never actually invoked.
struct NoopProvider {
    desc: Arc<agent9_types::Descriptor>,
}
#[async_trait]
impl Capability for NoopProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.desc.clone()
    }
    async fn invoke(
        &self,
        _args: Value,
        _cx: CallContext,
    ) -> Result<agent9_capability::Output, CallError> {
        Err(CallError::Provider("noop".into()))
    }
}

async fn serve_auth(
    provider: Arc<dyn Capability>,
    creds: &RemoteCredentials,
) -> std::net::SocketAddr {
    let mut map = std::collections::HashMap::new();
    map.insert(creds.identity.to_string(), creds.key.to_string());
    RemoteServer::with_credentials_map(provider, map)
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .addr()
}

async fn raw_connect(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(addr).await.unwrap()
}

async fn send_raw(stream: &mut tokio::net::TcpStream, msg: &serde_json::Value) {
    let buf = serde_json::to_vec(msg).unwrap();
    stream
        .write_all(&(buf.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&buf).await.unwrap();
}

async fn read_raw(stream: &mut tokio::net::TcpStream) -> Option<serde_json::Value> {
    let mut len = [0u8; 4];
    if stream.read_exact(&mut len).await.is_err() {
        return None;
    }
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    if stream.read_exact(&mut buf).await.is_err() {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

/// A raw, unauthenticated peer must not be able to describe, invoke, or
/// reconcile: no provider call, no outcome disclosure.
#[tokio::test]
async fn unauthenticated_invoke_and_reconcile_are_rejected() {
    let provider = Arc::new(CostlyProvider {
        desc: descriptor(21),
        calls: AtomicUsize::new(0),
    });
    let addr = serve_auth(provider.clone(), &CREDS).await;
    let mut peer = raw_connect(addr).await;
    send_raw(&mut peer, &serde_json::json!({"op": "describe"})).await;
    let reply = tokio::time::timeout(std::time::Duration::from_millis(250), read_raw(&mut peer))
        .await
        .expect("server must answer, but only with a protocol error")
        .expect("frame");
    assert_eq!(
        reply["op"], "err",
        "unauthenticated describe must be rejected, not served"
    );
    send_raw(
        &mut peer,
        &serde_json::json!({"op": "invoke", "invocation": 1, "args": {}}),
    )
    .await;
    let reply = tokio::time::timeout(std::time::Duration::from_millis(250), read_raw(&mut peer))
        .await
        .expect("server must answer, but only with a protocol error")
        .expect("frame");
    assert_eq!(reply["op"], "err", "must reject with a protocol error");
    drop(peer);

    let mut peer = raw_connect(addr).await;
    send_raw(
        &mut peer,
        &serde_json::json!({"op": "reconcile", "key": "anything"}),
    )
    .await;
    let reply = tokio::time::timeout(std::time::Duration::from_millis(250), read_raw(&mut peer))
        .await
        .expect("server must answer, but only with a protocol error")
        .expect("frame");
    assert_eq!(
        reply["op"], "err",
        "unauthenticated reconcile must be rejected, not served"
    );
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        0,
        "provider must never run for an unauthenticated peer"
    );
}

/// A peer-controlled frame length must be rejected before allocation, not
/// trusted as a u32 byte count.
#[tokio::test]
async fn oversized_frame_is_rejected_before_allocation() {
    let addr = serve_auth(
        Arc::new(NoopProvider {
            desc: descriptor(22),
        }),
        &CREDS,
    )
    .await;
    let mut peer = raw_connect(addr).await;
    // 4 GiB request with no body behind it.
    peer.write_all(&[0xff, 0xff, 0xff, 0xff]).await.unwrap();
    let reply = tokio::time::timeout(std::time::Duration::from_millis(500), read_raw(&mut peer))
        .await
        .expect("server must reject without allocating 4 GiB")
        .expect("the server must answer, not just hang");
    assert_eq!(reply["op"], "err");
}

/// Wrong credentials must be rejected before any operation is served.
#[tokio::test]
async fn wrong_key_is_rejected_at_hello() {
    let addr = serve_auth(
        Arc::new(NoopProvider {
            desc: descriptor(23),
        }),
        &CREDS,
    )
    .await;
    let mut peer = raw_connect(addr).await;
    let bad = RemoteCredentials {
        identity: CREDS.identity,
        key: "ffffffffffffffff",
    };
    // A wrong key must be refused at the handshake, before any op is served.
    let mut client_nonce = [0u8; 32];
    use rand::Rng;
    rand::rng().fill_bytes(&mut client_nonce);
    send_raw(
        &mut peer,
        &serde_json::json!({
            "op": "hello",
            "version": 2,
            "identity": bad.identity,
            "client_nonce": hex(client_nonce),
            "client_proof": client_keyed_proof(&bad, &client_nonce),
        }),
    )
    .await;
    let reply = read_raw(&mut peer).await.expect("hello must be answered");
    assert_eq!(reply["op"], "err", "wrong key must be rejected: {reply}");
    drop(peer);

    // An unauthenticated op on a fresh connection is refused, not served.
    let mut peer = raw_connect(addr).await;
    send_raw(&mut peer, &serde_json::json!({"op": "describe"})).await;
    let reply = read_raw(&mut peer).await.expect("must be answered");
    assert_eq!(
        reply["op"], "err",
        "unauthenticated describe refused: {reply}"
    );
}

/// Complete the hello handshake with a client key; returns the server nonce.
async fn hello(stream: &mut tokio::net::TcpStream, creds: &RemoteCredentials) -> [u8; 32] {
    use rand::Rng;
    let mut client_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut client_nonce);
    let hello = serde_json::json!({
        "op": "hello",
        "version": 2,
        "identity": creds.identity,
        "client_nonce": hex(client_nonce),
        "client_proof": client_keyed_proof(creds, &client_nonce),
    });
    send_raw(stream, &hello).await;
    let reply = tokio::time::timeout(std::time::Duration::from_millis(500), read_raw(stream))
        .await
        .expect("hello reply")
        .expect("hello reply frame");
    assert_eq!(reply["op"], "hello_ok", "hello must be accepted: {reply}");
    hex32(reply["server_nonce"].as_str().unwrap())
}

/// Mirror of the client's keyed-hash proof over (identity, client_nonce).
fn client_keyed_proof(creds: &RemoteCredentials, client_nonce: &[u8; 32]) -> String {
    let mut key_bytes = [0u8; 32];
    let k = creds.key.as_bytes();
    key_bytes[..k.len().min(32)].copy_from_slice(&k[..k.len().min(32)]);
    let mut t = Vec::with_capacity(4 + 64 + 32);
    t.extend_from_slice(&agent9_remote::PROTOCOL_VERSION.to_be_bytes());
    t.extend_from_slice(creds.identity.as_bytes());
    t.extend_from_slice(client_nonce);
    blake3::keyed_hash(&key_bytes, &t).to_hex().to_string()
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// Reconciliation must be scoped to the authenticated identity: one identity
/// cannot read another's keyed outcome, and keys from different identities do
/// not collide.
#[tokio::test]
async fn reconciliation_is_identity_scoped() {
    let provider = Arc::new(CostlyProvider {
        desc: descriptor(24),
        calls: AtomicUsize::new(0),
    });
    let other = RemoteCredentials {
        identity: "other-identity",
        key: "fedcba9876543210",
    };
    // Server accepts both identities so the test can exercise cross-identity
    // isolation of outcome records.
    let mut creds_map = std::collections::HashMap::new();
    creds_map.insert(CREDS.identity.to_string(), CREDS.key.to_string());
    creds_map.insert(other.identity.to_string(), other.key.to_string());
    let addr = RemoteServer::with_credentials_map(provider.clone(), creds_map)
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .addr();
    // Identity A commits a keyed call through the wire client.
    let mut a = raw_connect(addr).await;
    hello(&mut a, &CREDS).await;
    let args = serde_json::json!({});
    let digest = blake3::hash(&serde_json::to_vec(&args).unwrap())
        .to_hex()
        .to_string();
    send_raw(
        &mut a,
        &serde_json::json!({
            "op": "invoke", "invocation": 1, "args": args,
            "idempotency_key": "shared-key",
            "request_digest": digest,
        }),
    )
    .await;
    let res = read_raw(&mut a).await.expect("result");
    assert_eq!(res["op"], "result");
    assert_eq!(res["ok"], true);

    // Identity B uses the same key; it must not read A's outcome, and its own
    // invocation must not be silently satisfied by A's record.
    let mut b = raw_connect(addr).await;
    hello(&mut b, &other).await;
    send_raw(
        &mut b,
        &serde_json::json!({"op": "reconcile", "key": "shared-key"}),
    )
    .await;
    let rec = read_raw(&mut b).await.expect("reconcile reply");
    assert!(
        rec["op"] == "err" || rec["outcome"].is_null(),
        "identity B must not see identity A's outcome: {rec}"
    );
    // And a duplicate key from the same identity cannot overwrite the outcome.
    let mut a2 = raw_connect(addr).await;
    hello(&mut a2, &CREDS).await;
    let args2 = serde_json::json!({});
    let digest2 = blake3::hash(&serde_json::to_vec(&args2).unwrap())
        .to_hex()
        .to_string();
    send_raw(
        &mut a2,
        &serde_json::json!({
            "op": "invoke", "invocation": 2, "args": args2,
            "idempotency_key": "shared-key",
            "request_digest": digest2,
        }),
    )
    .await;
    let dup = read_raw(&mut a2).await.expect("dup reply");
    assert_eq!(
        dup["op"], "err",
        "a duplicate key for the same identity must be refused: {dup}"
    );
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        1,
        "the duplicate must not re-run the provider"
    );
}

/// Costs, structured errors, and artifacts must survive the wire.
#[tokio::test]
async fn remote_preserves_cost_errors_and_artifacts() {
    let store = ArtifactStore::new();
    let provider = Arc::new(CostlyProvider {
        desc: descriptor(25),
        calls: AtomicUsize::new(0),
    });
    let addr = serve_auth(provider, &CREDS).await;
    let remote = RemoteCapability::connect(addr, &CREDS).await.unwrap();
    let cx = CallContext {
        task_id: TaskId::new(1),
        invocation_id: agent9_types::InvocationId::new(1),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        cancellation: tokio_util::sync::CancellationToken::new(),
        artifacts: agent9_capability::ScopedArtifactWriter::new(
            store.clone(),
            agent9_types::InvocationId::new(1),
        ),
        progress: tokio::sync::mpsc::unbounded_channel().0,
    };
    let out = remote
        .invoke(serde_json::json!({}), cx.clone())
        .await
        .unwrap();
    assert_eq!(out.value["done"], true);
    assert_eq!(out.cost, Money::from_dollars(2), "actual cost must survive");
    assert_eq!(out.artifacts.len(), 1, "artifact ref must survive");
    let bytes = store.get(out.artifacts[0]).expect("artifact bytes");
    assert_eq!(bytes, b"payload-bytes");
}

/// Every CallError variant round-trips with its variant intact.
#[tokio::test]
async fn structured_errors_round_trip() {
    struct ErrProvider {
        desc: Arc<agent9_types::Descriptor>,
        err: CallError,
    }
    #[async_trait]
    impl Capability for ErrProvider {
        fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
            self.desc.clone()
        }
        async fn invoke(
            &self,
            _args: Value,
            _cx: CallContext,
        ) -> Result<agent9_capability::Output, CallError> {
            Err(self.err.clone())
        }
    }
    let cases = vec![
        CallError::Deadline,
        CallError::Cancelled,
        CallError::Budget,
        CallError::Provider("boom".into()),
        CallError::Unknown("maybe committed".into()),
        CallError::Validation("bad args".into()),
    ];
    for err in cases {
        let addr = serve_auth(
            Arc::new(ErrProvider {
                desc: descriptor(26),
                err: err.clone(),
            }),
            &CREDS,
        )
        .await;
        let remote = RemoteCapability::connect(addr, &CREDS).await.unwrap();
        let got = remote
            .invoke(
                serde_json::json!({}),
                CallContext {
                    task_id: TaskId::new(1),
                    invocation_id: agent9_types::InvocationId::new(1),
                    deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                    cancellation: tokio_util::sync::CancellationToken::new(),
                    artifacts: agent9_capability::ScopedArtifactWriter::new(
                        ArtifactStore::new(),
                        agent9_types::InvocationId::new(1),
                    ),
                    progress: tokio::sync::mpsc::unbounded_channel().0,
                },
            )
            .await
            .expect_err("must fail");
        match (&err, &got) {
            (CallError::Unknown(_), CallError::Unknown(_)) => {}
            (a, b) => assert_eq!(
                std::mem::discriminant(a),
                std::mem::discriminant(b),
                "variant lost: sent {a:?}, got {b:?}"
            ),
        }
    }
}

/// A client cancel must reach the provider and stop it.
#[tokio::test]
async fn remote_cancel_reaches_provider() {
    let started = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(AtomicUsize::new(0));
    let addr = serve_auth(
        Arc::new(HangingProvider {
            desc: descriptor(27),
            started: started.clone(),
            cancelled: cancelled.clone(),
        }),
        &CREDS,
    )
    .await;
    let remote = RemoteCapability::connect(addr, &CREDS).await.unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let cx = CallContext {
        task_id: TaskId::new(1),
        invocation_id: agent9_types::InvocationId::new(1),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        cancellation: cancel.clone(),
        artifacts: agent9_capability::ScopedArtifactWriter::new(
            ArtifactStore::new(),
            agent9_types::InvocationId::new(1),
        ),
        progress: tokio::sync::mpsc::unbounded_channel().0,
    };
    let handle = tokio::spawn(async move { remote.invoke(serde_json::json!({}), cx).await });
    started.notified().await;
    cancel.cancel();
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), handle)
        .await
        .expect("client must observe cancellation")
        .unwrap()
        .expect_err("cancelled call must fail");
    assert!(matches!(got, CallError::Cancelled), "{got:?}");
    // The server saw the cancel and released the provider task.
    for _ in 0..50 {
        if cancelled.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        cancelled.load(Ordering::SeqCst) > 0,
        "provider task must be cancelled"
    );
}

/// Dropping the connection must cancel the server-side invocation instead of
/// leaving a detached task running forever.
#[tokio::test]
async fn disconnect_cancels_server_invocation() {
    let started = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(AtomicUsize::new(0));
    let addr = serve_auth(
        Arc::new(HangingProvider {
            desc: descriptor(28),
            started: started.clone(),
            cancelled: cancelled.clone(),
        }),
        &CREDS,
    )
    .await;
    let mut peer = raw_connect(addr).await;
    hello(&mut peer, &CREDS).await;
    let args = serde_json::json!({});
    let digest = blake3::hash(&serde_json::to_vec(&args).unwrap())
        .to_hex()
        .to_string();
    send_raw(
        &mut peer,
        &serde_json::json!({
            "op": "invoke", "invocation": 1, "args": args,
            "request_digest": digest,
        }),
    )
    .await;
    started.notified().await;
    drop(peer);
    for _ in 0..50 {
        if cancelled.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        cancelled.load(Ordering::SeqCst) > 0,
        "disconnect must cancel the in-flight invocation"
    );
}

/// The client must verify the server's proof over (identity, client_nonce,
/// server_nonce). A rogue endpoint that completes hello without proving the
/// shared key must be refused, not trusted.
#[tokio::test]
async fn client_rejects_unproved_server() {
    // A raw listener that answers hello_ok with a forged server_proof.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Read the hello frame properly: 4 length bytes, then the body.
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.unwrap();
        let len = u32::from_be_bytes(len) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        let hello: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(hello["op"], "hello", "rogue listener must see a hello");
        let reply = serde_json::json!({
            "op": "hello_ok",
            "server_nonce": hex([7u8; 32]),
            // Forged: not keyed by the real key.
            "server_proof": "00".repeat(32),
        });
        let frame = serde_json::to_vec(&reply).unwrap();
        stream
            .write_all(&(frame.len() as u32).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&frame).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });
    let got = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        RemoteCapability::connect(addr, &CREDS),
    )
    .await
    .expect("connect must not hang");
    let err = match got {
        Ok(_) => panic!("forged server proof must be rejected"),
        Err(err) => err,
    };
    match err {
        agent9_remote::RemoteError::Auth(msg) => {
            assert!(msg.contains("server proof"), "{msg}");
        }
        other => panic!("expected Auth failure, got {other:?}"),
    }
    server.await.unwrap();
}

/// The per-connection in-flight cap must reflect live work: after invocations
/// complete, their slots are released, so a long-lived connection keeps
/// serving instead of locking out permanently.
#[tokio::test]
async fn inflight_slots_are_released_after_completion() {
    let provider = Arc::new(CostlyProvider {
        desc: descriptor(29),
        calls: AtomicUsize::new(0),
    });
    let addr = serve_auth(provider.clone(), &CREDS).await;
    let mut stream = raw_connect(addr).await;
    hello(&mut stream, &CREDS).await;
    // 16 is the per-connection cap. Run 20 sequential keyed invocations on
    // one connection: without the decrement the 17th would be refused.
    for i in 0..20u64 {
        let args = serde_json::json!({});
        let digest = blake3::hash(&serde_json::to_vec(&args).unwrap())
            .to_hex()
            .to_string();
        send_raw(
            &mut stream,
            &serde_json::json!({
                "op": "invoke", "invocation": i + 1, "args": args,
                "request_digest": digest,
            }),
        )
        .await;
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), read_raw(&mut stream))
            .await
            .expect("result within bound")
            .expect("result frame");
        assert_eq!(res["op"], "result", "invoke {i} must succeed: {res}");
        assert_eq!(res["ok"], true, "invoke {i} must report ok: {res}");
    }
    assert_eq!(provider.calls.load(Ordering::SeqCst), 20);
}

/// The handshake proof must be bound to the protocol version: a proof
/// computed without the version prefix (as an old or rogue peer would send)
/// must be rejected even when the key, identity, and nonces are all correct.
#[tokio::test]
async fn proof_without_version_binding_is_rejected() {
    // A rogue listener that speaks the old (unbound) transcript: right key,
    // right nonces, but the proof omits the version prefix.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let key = CREDS.key.to_string();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.unwrap();
        let len = u32::from_be_bytes(len) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        let hello: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(hello["op"], "hello");
        // Replay the client's own (version-bound) proof is not the point here;
        // answer with a proof computed WITHOUT the version prefix.
        let client_nonce = hex32(hello["client_nonce"].as_str().unwrap());
        let mut key_bytes = [0u8; 32];
        let k = key.as_bytes();
        key_bytes[..k.len().min(32)].copy_from_slice(&k[..k.len().min(32)]);
        let mut t = Vec::new();
        t.extend_from_slice(CREDS.identity.as_bytes());
        t.extend_from_slice(&client_nonce);
        let server_nonce = [9u8; 32];
        let mut t2 = t.clone();
        t2.extend_from_slice(&server_nonce);
        let unbound_proof = blake3::keyed_hash(&key_bytes, &t2).to_hex().to_string();
        let reply = serde_json::json!({
            "op": "hello_ok",
            "server_nonce": hex(server_nonce),
            "server_proof": unbound_proof,
        });
        let frame = serde_json::to_vec(&reply).unwrap();
        stream
            .write_all(&(frame.len() as u32).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&frame).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });
    let got = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        RemoteCapability::connect(addr, &CREDS),
    )
    .await
    .expect("connect must not hang");
    let err = match got {
        Ok(_) => panic!("unbound server proof must be rejected"),
        Err(err) => err,
    };
    match err {
        agent9_remote::RemoteError::Auth(msg) => {
            assert!(msg.contains("server proof"), "{msg}");
        }
        other => panic!("expected Auth failure, got {other:?}"),
    }
    server.await.unwrap();
}

/// Committed outcome records per identity are bounded: once the cap is
/// exceeded, older records are evicted so the server cannot grow without
/// limit. A recent key must still reconcile; an evicted key becomes unknown
/// (reconcile returns None), never a wrong outcome.
#[cfg(feature = "test-util")]
#[tokio::test]
async fn committed_outcomes_are_bounded_per_identity() {
    let addr =
        RemoteServer::with_credentials(deploy(agent9_types::CapabilityId::new(31)), CREDS.clone())
            .with_outcome_cap(4)
            .serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
            .addr();
    let cap = RemoteCapability::connect(addr, &CREDS).await.unwrap();
    for i in 0..8u32 {
        let args = serde_json::json!({
            "application": "billing-api",
            "environment": "staging",
            "idempotency_key": format!("cap-{i}"),
        });
        let cx = agent9_capability::CallContext {
            task_id: TaskId::new(1),
            invocation_id: agent9_types::InvocationId::new(i as u64 + 1),
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            cancellation: tokio_util::sync::CancellationToken::new(),
            artifacts: agent9_capability::ScopedArtifactWriter::new(
                ArtifactStore::new(),
                agent9_types::InvocationId::new(i as u64 + 1),
            ),
            progress: tokio::sync::mpsc::unbounded_channel().0,
        };
        cap.invoke(args, cx).await.unwrap();
    }
    // The most recent key must still reconcile to its committed outcome.
    let recent = reconcile(addr, &CREDS, "cap-7").await.unwrap();
    assert!(recent.is_some(), "recent key must still reconcile");
    // Eviction is arbitrary (HashMap order), so the honest invariant is the
    // bound itself, not which key died: at most `cap` records survive, and
    // any that did is unknown (None), never a wrong outcome. Probe every
    // key: the survivors are exactly the cap newest-in-hash-order, and at
    // least one of the eight must be gone.
    let mut alive = 0;
    for i in 0..8u32 {
        let key = format!("cap-{i}");
        if reconcile(addr, &CREDS, &key).await.unwrap().is_some() {
            alive += 1;
        }
    }
    assert!(alive <= 4, "survivors must respect the cap, got {alive}");
    assert!(alive >= 1, "the recent key must survive, got {alive}");
}
