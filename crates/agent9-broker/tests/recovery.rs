#![cfg(feature = "test-util")]

use agent9_broker::{Broker, BrokerError, ControlPlane, InvocationRecord, InvocationStage};
use agent9_capability::{CallContext, CallError, Capability, Output};
use agent9_event::{Event, EventLog};
use agent9_grant::in_seconds;
use agent9_store::{Namespace, SqliteStore, Store, StoreError, WriteBatch};
use agent9_types::{
    ApprovalRequirement, CapabilityId, Descriptor, GrantLimits, IdAllocator, IdGenError,
    IdempotencySemantics, InvocationId, Money, PrincipalId, Rights, TargetId, TaskId,
    TerminalState,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

struct Paths {
    database: PathBuf,
    provider_output: PathBuf,
}

impl Paths {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir();
        Self {
            database: root.join(format!(
                "agent9-recovery-{name}-{}-{nonce}.sqlite3",
                std::process::id()
            )),
            provider_output: root.join(format!(
                "agent9-recovery-{name}-{}-{nonce}.output",
                std::process::id()
            )),
        }
    }

    fn cleanup(&self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut file = self.database.as_os_str().to_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
        let _ = std::fs::remove_file(&self.provider_output);
    }
}

struct ReplayProvider {
    descriptor: Arc<Descriptor>,
    output: PathBuf,
}

impl ReplayProvider {
    fn new(capability: CapabilityId, output: PathBuf) -> Self {
        Self {
            descriptor: Arc::new(Descriptor {
                id: capability,
                version: "1.0.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Never,
                idempotency: IdempotencySemantics::KeyRequired,
                declared_cost: Money::from_dollars(1),
            }),
            output,
        }
    }
}

#[async_trait::async_trait]
impl Capability for ReplayProvider {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, _args: Value, _cx: CallContext) -> Result<Output, CallError> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.output)
            .unwrap();
        use std::io::Write;
        writeln!(file, "provider side effect").unwrap();
        Ok(Output {
            value: serde_json::json!({"source": "unexpected-reexecution"}),
            artifacts: vec![],
            cost: Money::from_dollars(2),
        })
    }
}

#[derive(Debug)]
struct StageFailureStore {
    inner: Arc<SqliteStore>,
    remaining: Mutex<Option<usize>>,
}

impl StageFailureStore {
    fn fail_after(&self, successful: usize) {
        *self.remaining.lock().expect("failure injector poisoned") = Some(successful);
    }
}

impl IdAllocator for StageFailureStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        self.inner.next_id()
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        self.inner.reserve_next(expected, next)
    }
}

impl Store for StageFailureStore {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.read(namespace, key)
    }

    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        self.inner.entries(namespace)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let mut remaining = self.remaining.lock().expect("failure injector poisoned");
        if let Some(successful) = *remaining {
            if successful == 0 {
                *remaining = None;
                return Err(StoreError::InvalidRecord("injected".into()));
            }
            *remaining = Some(successful - 1);
        }
        drop(remaining);
        self.inner.commit(batch)
    }
}

struct Recovered {
    broker: Arc<Broker>,
    store: Arc<SqliteStore>,
    token: [u8; 32],
    target: TargetId,
    capability: CapabilityId,
    invocation: InvocationId,
    events_before: usize,
}

fn args(stage: &str) -> Value {
    serde_json::json!({
        "idempotency_key": "crash-key",
        "request": stage,
    })
}

fn side_effects(path: &Path) -> usize {
    match std::fs::read_to_string(path) {
        Ok(contents) => contents.lines().count(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("read provider side effects: {error}"),
    }
}

fn run_driver(stage: &str) -> Paths {
    let paths = Paths::new(stage);
    let status = Command::new(env!("CARGO_BIN_EXE_persistence-crash"))
        .arg(&paths.database)
        .arg(stage)
        .arg(&paths.provider_output)
        .env("AGENT9_CRASH_AFTER", stage)
        .env("AGENT9_PROVIDER_OUTPUT", &paths.provider_output)
        .status()
        .expect("run persistence crash driver");
    assert_eq!(status.code(), Some(86), "crash after {stage}");
    paths
}

fn recover(paths: &Paths) -> Recovered {
    let effects_before = side_effects(&paths.provider_output);
    let store = SqliteStore::open(&paths.database).unwrap();
    let capabilities = store.entries(Namespace::Capabilities).unwrap();
    assert_eq!(capabilities.len(), 1, "the driver issued one token");
    let token: [u8; 32] = capabilities[0].0.as_slice().try_into().unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let events_before = events.len();
    let (invocation, capability) = events
        .entries()
        .iter()
        .find_map(|entry| match &entry.event {
            Event::CapabilityRequested {
                invocation,
                capability,
                ..
            } => Some((*invocation, *capability)),
            _ => None,
        })
        .expect("driver persisted its request");
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    assert_eq!(
        side_effects(&paths.provider_output),
        effects_before,
        "recovery executed provider code"
    );
    let cap = broker.capability(&token).expect("recovered capability");
    Recovered {
        broker,
        store,
        token,
        target: cap.target(),
        capability,
        invocation,
        events_before,
    }
}

fn invocation_record(recovered: &Recovered) -> InvocationRecord {
    let records = recovered.store.entries(Namespace::Invocations).unwrap();
    assert_eq!(records.len(), 1, "one original invocation record");
    serde_json::from_slice(&records[0].1).unwrap()
}

fn original_failures(recovered: &Recovered) -> usize {
    recovered
        .broker
        .events()
        .entries()
        .iter()
        .filter(|entry| {
            matches!(
                &entry.event,
                Event::InvocationFailed { invocation, terminal, .. }
                    if *invocation == recovered.invocation && *terminal == TerminalState::Unknown
            )
        })
        .count()
}

fn rebind(recovered: &Recovered, output: &Path) {
    recovered
        .broker
        .rebind_provider(
            recovered.target,
            Arc::new(ReplayProvider::new(
                recovered.capability,
                output.to_path_buf(),
            )),
        )
        .unwrap();
}

fn grant_counters(recovered: &Recovered) -> (u64, Money) {
    let grant = recovered
        .broker
        .events()
        .entries()
        .iter()
        .find_map(|entry| match &entry.event {
            Event::CapabilityRequested { grant, .. } => recovered.broker.grant(*grant),
            _ => None,
        })
        .expect("original grant");
    (grant.calls_used(), grant.cost_spent())
}

async fn assert_interrupted(stage: &str, calls: u64, cost: Money, expected_effects: usize) {
    let paths = run_driver(stage);
    let original_effects = side_effects(&paths.provider_output);
    assert_eq!(original_effects, expected_effects);
    let recovered = recover(&paths);
    assert_eq!(grant_counters(&recovered), (calls, cost));
    assert_eq!(original_failures(&recovered), 1);
    let record = invocation_record(&recovered);
    assert_eq!(record.invocation, recovered.invocation);
    assert_eq!(record.stage, InvocationStage::Completed);
    assert_eq!(record.terminal, Some(TerminalState::Unknown));
    assert_eq!(recovered.broker.capability_count(), 1);

    rebind(&recovered, &paths.provider_output);
    let error = recovered
        .broker
        .invoke(&recovered.token, TaskId::new(1), args(stage))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, BrokerError::Provider(CallError::Unknown(message)) if message.contains("interrupted")),
        "unexpected replay error: {error:?}"
    );
    assert_eq!(side_effects(&paths.provider_output), original_effects);
    assert_eq!(grant_counters(&recovered), (calls, cost));
    assert_eq!(original_failures(&recovered), 1);
    assert_eq!(recovered.broker.capability_count(), 1);
    assert!(recovered.broker.events().verify().is_ok());
    drop(recovered);
    paths.cleanup();
}

#[tokio::test]
async fn requested_recovers_unknown_without_budget() {
    assert_interrupted("requested", 0, Money::ZERO, 0).await;
}

#[tokio::test]
async fn reserved_recovers_unknown_with_estimate_once() {
    assert_interrupted("reserved", 1, Money::from_dollars(1), 0).await;
}

#[tokio::test]
async fn started_recovers_unknown_without_reexecution() {
    assert_interrupted("started", 1, Money::from_dollars(1), 0).await;
}

#[tokio::test]
async fn provider_effect_recovers_unknown_without_reexecution() {
    assert_interrupted("provider", 1, Money::from_dollars(1), 1).await;
}

#[tokio::test]
async fn completed_restart_does_not_reconcile() {
    let paths = run_driver("completed");
    let recovered = recover(&paths);
    assert_eq!(side_effects(&paths.provider_output), 1);
    assert_eq!(recovered.broker.events().len(), recovered.events_before);
    assert_eq!(
        grant_counters(&recovered),
        (1, Money::from_dollars(2)),
        "completed actual cost is preserved"
    );
    let record = invocation_record(&recovered);
    assert_eq!(record.stage, InvocationStage::Completed);
    assert_eq!(record.terminal, Some(TerminalState::Succeeded));

    rebind(&recovered, &paths.provider_output);
    let output = recovered
        .broker
        .invoke(&recovered.token, TaskId::new(1), args("completed"))
        .await
        .unwrap();
    assert_eq!(output.value["source"], "persistence-crash");
    assert_eq!(side_effects(&paths.provider_output), 1);
    assert_eq!(grant_counters(&recovered), (1, Money::from_dollars(2)));
    assert_eq!(recovered.broker.capability_count(), 1);
    assert!(recovered.broker.events().verify().is_ok());
    drop(recovered);
    paths.cleanup();
}

#[tokio::test]
async fn repeated_recovery_is_idempotent() {
    for stage in ["requested", "reserved", "started", "provider"] {
        let paths = run_driver(stage);
        let first = recover(&paths);
        let effects = side_effects(&paths.provider_output);
        let events = first.broker.events().len();
        let counters = grant_counters(&first);
        let token = first.token;
        let target = first.target;
        let capability = first.capability;
        let original_invocation = first.invocation;
        assert_eq!(original_failures(&first), 1);
        drop(first.broker);
        drop(first.store);

        let store = SqliteStore::open(&paths.database).unwrap();
        let second = Arc::new(Broker::recover(store.clone()).unwrap());
        assert_eq!(
            second.events().len(),
            events,
            "{stage} recovery event count"
        );
        assert_eq!(side_effects(&paths.provider_output), effects);
        let grant = second
            .events()
            .entries()
            .iter()
            .find_map(|entry| match &entry.event {
                Event::CapabilityRequested { grant, .. } => second.grant(*grant),
                _ => None,
            })
            .expect("original grant");
        assert_eq!((grant.calls_used(), grant.cost_spent()), counters);
        let failures = second
            .events()
            .entries()
            .iter()
            .filter(|entry| {
                matches!(
                    &entry.event,
                    Event::InvocationFailed { invocation, terminal, .. }
                        if *invocation == original_invocation && *terminal == TerminalState::Unknown
                )
            })
            .count();
        assert_eq!(failures, 1);
        assert_eq!(second.capability_count(), 1);
        second
            .rebind_provider(
                target,
                Arc::new(ReplayProvider::new(
                    capability,
                    paths.provider_output.clone(),
                )),
            )
            .unwrap();
        let replay = second
            .invoke(&token, TaskId::new(1), args(stage))
            .await
            .unwrap_err();
        assert!(
            matches!(&replay, BrokerError::Provider(CallError::Unknown(message)) if message.contains("interrupted")),
            "{stage} replay after repeated recovery: {replay:?}"
        );
        assert_eq!(side_effects(&paths.provider_output), effects);
        assert_eq!((grant.calls_used(), grant.cost_spent()), counters);
        assert!(second.events().verify().is_ok());
        drop(second);
        drop(store);
        paths.cleanup();
    }
}

#[tokio::test]
async fn preexecution_failures_do_not_reconcile_over_completed_retry() {
    for successful_commits in [1, 2] {
        let paths = Paths::new(&format!("preexecution-{successful_commits}"));
        let sqlite = SqliteStore::open(&paths.database).unwrap();
        let store = Arc::new(StageFailureStore {
            inner: sqlite,
            remaining: Mutex::new(None),
        });
        let broker = Arc::new(Broker::recover(store.clone()).unwrap());
        let capability = broker.ids().capability().unwrap();
        let target = broker
            .register(Arc::new(ReplayProvider::new(
                capability,
                paths.provider_output.clone(),
            )))
            .unwrap();
        let grant = ControlPlane::new(&broker)
            .issue_grant(
                PrincipalId::new(1),
                Rights::INVOKE,
                GrantLimits {
                    expires_at: in_seconds(3600),
                    max_calls: Some(10),
                    max_cost: Some(Money::from_dollars(10)),
                    max_delegation_depth: 0,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let token = *ControlPlane::new(&broker)
            .issue_cap(target, grant.clone(), TaskId::new(1))
            .unwrap()
            .token_bytes();
        let arguments = args("completed");
        store.fail_after(successful_commits);

        let error = broker
            .invoke(&token, TaskId::new(1), arguments.clone())
            .await
            .unwrap_err();
        assert!(matches!(error, BrokerError::Event(_)), "{error:?}");
        assert_eq!(side_effects(&paths.provider_output), 0);
        assert_eq!(grant.calls_used(), successful_commits as u64 - 1);
        assert_eq!(grant.cost_spent(), Money::ZERO);

        broker
            .invoke(&token, TaskId::new(1), arguments.clone())
            .await
            .unwrap();
        assert_eq!(side_effects(&paths.provider_output), 1);
        assert_eq!(grant.calls_used(), successful_commits as u64);
        assert_eq!(grant.cost_spent(), Money::from_dollars(2));
        drop(broker);
        drop(store);

        let store = SqliteStore::open(&paths.database).unwrap();
        let recovered = Arc::new(Broker::recover(store.clone()).unwrap());
        let unknown = recovered
            .events()
            .entries()
            .iter()
            .filter(|entry| {
                matches!(
                    &entry.event,
                    Event::InvocationFailed { terminal, .. }
                        if *terminal == TerminalState::Unknown
                )
            })
            .count();
        assert_eq!(unknown, 0, "failed pre-execution attempt was reconciled");
        let restored_grant = recovered.grant(grant.id()).unwrap();
        assert_eq!(restored_grant.calls_used(), successful_commits as u64);
        assert_eq!(restored_grant.cost_spent(), Money::from_dollars(2));
        recovered
            .rebind_provider(
                target,
                Arc::new(ReplayProvider::new(
                    capability,
                    paths.provider_output.clone(),
                )),
            )
            .unwrap();
        recovered
            .invoke(&token, TaskId::new(1), arguments)
            .await
            .expect("completed keyed retry survives restart");
        assert_eq!(side_effects(&paths.provider_output), 1);
        assert!(recovered.events().verify().is_ok());
        drop(recovered);
        drop(store);
        paths.cleanup();
    }
}

#[tokio::test]
async fn terminal_failure_immediate_replay_returns_unknown() {
    let paths = Paths::new("terminal-failure-replay");
    let sqlite = SqliteStore::open(&paths.database).unwrap();
    let store = Arc::new(StageFailureStore {
        inner: sqlite,
        remaining: Mutex::new(None),
    });
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(ReplayProvider::new(
            capability,
            paths.provider_output.clone(),
        )))
        .unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE,
            GrantLimits {
                expires_at: in_seconds(3600),
                max_calls: Some(10),
                max_cost: Some(Money::from_dollars(10)),
                max_delegation_depth: 0,
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let arguments = args("completed");
    store.fail_after(3);

    let error = broker
        .invoke(&token, TaskId::new(1), arguments.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, BrokerError::Provider(CallError::Unknown(message)) if message.contains("audit")),
        "unexpected terminal error: {error:?}"
    );
    assert_eq!(side_effects(&paths.provider_output), 1);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));

    let replay = broker
        .invoke(&token, TaskId::new(1), arguments)
        .await
        .unwrap_err();
    assert!(
        matches!(&replay, BrokerError::Provider(CallError::Unknown(message)) if message.contains("audit")),
        "terminal failure left the key in flight: {replay:?}"
    );
    assert_eq!(side_effects(&paths.provider_output), 1);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));
    drop(broker);
    drop(store);
    paths.cleanup();
}
