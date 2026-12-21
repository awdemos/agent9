//! The first security tests (DESIGN.md section 10):
//! - unmounted capabilities are unreachable
//! - child grants cannot escalate
//! - revoking a parent revokes descendants
//! - approvals cannot be replayed with altered arguments
//! - concurrent calls cannot overspend
//! - provider crashes produce Unknown, not false failure

use agent9_broker::{
    Broker, BrokerError, ChildMount, ControlPlane, DeriveNamespaceError, InvocationRecord,
    InvocationStage,
};
use agent9_capability::CallError;
use agent9_event::{ArtifactStore, Event, EventLog};
use agent9_grant::{DelegationRequest, in_seconds};
use agent9_namespace::{Cap, Mount, NamespaceBuilder};
use agent9_provider::{boom, deploy, echo, slow};
use agent9_store::Store;
use agent9_types::{
    AgentPath, GrantId, GrantLimits, IdAllocator, IdGenError, InvocationId, Money, PrincipalId,
    ResourceId, Rights, TaskId,
};
use std::sync::Arc;
use std::time::Duration;

fn broker() -> Arc<Broker> {
    Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()))
}

fn limits(calls: Option<u64>, cost: Option<Money>, depth: u8) -> GrantLimits {
    GrantLimits {
        expires_at: in_seconds(3600),
        max_calls: calls,
        max_cost: cost,
        max_delegation_depth: depth,
        argument_schema: None,
        scopes: vec![],
    }
}

fn root_grant(b: &Broker, rights: Rights) -> Arc<agent9_grant::Grant> {
    let cp = ControlPlane::new(b);
    cp.issue_grant(
        PrincipalId::new(1),
        rights,
        limits(Some(100), Some(Money::from_dollars(5)), 3),
    )
    .unwrap()
}

struct DollarProvider;

#[derive(schemars::JsonSchema, serde::Deserialize)]
struct DollarInput {}

#[derive(schemars::JsonSchema, serde::Serialize)]
struct DollarOutput {
    ok: bool,
}

#[async_trait::async_trait]
impl agent9_capability::TypedCapability for DollarProvider {
    type Input = DollarInput;
    type Output = DollarOutput;

    fn metadata() -> agent9_capability::CapabilityMetadata {
        agent9_capability::CapabilityMetadata {
            version: "0.1.0".into(),
            effects: Default::default(),
            approval: agent9_types::ApprovalRequirement::Never,
            idempotency: agent9_types::IdempotencySemantics::None,
            declared_cost: Money::from_dollars(1),
        }
    }

    async fn call(
        &self,
        _input: DollarInput,
        _cx: &agent9_capability::CallContext,
    ) -> Result<DollarOutput, agent9_capability::CallError> {
        Ok(DollarOutput { ok: true })
    }
}

struct SurpriseCostProvider {
    descriptor: Arc<agent9_types::Descriptor>,
}

impl SurpriseCostProvider {
    fn new(id: agent9_types::CapabilityId) -> Self {
        Self {
            descriptor: Arc::new(agent9_types::Descriptor {
                id,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }),
        }
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for SurpriseCostProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        Ok(agent9_capability::Output {
            value: serde_json::json!({"ok": true}),
            artifacts: vec![],
            cost: Money::from_dollars(1),
        })
    }
}

/// Declares a modest cost but attests a much larger one at settlement, the
/// provider-side half of the exploits-M2 overshoot: the reservation only
/// checks the declared figure, so the attested figure is what must be clamped.
struct OverAttestingProvider {
    descriptor: Arc<agent9_types::Descriptor>,
    attested: Money,
}

impl OverAttestingProvider {
    fn new(id: agent9_types::CapabilityId, declared: Money, attested: Money) -> Self {
        Self {
            descriptor: Arc::new(agent9_types::Descriptor {
                id,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: declared,
            }),
            attested,
        }
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for OverAttestingProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        Ok(agent9_capability::Output {
            value: serde_json::json!({"ok": true}),
            artifacts: vec![],
            cost: self.attested,
        })
    }
}

struct DeadlineCompletionProvider {
    descriptor: Arc<agent9_types::Descriptor>,
    started: Arc<tokio::sync::Notify>,
    release: std::sync::Mutex<Option<std::pin::Pin<Box<tokio::time::Sleep>>>>,
}

impl DeadlineCompletionProvider {
    fn new(
        id: agent9_types::CapabilityId,
        release: std::pin::Pin<Box<tokio::time::Sleep>>,
    ) -> (Self, Arc<tokio::sync::Notify>) {
        let started = Arc::new(tokio::sync::Notify::new());
        (
            Self {
                descriptor: Arc::new(agent9_types::Descriptor {
                    id,
                    version: "0.1.0".into(),
                    input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    effects: Default::default(),
                    approval: agent9_types::ApprovalRequirement::Never,
                    idempotency: agent9_types::IdempotencySemantics::KeyRequired,
                    declared_cost: Money::from_dollars(1),
                }),
                started: started.clone(),
                release: std::sync::Mutex::new(Some(release)),
            },
            started,
        )
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for DeadlineCompletionProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        let release = self
            .release
            .lock()
            .expect("deadline release poisoned")
            .take()
            .expect("deadline provider runs once");
        self.started.notify_one();
        release.await;
        Ok(agent9_capability::Output {
            value: serde_json::json!({"source": "deadline-completion"}),
            artifacts: vec![],
            cost: Money::from_dollars(2),
        })
    }
}

struct RetainedProgressProvider {
    descriptor: Arc<agent9_types::Descriptor>,
    retained: Arc<std::sync::Mutex<Option<agent9_capability::CallContext>>>,
}

impl RetainedProgressProvider {
    fn new(
        id: agent9_types::CapabilityId,
    ) -> (
        Self,
        Arc<std::sync::Mutex<Option<agent9_capability::CallContext>>>,
    ) {
        let retained = Arc::new(std::sync::Mutex::new(None));
        (
            Self {
                descriptor: Arc::new(agent9_types::Descriptor {
                    id,
                    version: "0.1.0".into(),
                    input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    effects: Default::default(),
                    approval: agent9_types::ApprovalRequirement::Never,
                    idempotency: agent9_types::IdempotencySemantics::None,
                    declared_cost: Money::from_dollars(1),
                }),
                retained: retained.clone(),
            },
            retained,
        )
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for RetainedProgressProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        cx.note("buffered before return");
        *self.retained.lock().expect("retained context poisoned") = Some(cx.clone());
        Ok(agent9_capability::Output {
            value: serde_json::json!({"source": "retained-progress"}),
            artifacts: vec![],
            cost: Money::from_dollars(1),
        })
    }
}

struct CountingProvider {
    descriptor: Arc<agent9_types::Descriptor>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    output: &'static str,
    error: Option<CallError>,
    cost: Money,
    started: Option<Arc<tokio::sync::Notify>>,
    release: Option<Arc<tokio::sync::Notify>>,
    completed: Option<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

impl CountingProvider {
    fn new(
        id: agent9_types::CapabilityId,
        output: &'static str,
        approval: agent9_types::ApprovalRequirement,
        idempotency: agent9_types::IdempotencySemantics,
    ) -> Self {
        Self {
            descriptor: Arc::new(agent9_types::Descriptor {
                id,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval,
                idempotency,
                declared_cost: Money::ZERO,
            }),
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            output,
            error: None,
            cost: Money::ZERO,
            started: None,
            release: None,
            completed: None,
        }
    }

    fn unknown(id: agent9_types::CapabilityId) -> Self {
        let mut provider = Self::new(
            id,
            "unknown",
            agent9_types::ApprovalRequirement::Never,
            agent9_types::IdempotencySemantics::KeyRequired,
        );
        provider.error = Some(CallError::Unknown("ambiguous commit".into()));
        provider
    }

    fn blocking(
        id: agent9_types::CapabilityId,
    ) -> (Self, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut provider = Self::new(
            id,
            "blocking",
            agent9_types::ApprovalRequirement::Never,
            agent9_types::IdempotencySemantics::KeyRequired,
        );
        provider.started = Some(started.clone());
        provider.release = Some(release.clone());
        (provider, started, release)
    }

    fn with_costs(mut self, declared: Money, actual: Money) -> Self {
        Arc::get_mut(&mut self.descriptor)
            .expect("descriptor is uniquely owned")
            .declared_cost = declared;
        self.cost = actual;
        self
    }

    fn with_completion_witness(mut self) -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (completed, witness) = tokio::sync::oneshot::channel();
        self.completed = Some(std::sync::Mutex::new(Some(completed)));
        (self, witness)
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for CountingProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        let calls = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if let Some(started) = &self.started {
            started.notify_one();
        }
        if let Some(release) = &self.release {
            release.notified().await;
        }
        let result = if let Some(error) = &self.error {
            Err(error.clone())
        } else {
            Ok(agent9_capability::Output {
                value: serde_json::json!({"source": self.output, "calls": calls}),
                artifacts: vec![],
                cost: self.cost,
            })
        };
        if let Some(completed) = &self.completed {
            completed
                .lock()
                .expect("completion witness poisoned")
                .take()
                .expect("provider completes once")
                .send(())
                .expect("completion witness is awaited");
        }
        result
    }
}

struct ProgressForgeryProvider {
    descriptor: Arc<agent9_types::Descriptor>,
}

impl ProgressForgeryProvider {
    fn new(id: agent9_types::CapabilityId) -> Self {
        Self {
            descriptor: Arc::new(agent9_types::Descriptor {
                id,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: agent9_types::ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }),
        }
    }
}

#[async_trait::async_trait]
impl agent9_capability::Capability for ProgressForgeryProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        cx.progress
            .send(agent9_capability::ProgressNote {
                invocation: InvocationId::new(u64::MAX),
                note: "provider-controlled progress".into(),
            })
            .expect("broker progress channel is open");
        Ok(agent9_capability::Output {
            value: serde_json::json!({"source": "progress-forgery"}),
            artifacts: vec![],
            cost: Money::ZERO,
        })
    }
}

#[derive(Debug)]
struct InjectedCleanupSource(std::io::Error);

impl std::fmt::Display for InjectedCleanupSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("injected pre-start cleanup failure")
    }
}

impl std::error::Error for InjectedCleanupSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

struct ReservedCommitBarrier {
    entered: std::sync::mpsc::SyncSender<InvocationId>,
    release: std::sync::mpsc::Receiver<()>,
}

struct ReservedCommitStore {
    inner: Arc<agent9_store::SqliteStore>,
    path: std::path::PathBuf,
    barrier: std::sync::Mutex<Option<ReservedCommitBarrier>>,
    fail_cleanup: std::sync::atomic::AtomicBool,
}

struct ReservedCommitWitness {
    entered: std::sync::mpsc::Receiver<InvocationId>,
    release: std::sync::mpsc::SyncSender<()>,
}

impl ReservedCommitStore {
    fn broker(timeout: Duration) -> (Arc<Broker>, Arc<Self>) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .expect("system clock is after the epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "agent9-security-reserved-barrier-{}-{nonce}.sqlite3",
            std::process::id()
        ));
        let inner = agent9_store::SqliteStore::open(&path).expect("temporary store opens");
        let store = Arc::new(Self {
            inner,
            path,
            barrier: std::sync::Mutex::new(None),
            fail_cleanup: std::sync::atomic::AtomicBool::new(false),
        });
        let broker = Arc::new(
            Broker::recover(store.clone())
                .expect("empty store recovers")
                .with_timeout(timeout),
        );
        (broker, store)
    }

    fn arm(&self) -> ReservedCommitWitness {
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        *self.barrier.lock().expect("reserved barrier poisoned") = Some(ReservedCommitBarrier {
            entered: entered_tx,
            release: release_rx,
        });
        ReservedCommitWitness {
            entered: entered_rx,
            release: release_tx,
        }
    }

    fn fail_pre_start_cleanup(&self) {
        self.fail_cleanup
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for ReservedCommitStore {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut file = self.path.as_os_str().to_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }
}

impl ReservedCommitWitness {
    fn wait_for_reserved_commit(&self) -> InvocationId {
        self.entered
            .recv_timeout(Duration::from_secs(2))
            .expect("invocation reaches its Reserved commit")
    }

    fn release(self) {
        self.release
            .send(())
            .expect("Reserved commit is waiting for release");
    }
}

impl std::fmt::Debug for ReservedCommitStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReservedCommitStore")
            .finish_non_exhaustive()
    }
}

/// Wraps a store and injects one competing idempotency reservation into the
/// first batch that would otherwise reserve the given key, exercising the
/// check-then-reserve window the broker's in-memory table cannot see.
struct InjectedReservations {
    inner: Arc<agent9_store::SqliteStore>,
    path: std::path::PathBuf,
    injected: std::sync::atomic::AtomicBool,
    competing_key: Vec<u8>,
    competing_record: Vec<u8>,
}

impl InjectedReservations {
    fn broker(timeout: Duration, competing_key: Vec<u8>) -> (Arc<Broker>, Arc<Self>) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after the epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "agent9-security-cas-{}-{nonce}.sqlite3",
            std::process::id()
        ));
        let inner = agent9_store::SqliteStore::open(&path).expect("temporary store opens");
        let store = Arc::new(Self {
            inner,
            path,
            injected: std::sync::atomic::AtomicBool::new(false),
            competing_key,
            competing_record: br#"{"injected":true}"#.to_vec(),
        });
        let broker = Arc::new(
            Broker::recover(store.clone())
                .expect("empty store recovers")
                .with_timeout(timeout),
        );
        (broker, store)
    }
}

impl Drop for InjectedReservations {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut file = self.path.as_os_str().to_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }
}

impl std::fmt::Debug for InjectedReservations {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InjectedReservations")
            .finish_non_exhaustive()
    }
}

impl IdAllocator for InjectedReservations {
    fn next_id(&self) -> Result<u64, IdGenError> {
        self.inner.next_id()
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        self.inner.reserve_next(expected, next)
    }
}

impl agent9_store::Store for InjectedReservations {
    fn read(
        &self,
        namespace: agent9_store::Namespace,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, agent9_store::StoreError> {
        self.inner.read(namespace, key)
    }

    fn entries(
        &self,
        namespace: agent9_store::Namespace,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, agent9_store::StoreError> {
        self.inner.entries(namespace)
    }

    fn commit(&self, batch: agent9_store::WriteBatch) -> Result<(), agent9_store::StoreError> {
        // First batch that reserves the watched key: slip a competing
        // reservation in ahead of it, as a parallel invocation would.
        let reserves_watched = batch.operations.iter().any(|operation| {
            matches!(operation,
                agent9_store::Operation::PutIfAbsent {
                    namespace: agent9_store::Namespace::Idempotency,
                    key,
                    ..
                } if *key == self.competing_key
            )
        });
        if reserves_watched
            && !self
                .injected
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            self.inner.commit(agent9_store::WriteBatch {
                operations: vec![agent9_store::Operation::Put {
                    namespace: agent9_store::Namespace::Idempotency,
                    key: self.competing_key.clone(),
                    value: self.competing_record.clone(),
                }],
            })?;
        }
        self.inner.commit(batch)
    }
}

impl IdAllocator for ReservedCommitStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        self.inner.next_id()
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        self.inner.reserve_next(expected, next)
    }
}

impl agent9_store::Store for ReservedCommitStore {
    fn read(
        &self,
        namespace: agent9_store::Namespace,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, agent9_store::StoreError> {
        self.inner.read(namespace, key)
    }

    fn entries(
        &self,
        namespace: agent9_store::Namespace,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, agent9_store::StoreError> {
        self.inner.entries(namespace)
    }

    fn commit(&self, batch: agent9_store::WriteBatch) -> Result<(), agent9_store::StoreError> {
        let cleanup = batch.operations.iter().any(|operation| {
            matches!(
                operation,
                agent9_store::Operation::Delete {
                    namespace: agent9_store::Namespace::Idempotency,
                    ..
                }
            )
        }) && batch.operations.iter().any(|operation| {
            let agent9_store::Operation::Put {
                namespace: agent9_store::Namespace::Invocations,
                value,
                ..
            } = operation
            else {
                return false;
            };
            serde_json::from_slice::<InvocationRecord>(value)
                .is_ok_and(|record| record.stage == InvocationStage::Completed)
        });
        if cleanup
            && self
                .fail_cleanup
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(agent9_store::StoreError::Io(std::io::Error::other(
                InjectedCleanupSource(std::io::Error::other("cleanup source")),
            )));
        }
        let reserved = batch.operations.iter().find_map(|operation| {
            let agent9_store::Operation::Put {
                namespace: agent9_store::Namespace::Invocations,
                value,
                ..
            } = operation
            else {
                return None;
            };
            serde_json::from_slice::<InvocationRecord>(value)
                .ok()
                .filter(|record| record.stage == InvocationStage::Reserved)
        });
        if let Some(record) = reserved {
            let barrier = self
                .barrier
                .lock()
                .expect("reserved barrier poisoned")
                .take();
            if let Some(barrier) = barrier {
                barrier
                    .entered
                    .send(record.invocation)
                    .expect("test waits for the Reserved commit");
                barrier
                    .release
                    .recv_timeout(Duration::from_secs(2))
                    .expect("test releases the Reserved commit");
            }
        }
        self.inner.commit(batch)
    }
}

async fn requested_invocation(b: &Broker, grant: GrantId) -> InvocationId {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(invocation) =
                b.events()
                    .entries()
                    .iter()
                    .find_map(|entry| match &entry.event {
                        Event::CapabilityRequested {
                            invocation,
                            grant: requested,
                            ..
                        } if *requested == grant => Some(*invocation),
                        _ => None,
                    })
            {
                return invocation;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("invocation emits its request while budget locks are held")
}

#[tokio::test]
async fn scoped_invocation_requires_covered_resources() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let mut provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "scoped-resources",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    );
    Arc::get_mut(&mut provider.descriptor)
        .expect("descriptor is uniquely owned")
        .effects
        .external_side_effects = true;
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let parent = cp
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            GrantLimits {
                scopes: vec![agent9_types::ResourcePattern::parse("/repo/**").unwrap()],
                ..limits(Some(100), Some(Money::from_dollars(5)), 3)
            },
        )
        .unwrap();
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                scopes: vec![agent9_types::ResourcePattern::parse("/repo/staging/**").unwrap()],
                ..Default::default()
            },
        )
        .unwrap();
    let token = *cp
        .issue_cap(target, child.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    let allowed = serde_json::json!({"resources": ["/repo/staging/config"]});
    b.invoke(&token, TaskId::new(1), allowed)
        .await
        .expect("covered resource binding invokes the provider");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(child.calls_used(), 1);

    let denied = [
        serde_json::json!({"resources": ["/repo/production/config"]}),
        serde_json::json!({}),
        serde_json::json!({"resources": null}),
        serde_json::json!({"resources": "/repo/staging/config"}),
        serde_json::json!({"resources": [42]}),
        serde_json::json!({"resources": ["repo/staging/config"]}),
        serde_json::json!({"resources": ["/repo/staging/*"]}),
        serde_json::json!({"resources": ["/repo/staging/../production/config"]}),
        serde_json::json!({"resources": []}),
        serde_json::json!({"resources": [""]}),
        serde_json::json!({"resources": vec!["/repo/staging/config"; 129]}),
        serde_json::json!({
            "resources": [format!("/repo/staging/{}", "a".repeat(4097))]
        }),
    ];
    for args in denied {
        let error = b
            .invoke(&token, TaskId::new(1), args.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(error, BrokerError::Denied(ref reason) if reason.contains("resource")),
            "binding {args} produced {error}"
        );
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(child.calls_used(), 1);
    assert_eq!(parent.calls_used(), 1);

    let unscoped = root_grant(&b, Rights::INVOKE);
    let unscoped_token = *cp
        .issue_cap(target, unscoped, TaskId::new(1))
        .unwrap()
        .token_bytes();
    b.invoke(&unscoped_token, TaskId::new(1), serde_json::json!({}))
        .await
        .expect("unscoped side-effecting invocation retains existing behavior");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    let unscoped_denied = [
        serde_json::json!({"resources": null}),
        serde_json::json!({"resources": "/repo/staging/config"}),
        serde_json::json!({"resources": [42]}),
        serde_json::json!({"resources": ["repo/staging/config"]}),
        serde_json::json!({"resources": ["/repo/staging/*"]}),
        serde_json::json!({"resources": ["/repo/staging/../production/config"]}),
        serde_json::json!({"resources": []}),
        serde_json::json!({"resources": [""]}),
        serde_json::json!({"resources": vec!["/repo/production/config"; 129]}),
        serde_json::json!({
            "resources": [format!("/repo/production/{}", "a".repeat(4097))]
        }),
    ];
    for args in unscoped_denied {
        let error = b
            .invoke(&unscoped_token, TaskId::new(1), args.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(error, BrokerError::Denied(ref reason) if reason.contains("resource")),
            "unscoped binding {args} produced {error}"
        );
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn descriptor_input_schema_is_enforced() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let mut provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "descriptor-input",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    )
    .with_costs(Money::from_dollars(1), Money::from_dollars(1));
    Arc::get_mut(&mut provider.descriptor)
        .expect("descriptor is uniquely owned")
        .input_schema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {"message": {"const": "allowed"}},
        "required": ["message"],
        "additionalProperties": false
    }))
    .unwrap();
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let event_start = b.events().len();

    let error = b
        .invoke(
            &token,
            TaskId::new(1),
            serde_json::json!({"message": "forbidden"}),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, BrokerError::Denied(ref reason) if reason.contains("provider input schema")),
        "{error}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(grant.calls_used(), 0);
    assert_eq!(grant.cost_spent(), Money::ZERO);
    let entries = b.events().entries();
    let events = &entries[event_start..];
    let invocation = events
        .iter()
        .find_map(|entry| match &entry.event {
            Event::CapabilityRequested { invocation, .. } => Some(*invocation),
            _ => None,
        })
        .expect("descriptor input denial has request lineage");
    assert!(events.iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationDenied {
            invocation: denied,
            reason,
        } if *denied == invocation && reason.contains("provider input schema")
    )));
    assert!(!events.iter().any(|entry| matches!(
        entry.event,
        Event::InvocationAuthorized { .. } | Event::InvocationStarted { .. }
    )));

    b.invoke(
        &token,
        TaskId::new(1),
        serde_json::json!({"message": "allowed"}),
    )
    .await
    .expect("valid descriptor input invokes the provider");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(grant.calls_used(), 1);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));

    let mut invalid = CountingProvider::new(
        b.ids().capability().unwrap(),
        "invalid-descriptor-input",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    );
    Arc::get_mut(&mut invalid.descriptor)
        .expect("descriptor is uniquely owned")
        .input_schema = serde_json::from_value(serde_json::json!({"type": 42})).unwrap();
    let events_before = b.events().len();
    let error = b.register(Arc::new(invalid)).unwrap_err();
    assert!(
        matches!(
            error,
            BrokerError::InvalidProviderDescriptor(ref message)
                if message.contains("input schema")
        ),
        "unexpected invalid input registration error: {error}"
    );
    assert_eq!(b.events().len(), events_before);
}

#[tokio::test]
async fn invalid_descriptor_output_is_unknown() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let mut provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "invalid-descriptor-output",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    )
    .with_costs(Money::from_dollars(1), Money::from_dollars(2));
    Arc::get_mut(&mut provider.descriptor)
        .expect("descriptor is uniquely owned")
        .output_schema = serde_json::from_value(serde_json::json!({
        "const": {"valid": true}
    }))
    .unwrap();
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({"idempotency_key": "invalid-output"});

    let error = b
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            BrokerError::Provider(CallError::Unknown(ref message))
                if message.contains("provider output schema")
        ),
        "{error}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(grant.calls_used(), 1);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));

    let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap_err();
    assert!(
        matches!(
            replay,
            BrokerError::Provider(CallError::Unknown(ref message))
                if message.contains("provider output schema")
        ),
        "invalid output produced a successful replay: {replay}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(grant.calls_used(), 1);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));
    let unknown_terminals = b
        .events()
        .entries()
        .iter()
        .filter(|entry| {
            matches!(
                &entry.event,
                Event::InvocationFailed {
                    terminal: agent9_types::TerminalState::Unknown,
                    error,
                    ..
                } if error.contains("provider output schema")
            )
        })
        .count();
    assert_eq!(unknown_terminals, 2);

    let mut valid = CountingProvider::new(
        b.ids().capability().unwrap(),
        "valid-output",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    )
    .with_costs(Money::from_dollars(1), Money::from_dollars(2));
    Arc::get_mut(&mut valid.descriptor)
        .expect("descriptor is uniquely owned")
        .output_schema = serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "source": {"const": "valid-output"},
            "calls": {"type": "integer"}
        },
        "required": ["source", "calls"],
        "additionalProperties": false
    }))
    .unwrap();
    let valid_calls = valid.calls.clone();
    let valid_target = b.register(Arc::new(valid)).unwrap();
    let valid_grant = root_grant(&b, Rights::INVOKE);
    let valid_token = *cp
        .issue_cap(valid_target, valid_grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let valid_args = serde_json::json!({"idempotency_key": "valid-output"});
    let output = b
        .invoke(&valid_token, TaskId::new(1), valid_args.clone())
        .await
        .expect("schema-valid provider output succeeds");
    assert_eq!(output.value["source"], "valid-output");
    assert_eq!(output.cost, Money::from_dollars(2));
    assert_eq!(valid_grant.cost_spent(), Money::from_dollars(2));
    let replay = b
        .invoke(&valid_token, TaskId::new(1), valid_args)
        .await
        .expect("valid output retains successful idempotent replay");
    assert_eq!(replay.value, output.value);
    assert_eq!(valid_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let mut invalid_schema = CountingProvider::new(
        b.ids().capability().unwrap(),
        "invalid-descriptor-output-schema",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    );
    Arc::get_mut(&mut invalid_schema.descriptor)
        .expect("descriptor is uniquely owned")
        .output_schema = serde_json::from_value(serde_json::json!({"type": 42})).unwrap();
    let events_before = b.events().len();
    let error = b.register(Arc::new(invalid_schema)).unwrap_err();
    assert!(
        matches!(
            error,
            BrokerError::InvalidProviderDescriptor(ref message)
                if message.contains("output schema")
        ),
        "unexpected invalid output registration error: {error}"
    );
    assert_eq!(b.events().len(), events_before);
}

#[tokio::test]
async fn derivation_rejects_unregistered_parent_capability() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let provider = Arc::new(CountingProvider::new(
        b.ids().capability().unwrap(),
        "derivation",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    ));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE | Rights::MOUNT);
    let unregistered = Cap::new(target, parent, TaskId::new(1));
    let token = *unregistered.token_bytes();

    let err = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::UnknownHandle), "{err}");

    let path = AgentPath::parse("/task/tools/editor").unwrap();
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(path.as_str(), unregistered)
        .unwrap()
        .build();
    let event_start = b.events().len();
    let err = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected(path.as_str(), Rights::INVOKE)],
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DeriveNamespaceError::UnregisteredCapability(ref actual) if actual == &path
    ));
    assert!(
        !b.events().entries()[event_start..]
            .iter()
            .any(|entry| matches!(entry.event, Event::GrantDelegated { .. }))
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unregistered_capabilities_cannot_invoke() {
    let b = broker();
    let target = b.register(echo(b.ids().capability().unwrap())).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let unregistered = Cap::new(target, grant, TaskId::new(1));

    let err = b
        .invoke(
            unregistered.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "x"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::UnknownHandle), "{err}");
}

#[tokio::test]
async fn registered_token_invokes_and_unmounted_names_are_absent() {
    let b = broker();
    let target = b.register(echo(b.ids().capability().unwrap())).unwrap();
    let grant = root_grant(&b, Rights::READ | Rights::INVOKE | Rights::MOUNT);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap();
    let ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_resource("/task/goal", ResourceId::new(1), grant)
        .unwrap()
        .build();

    assert!(
        ns.resolve(&AgentPath::parse("/task/tools/deploy").unwrap())
            .is_none()
    );
    assert!(
        ns.resolve(&AgentPath::parse("/task/credentials").unwrap())
            .is_none()
    );
    let out = b
        .invoke(
            cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "hello"}),
        )
        .await
        .unwrap();
    assert_eq!(out.value["echoed"], "hello");
}

/// 2. Child grants cannot escalate in any dimension.
#[tokio::test]
async fn child_grants_cannot_escalate() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);

    // rights
    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE | Rights::WRITE,
                expires_at: in_seconds(60),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        DeriveNamespaceError::Attenuation(agent9_grant::AttenuationError::RightsEscalation)
    );

    // expiry
    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(7200),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        DeriveNamespaceError::Attenuation(agent9_grant::AttenuationError::ExpiryEscalation)
    );

    // budget
    let err = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_cost: Some(Money::from_dollars(999)),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        DeriveNamespaceError::Attenuation(agent9_grant::AttenuationError::BudgetEscalation)
    );

    // A valid child exists and is strictly narrower.
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(1),
                max_cost: Some(Money::from_dollars(1)),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(child.rights().contains(Rights::INVOKE));
    assert!(!child.rights().contains(Rights::DELEGATE | Rights::WRITE));
    assert_eq!(child.depth(), 1);
}

/// 3. Revoking a parent revokes descendants even if the agent already
///    resolved handles (unmounting removes names; revocation removes
///    authority, and revocation must not depend on names at all).
#[tokio::test]
async fn revocation_cascades_and_beats_resolved_handles() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let target = b.register(echo(b.ids().capability().unwrap())).unwrap();
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                ..Default::default()
            },
        )
        .unwrap();

    // Agent resolves handles before revocation.
    let parent_cap = cp
        .issue_cap(target, parent.clone(), TaskId::new(1))
        .unwrap();
    let child_cap = cp.issue_cap(target, child.clone(), TaskId::new(1)).unwrap();

    cp.revoke(&parent).unwrap();

    assert!(child.is_revoked());
    let err = b
        .invoke(
            parent_cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "x"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Denied(_)), "{err}");
    let err = b
        .invoke(
            child_cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"message": "x"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Denied(_)), "{err}");

    // The denial is recorded, not silent.
    assert!(
        b.events()
            .entries()
            .iter()
            .any(|e| matches!(e.event, Event::InvocationDenied { .. }))
    );
}

#[test]
fn revocation_logs_complete_descendant_tree() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let root = cp
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(Some(100), Some(Money::from_dollars(5)), 3),
        )
        .unwrap();
    let child = cp
        .delegate(
            &root,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE | Rights::DELEGATE,
                expires_at: in_seconds(60),
                ..Default::default()
            },
        )
        .unwrap();
    let grandchild = cp
        .delegate(
            &child,
            DelegationRequest {
                principal: PrincipalId::new(3),
                rights: Rights::INVOKE,
                expires_at: in_seconds(30),
                ..Default::default()
            },
        )
        .unwrap();

    let event_start = b.events().len();
    cp.revoke(&root).unwrap();

    for grant in [&root, &child, &grandchild] {
        assert!(grant.is_revoked());
        assert!(grant.cancellation().is_cancelled());
    }
    let entries = b.events().entries();
    let revoked: Vec<GrantId> = entries[event_start..]
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::GrantRevoked { grant } => Some(*grant),
            _ => None,
        })
        .collect();
    assert_eq!(revoked, vec![root.id(), child.id(), grandchild.id()]);
}

/// 4. Approvals bind to principal + grant chain + capability identity and
///    version + canonical arguments + digest + expiry + nonce. Altered arguments
///    produce a different digest and the approval does not carry.
#[tokio::test]
async fn approvals_cannot_be_replayed_with_altered_arguments() {
    let b = broker();
    let capability = b.ids().capability().unwrap();
    let target = b.register(deploy(capability)).unwrap();
    let g = root_grant(&b, Rights::INVOKE | Rights::MOUNT);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, g.clone(), TaskId::new(1))
        .unwrap();
    let task = TaskId::new(1);

    let staging = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "k1",
    });
    let digest = Broker::request_digest(capability, "0.1.0", &staging).unwrap();

    // No approval yet: denied.
    let err = b
        .invoke(cap.token_bytes(), task, staging.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");

    // Approve the *staging* request specifically.
    let id = b
        .grant_approval(
            g.principal(),
            vec![g.id()],
            capability,
            "0.1.0".into(),
            digest.clone(),
            Duration::from_secs(60),
            PrincipalId::new(99),
        )
        .unwrap();
    assert!(id.get() > 0);

    // Same approved request: allowed.
    let out = b.invoke(cap.token_bytes(), task, staging.clone()).await;
    assert!(out.is_ok(), "{out:?}");

    // Altered arguments (production instead of staging): different digest,
    // approval does not carry.
    let production = serde_json::json!({
        "application": "billing-api",
        "environment": "production",
        "idempotency_key": "k1",
    });
    let err = b
        .invoke(cap.token_bytes(), task, production)
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");
}

#[tokio::test]
async fn excessive_approval_ttl_does_not_insert_or_block_valid_approval() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let capability = b.ids().capability().unwrap();
    let provider = Arc::new(CountingProvider::new(
        capability,
        "approval-ttl",
        agent9_types::ApprovalRequirement::Always,
        agent9_types::IdempotencySemantics::None,
    ));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap = cp.issue_cap(target, grant.clone(), TaskId::new(1)).unwrap();
    let args = serde_json::json!({"request": "approval-ttl"});
    let digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();

    let excessive = b.grant_approval(
        grant.principal(),
        vec![grant.id()],
        capability,
        "0.1.0".into(),
        digest.clone(),
        Duration::MAX,
        PrincipalId::new(99),
    );
    assert_eq!(excessive, Err(BrokerError::InvalidApprovalExpiry));
    let denied = b
        .invoke(cap.token_bytes(), TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert!(matches!(denied, BrokerError::ApprovalRequired(_)));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let approval = b
        .grant_approval(
            grant.principal(),
            vec![grant.id()],
            capability,
            "0.1.0".into(),
            digest,
            Duration::from_secs(60),
            PrincipalId::new(99),
        )
        .unwrap();
    assert!(approval.get() > 0);
    let output = b
        .invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .unwrap();
    assert_eq!(output.value["source"], "approval-ttl");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn approval_does_not_cross_capabilities() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let task = TaskId::new(1);
    let capability_a = b.ids().capability().unwrap();
    let capability_b = b.ids().capability().unwrap();
    let provider_a = Arc::new(CountingProvider::new(
        capability_a,
        "approval-a",
        agent9_types::ApprovalRequirement::Always,
        agent9_types::IdempotencySemantics::None,
    ));
    let provider_b = Arc::new(CountingProvider::new(
        capability_b,
        "approval-b",
        agent9_types::ApprovalRequirement::Always,
        agent9_types::IdempotencySemantics::None,
    ));
    let calls_a = provider_a.calls.clone();
    let calls_b = provider_b.calls.clone();
    let target_a = b.register(provider_a).unwrap();
    let target_b = b.register(provider_b).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap_a = cp.issue_cap(target_a, grant.clone(), task).unwrap();
    let cap_b = cp.issue_cap(target_b, grant.clone(), task).unwrap();
    let args = serde_json::json!({"request": "same"});

    b.grant_approval(
        grant.principal(),
        vec![grant.id()],
        capability_a,
        "0.1.0".into(),
        Broker::request_digest(capability_a, "0.1.0", &args).unwrap(),
        Duration::from_secs(60),
        PrincipalId::new(99),
    )
    .unwrap();
    let out_a = b
        .invoke(cap_a.token_bytes(), task, args.clone())
        .await
        .unwrap();
    assert_eq!(out_a.value["source"], "approval-a");
    assert_eq!(calls_a.load(std::sync::atomic::Ordering::SeqCst), 1);

    let err = b
        .invoke(cap_b.token_bytes(), task, args.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");
    assert_eq!(calls_b.load(std::sync::atomic::Ordering::SeqCst), 0);

    b.grant_approval(
        grant.principal(),
        vec![grant.id()],
        capability_b,
        "0.1.0".into(),
        Broker::request_digest(capability_b, "0.1.0", &args).unwrap(),
        Duration::from_secs(60),
        PrincipalId::new(99),
    )
    .unwrap();
    let out_b = b.invoke(cap_b.token_bytes(), task, args).await.unwrap();
    assert_eq!(out_b.value["source"], "approval-b");
    assert_eq!(calls_b.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn approval_granted_records_selected_approval_once() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let capability = b.ids().capability().unwrap();
    let provider = Arc::new(CountingProvider::new(
        capability,
        "approval-provenance",
        agent9_types::ApprovalRequirement::Always,
        agent9_types::IdempotencySemantics::None,
    ));
    let target = b.register(provider).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap = cp.issue_cap(target, grant.clone(), TaskId::new(1)).unwrap();
    let args = serde_json::json!({"request": "approval-provenance"});
    let digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();
    let first = b
        .grant_approval(
            grant.principal(),
            vec![grant.id()],
            capability,
            "0.1.0".into(),
            digest.clone(),
            Duration::from_secs(60),
            PrincipalId::new(99),
        )
        .unwrap();
    let second = b
        .grant_approval(
            grant.principal(),
            vec![grant.id()],
            capability,
            "0.1.0".into(),
            digest,
            Duration::from_secs(60),
            PrincipalId::new(100),
        )
        .unwrap();
    assert_ne!(first, second);

    let event_start = b.events().len();
    b.invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .unwrap();
    let entries = b.events().entries();
    let requested = entries[event_start..]
        .iter()
        .find_map(|entry| match &entry.event {
            Event::CapabilityRequested { invocation, .. } => Some(*invocation),
            _ => None,
        })
        .expect("approved invocation has a request event");
    let granted: Vec<_> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| match &entry.event {
            Event::ApprovalGranted {
                invocation,
                approval,
            } if *invocation == requested => Some((index, *approval)),
            _ => None,
        })
        .collect();
    assert_eq!(granted.len(), 1);
    assert!(granted[0].1 == first || granted[0].1 == second);
    let authorized = entries
        .iter()
        .position(|entry| {
            matches!(
                &entry.event,
                Event::InvocationAuthorized { invocation } if *invocation == requested
            )
        })
        .expect("approved invocation is authorized");
    assert_eq!(granted[0].0 + 1, authorized);
}

/// 5. Concurrent calls cannot overspend: budget reservation is atomic.
#[tokio::test]
async fn concurrent_calls_cannot_overspend() {
    let b = broker();
    let target = b.register(slow(b.ids().capability().unwrap())).unwrap();
    // Grant: $3 total, each call declares $1.
    let g = ControlPlane::new(&b)
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE,
            GrantLimits {
                expires_at: in_seconds(60),
                max_calls: Some(100),
                max_cost: Some(Money::from_dollars(3)),
                max_delegation_depth: 0,
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    // Make the slow provider charge $1 by reserving declared cost. Instead
    // of changing the provider, reserve through the grant directly with the
    // same atomic path the broker uses, concurrently.
    let mut handles = Vec::new();
    let ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..10 {
        let g = g.clone();
        let ok = ok.clone();
        handles.push(tokio::spawn(async move {
            if g.reserve(Money::from_dollars(1)).is_ok() {
                ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(ok.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert_eq!(g.cost_spent(), Money::from_dollars(3));
    let _ = target;
}

/// 6. Provider crashes produce Unknown, never a false Failed, and the
///    budget charge is kept (the side effect may have committed).
#[tokio::test]
async fn provider_crash_is_unknown_not_failed() {
    let b = broker();
    let target = b.register(boom(b.ids().capability().unwrap())).unwrap();
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, g, TaskId::new(1))
        .unwrap();
    let err = b
        .invoke(cap.token_bytes(), TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    match err {
        BrokerError::Provider(CallError::Unknown(msg)) => {
            assert!(msg.contains("panicked"), "{msg}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    // Terminal state recorded as Unknown/Failed-with-unknown, and the log
    // verifies.
    assert!(b.events().entries().iter().any(
        |e| matches!(&e.event, Event::InvocationFailed { terminal, .. }
            if *terminal == agent9_types::TerminalState::Unknown)
    ));
    assert!(b.events().verify().is_ok());
}

/// Deadline enforcement aborts the provider task without claiming a definite outcome.
#[tokio::test]
async fn deadline_abort_is_unknown() {
    let b = Arc::new(
        Broker::new(EventLog::new(), ArtifactStore::new()).with_timeout(Duration::from_millis(50)),
    );
    let target = b.register(slow(b.ids().capability().unwrap())).unwrap();
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, g, TaskId::new(1))
        .unwrap();
    let err = b
        .invoke(
            cap.token_bytes(),
            TaskId::new(1),
            serde_json::json!({"millis": 5000}),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, BrokerError::Provider(CallError::Unknown(_))),
        "{err}"
    );
}

#[tokio::test]
async fn invalid_timeout_does_not_reserve_or_poison() {
    let b =
        Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()).with_timeout(Duration::MAX));
    let cp = ControlPlane::new(&b);
    let provider = Arc::new(
        CountingProvider::new(
            b.ids().capability().unwrap(),
            "invalid-timeout",
            agent9_types::ApprovalRequirement::Never,
            agent9_types::IdempotencySemantics::KeyRequired,
        )
        .with_costs(Money::from_dollars(1), Money::from_dollars(1)),
    );
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({"idempotency_key": "invalid-timeout-key"});

    for _ in 0..2 {
        let event_start = b.events().len();
        let error = b
            .invoke(&token, TaskId::new(1), args.clone())
            .await
            .unwrap_err();
        assert!(matches!(error, BrokerError::InvalidTimeout), "{error}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(grant.calls_used(), 0);
        assert_eq!(grant.cost_spent(), Money::ZERO);

        let entries = b.events().entries();
        let invocation = entries[event_start..]
            .iter()
            .find_map(|entry| match &entry.event {
                Event::CapabilityRequested { invocation, .. } => Some(*invocation),
                _ => None,
            })
            .expect("invalid timeout has a request event");
        assert!(entries[event_start..].iter().any(|entry| matches!(
            &entry.event,
            Event::InvocationDenied {
                invocation: denied,
                reason,
            } if *denied == invocation && reason.contains("timeout")
        )));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_deadline_prevents_provider_entry() {
    let (b, store) = ReservedCommitStore::broker(Duration::from_millis(25));
    let cp = ControlPlane::new(&b);
    let provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "deadline-before-entry",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    )
    .with_costs(Money::from_dollars(1), Money::from_dollars(1));
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({"idempotency_key": "deadline-before-entry-key"});

    let reserved = store.arm();
    let caller = {
        let b = b.clone();
        let args = args.clone();
        tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
    };
    let invocation = reserved.wait_for_reserved_commit();
    tokio::time::sleep(Duration::from_millis(75)).await;
    reserved.release();

    let error = caller.await.unwrap().unwrap_err();
    assert!(
        matches!(error, BrokerError::Provider(CallError::Deadline)),
        "expired invocation entered the provider: {error:?}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(grant.calls_used(), 1);
    assert_eq!(grant.cost_spent(), Money::ZERO);
    let stored = store
        .read(
            agent9_store::Namespace::Invocations,
            &invocation.get().to_be_bytes(),
        )
        .unwrap()
        .expect("expired invocation has a durable record");
    let stored: InvocationRecord = serde_json::from_slice(&stored).unwrap();
    assert_eq!(stored.stage, InvocationStage::Completed);
    assert_eq!(
        stored.terminal,
        Some(agent9_types::TerminalState::Cancelled)
    );
    assert!(
        store
            .entries(agent9_store::Namespace::Idempotency)
            .unwrap()
            .is_empty()
    );
    let stored_grant = store
        .read(
            agent9_store::Namespace::Grants,
            &grant.id().get().to_be_bytes(),
        )
        .unwrap()
        .expect("cleanup commits the grant snapshot");
    let stored_grant: agent9_grant::GrantSnapshot = serde_json::from_slice(&stored_grant).unwrap();
    assert_eq!(stored_grant.calls_used, 1);
    assert_eq!(stored_grant.cost_spent, Money::ZERO);
    let entries = b.events().entries();
    assert!(entries.iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationFailed {
            invocation: failed,
            terminal: agent9_types::TerminalState::Cancelled,
            error,
        } if *failed == invocation && error.contains("deadline")
    )));
    assert!(!entries.iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationDenied {
            invocation: denied,
            ..
        } if *denied == invocation
    )));
    assert!(!entries.iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationStarted {
            invocation: started,
        } if *started == invocation
    )));

    b.invoke(
        &token,
        TaskId::new(1),
        serde_json::json!({"idempotency_key": "valid-deadline-key"}),
    )
    .await
    .expect("a valid deadline still permits provider execution");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_deadline_cleanup_failure_preserves_in_flight_state() {
    let (b, store) = ReservedCommitStore::broker(Duration::from_millis(25));
    let cp = ControlPlane::new(&b);
    let provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "deadline-cleanup-failure",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    )
    .with_costs(Money::from_dollars(1), Money::from_dollars(1));
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({"idempotency_key": "deadline-cleanup-failure-key"});
    store.fail_pre_start_cleanup();

    let reserved = store.arm();
    let caller = {
        let b = b.clone();
        let args = args.clone();
        tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
    };
    let invocation = reserved.wait_for_reserved_commit();
    tokio::time::sleep(Duration::from_millis(75)).await;
    reserved.release();

    let error = caller.await.unwrap().unwrap_err();
    assert!(
        matches!(
            error,
            BrokerError::Event(agent9_event::EventError::Storage(_))
        ),
        "cleanup failure lost its event taxonomy: {error:?}"
    );
    assert!(
        std::error::Error::source(&error).is_some(),
        "cleanup event error lost its source: {error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("injected pre-start cleanup failure")
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(grant.calls_used(), 1);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));

    let stored = store
        .read(
            agent9_store::Namespace::Invocations,
            &invocation.get().to_be_bytes(),
        )
        .unwrap()
        .expect("failed cleanup preserves the authorized record");
    let stored: InvocationRecord = serde_json::from_slice(&stored).unwrap();
    assert_eq!(stored.stage, InvocationStage::Reserved);
    assert_eq!(stored.terminal, None);
    let keys: Vec<_> = store
        .entries(agent9_store::Namespace::Idempotency)
        .unwrap()
        .into_iter()
        .filter_map(|(_, value)| {
            let record: serde_json::Value = serde_json::from_slice(&value).unwrap();
            (record["invocation"] == serde_json::to_value(invocation).unwrap()).then_some(record)
        })
        .collect();
    assert_eq!(keys.len(), 1, "durable InFlight key must be retained");
    assert_eq!(keys[0]["outcome"], "InFlight");

    let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap_err();
    assert!(matches!(replay, BrokerError::IdempotencyInFlight));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationStarted {
            invocation: started,
        } if *started == invocation
    )));
}

#[derive(Clone, Copy)]
enum AbortTrigger {
    Cancellation,
    Deadline,
}

async fn assert_aborted_started_provider_is_unknown(trigger: AbortTrigger) {
    let b = broker();
    let b = match trigger {
        AbortTrigger::Cancellation => b,
        AbortTrigger::Deadline => Arc::new(
            Broker::new(EventLog::new(), ArtifactStore::new())
                .with_timeout(Duration::from_millis(25)),
        ),
    };
    let cp = ControlPlane::new(&b);
    let (provider, started, _release) = CountingProvider::blocking(b.ids().capability().unwrap());
    let provider = provider.with_costs(Money::from_dollars(2), Money::ZERO);
    let external_effects = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let key = match trigger {
        AbortTrigger::Cancellation => "abort-cancellation",
        AbortTrigger::Deadline => "abort-deadline",
    };
    let args = serde_json::json!({"idempotency_key": key});
    let caller = {
        let b = b.clone();
        let args = args.clone();
        tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
    };
    started.notified().await;
    let invocation = requested_invocation(&b, grant.id()).await;
    assert_eq!(
        external_effects.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    match trigger {
        AbortTrigger::Cancellation => b.cancel_in_flight(grant.id()),
        AbortTrigger::Deadline => {
            tokio::time::advance(Duration::from_millis(50)).await;
            tokio::task::yield_now().await;
        }
    }
    let error = tokio::time::timeout(Duration::from_secs(1), caller)
        .await
        .expect("aborted provider invocation settles")
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, BrokerError::Provider(CallError::Unknown(_))),
        "aborted external effect was reported as definite: {error:?}"
    );
    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationFailed {
            invocation: failed,
            terminal: agent9_types::TerminalState::Unknown,
            ..
        } if *failed == invocation
    )));

    let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap_err();
    assert!(
        matches!(replay, BrokerError::Provider(CallError::Unknown(_))),
        "keyed replay lost the unknown outcome: {replay:?}"
    );
    assert_eq!(
        external_effects.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
}

#[tokio::test]
async fn aborted_started_provider_is_unknown() {
    assert_aborted_started_provider_is_unknown(AbortTrigger::Cancellation).await;
}

#[tokio::test(start_paused = true)]
async fn aborted_started_provider_is_unknown_on_deadline() {
    assert_aborted_started_provider_is_unknown(AbortTrigger::Deadline).await;
}

#[tokio::test]
async fn provider_returned_cancellation_remains_cancelled() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let mut provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "provider-cancelled",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    );
    provider.error = Some(CallError::Cancelled);
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant, TaskId::new(1))
        .unwrap()
        .token_bytes();

    let error = b
        .invoke(
            &token,
            TaskId::new(1),
            serde_json::json!({"idempotency_key": "provider-cancelled-key"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, BrokerError::Provider(CallError::Cancelled)));
}

#[tokio::test]
async fn provider_cannot_forge_progress_attribution() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let target = b
        .register(Arc::new(ProgressForgeryProvider::new(
            b.ids().capability().unwrap(),
        )))
        .unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    b.invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap();
    let invocation = requested_invocation(&b, grant.id()).await;
    let entries = b.events().entries();
    let progress: Vec<_> = entries
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::InvocationProgress { invocation, note } => Some((*invocation, note)),
            _ => None,
        })
        .collect();
    assert_eq!(progress.len(), 1);
    assert_eq!(progress[0].0, invocation);
    assert_eq!(progress[0].1, "provider-controlled progress");
}

#[tokio::test(flavor = "current_thread")]
async fn completed_provider_result_wins_cancellation() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (provider, started, release) = CountingProvider::blocking(b.ids().capability().unwrap());
    let provider = provider.with_costs(Money::from_dollars(1), Money::from_dollars(2));
    let (provider, completed) = provider.with_completion_witness();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let caller = {
        let b = b.clone();
        tokio::spawn(async move {
            b.invoke(
                &token,
                TaskId::new(1),
                serde_json::json!({"idempotency_key": "complete-cancel"}),
            )
            .await
        })
    };
    started.notified().await;
    release.notify_one();
    completed.await.expect("provider reports completion");
    tokio::task::yield_now().await;
    b.cancel_in_flight(grant.id());

    let output = caller
        .await
        .unwrap()
        .expect("completed provider output wins cancellation");
    assert_eq!(output.cost, Money::from_dollars(2));
    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
    assert!(b.events().entries().iter().any(|entry| matches!(
        entry.event,
        Event::InvocationSucceeded {
            terminal: agent9_types::TerminalState::Succeeded,
            ..
        }
    )));
}

#[tokio::test(flavor = "current_thread")]
async fn completed_provider_error_wins_cancellation() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (mut provider, started, release) =
        CountingProvider::blocking(b.ids().capability().unwrap());
    provider.error = Some(CallError::Provider("completed provider error".into()));
    let (provider, completed) = provider.with_completion_witness();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let caller = {
        let b = b.clone();
        tokio::spawn(async move {
            b.invoke(
                &token,
                TaskId::new(1),
                serde_json::json!({"idempotency_key": "error-cancel"}),
            )
            .await
        })
    };
    started.notified().await;
    release.notify_one();
    completed.await.expect("provider reports completion");
    tokio::task::yield_now().await;
    b.cancel_in_flight(grant.id());

    let error = caller.await.unwrap().unwrap_err();
    assert_eq!(
        error,
        BrokerError::Provider(CallError::Provider("completed provider error".into()))
    );
    assert_eq!(grant.cost_spent(), Money::ZERO);
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationFailed { terminal, error, .. }
            if *terminal == agent9_types::TerminalState::Failed
                && error.contains("completed provider error")
    )));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn completed_provider_result_wins_deadline() {
    let b = Arc::new(
        Broker::new(EventLog::new(), ArtifactStore::new()).with_timeout(Duration::from_secs(1)),
    );
    let cp = ControlPlane::new(&b);
    let mut provider_sleep = Box::pin(tokio::time::sleep(Duration::from_secs(1)));
    tokio::select! {
        biased;
        _ = &mut provider_sleep => panic!("provider timer finished before invocation"),
        _ = std::future::ready(()) => {}
    }
    let (provider, started) =
        DeadlineCompletionProvider::new(b.ids().capability().unwrap(), provider_sleep);
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let caller = {
        let b = b.clone();
        tokio::spawn(async move {
            b.invoke(
                &token,
                TaskId::new(1),
                serde_json::json!({"idempotency_key": "complete-deadline"}),
            )
            .await
        })
    };
    started.notified().await;
    tokio::time::advance(Duration::from_secs(1)).await;

    let output = caller
        .await
        .unwrap()
        .expect("completed provider output wins deadline");
    assert_eq!(output.cost, Money::from_dollars(2));
    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
}

#[tokio::test]
async fn retained_progress_context_does_not_block_settlement() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (provider, retained) = RetainedProgressProvider::new(b.ids().capability().unwrap());
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    let output = tokio::time::timeout(
        Duration::from_secs(1),
        b.invoke(&token, TaskId::new(1), serde_json::json!({})),
    )
    .await
    .expect("retained progress sender cannot block settlement")
    .unwrap();
    assert_eq!(output.cost, Money::from_dollars(1));
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));
    assert!(
        retained
            .lock()
            .expect("retained context poisoned")
            .is_some()
    );
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationProgress { note, .. } if note == "buffered before return"
    )));
    assert!(b.events().entries().iter().any(|entry| matches!(
        entry.event,
        Event::InvocationSucceeded {
            terminal: agent9_types::TerminalState::Succeeded,
            ..
        }
    )));
}

#[tokio::test]
async fn caller_abandonment_settles_actual_cost() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let capability = b.ids().capability().unwrap();
    let (provider, started, release) = CountingProvider::blocking(capability);
    let provider = provider.with_costs(Money::from_dollars(1), Money::from_dollars(2));
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({
        "request": "abandoned",
        "idempotency_key": "abandoned-key",
    });

    let caller = {
        let b = b.clone();
        let args = args.clone();
        tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
    };
    started.notified().await;
    let invocation = b
        .events()
        .entries()
        .iter()
        .find_map(|entry| match &entry.event {
            Event::CapabilityRequested {
                invocation,
                grant: requested_grant,
                ..
            } if *requested_grant == grant.id() => Some(*invocation),
            _ => None,
        })
        .expect("started provider has a request event");
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    release.notify_one();

    let events = b.events().clone();
    tokio::time::timeout(Duration::from_secs(5), async move {
        loop {
            let terminated = events.entries().iter().any(|entry| match &entry.event {
                Event::InvocationSucceeded {
                    invocation: settled,
                    ..
                }
                | Event::InvocationFailed {
                    invocation: settled,
                    ..
                } => *settled == invocation,
                _ => false,
            });
            if terminated {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("abandoned invocation reaches a terminal event");

    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
    let replay = b
        .invoke(&token, TaskId::new(1), args)
        .await
        .expect("idempotency record contains the completed output");
    assert_eq!(replay.value["calls"], 1);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let entries = b.events().entries();
    let terminal: Vec<_> = entries
        .iter()
        .filter(|entry| match &entry.event {
            Event::InvocationSucceeded {
                invocation: settled,
                ..
            }
            | Event::InvocationFailed {
                invocation: settled,
                ..
            } => *settled == invocation,
            _ => false,
        })
        .collect();
    assert_eq!(terminal.len(), 1, "terminal events: {terminal:?}");
    assert!(matches!(
        terminal[0].event,
        Event::InvocationSucceeded {
            terminal: agent9_types::TerminalState::Succeeded,
            ..
        }
    ));
}

#[tokio::test]
async fn budget_denial_does_not_poison_idempotency() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let provider = Arc::new(
        CountingProvider::new(
            b.ids().capability().unwrap(),
            "budget-retry",
            agent9_types::ApprovalRequirement::Never,
            agent9_types::IdempotencySemantics::KeyRequired,
        )
        .with_costs(Money::from_dollars(1), Money::from_dollars(1)),
    );
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let parent = cp
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(Some(100), Some(Money::from_dollars(1)), 1),
        )
        .unwrap();
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(10),
                max_cost: Some(Money::from_dollars(1)),
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let token = *cp
        .issue_cap(target, child.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({
        "request": "retry-after-budget",
        "idempotency_key": "budget-key",
    });
    let held = parent.reserve(Money::from_dollars(1)).unwrap();

    let denied = b
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(denied, BrokerError::Denied(ref reason) if reason.contains("cost budget")),
        "{denied}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(child.cost_spent(), Money::ZERO);

    held.release();
    let output = b
        .invoke(&token, TaskId::new(1), args)
        .await
        .expect("released budget permits the same idempotency key");
    assert_eq!(output.value["source"], "budget-retry");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(child.cost_spent(), Money::from_dollars(1));
    assert_eq!(parent.cost_spent(), Money::from_dollars(1));
}

#[tokio::test]
async fn cancellation_is_grant_scoped() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (provider_a, started_a, release_a) =
        CountingProvider::blocking(b.ids().capability().unwrap());
    let (provider_b, started_b, release_b) =
        CountingProvider::blocking(b.ids().capability().unwrap());
    let target_a = b.register(Arc::new(provider_a)).unwrap();
    let target_b = b.register(Arc::new(provider_b)).unwrap();
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let request = |principal| DelegationRequest {
        principal,
        rights: Rights::INVOKE,
        expires_at: in_seconds(60),
        max_calls: Some(10),
        max_cost: Some(Money::from_dollars(1)),
        argument_schema: None,
        scopes: vec![],
    };
    let grant_a = cp.delegate(&parent, request(PrincipalId::new(2))).unwrap();
    let grant_b = cp.delegate(&parent, request(PrincipalId::new(3))).unwrap();
    let token_a = *cp
        .issue_cap(target_a, grant_a.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let token_b = *cp
        .issue_cap(target_b, grant_b, TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({"idempotency_key": "cancel-scope"});

    let call_a = {
        let b = b.clone();
        let args = args.clone();
        tokio::spawn(async move { b.invoke(&token_a, TaskId::new(1), args).await })
    };
    let call_b = {
        let b = b.clone();
        tokio::spawn(async move { b.invoke(&token_b, TaskId::new(1), args).await })
    };
    started_a.notified().await;
    started_b.notified().await;

    b.cancel_in_flight(grant_a.id());
    let cancelled = call_a.await.unwrap();
    assert!(
        matches!(cancelled, Err(BrokerError::Provider(CallError::Unknown(_)))),
        "{cancelled:?}"
    );

    release_b.notify_one();
    let sibling = call_b
        .await
        .unwrap()
        .expect("sibling grant remains runnable");
    assert_eq!(sibling.value["source"], "blocking");

    let retry_a = {
        let b = b.clone();
        tokio::spawn(async move {
            b.invoke(
                &token_a,
                TaskId::new(1),
                serde_json::json!({"idempotency_key": "cancel-retry"}),
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(1), started_a.notified())
        .await
        .expect("retry provider starts");
    release_a.notify_one();
    let retry = tokio::time::timeout(Duration::from_secs(1), retry_a)
        .await
        .expect("retry invocation finishes")
        .unwrap()
        .expect("in-flight cancellation does not poison the grant");
    assert_eq!(retry.value["source"], "blocking");

    let ancestor_call = {
        let b = b.clone();
        tokio::spawn(async move {
            b.invoke(
                &token_a,
                TaskId::new(1),
                serde_json::json!({"idempotency_key": "ancestor-revoke"}),
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(1), started_a.notified())
        .await
        .expect("ancestor-cancelled provider starts");
    cp.revoke(&parent).unwrap();
    let ancestor_cancelled = tokio::time::timeout(Duration::from_secs(1), ancestor_call)
        .await
        .expect("ancestor cancellation finishes")
        .unwrap();
    assert!(
        matches!(
            ancestor_cancelled,
            Err(BrokerError::Provider(CallError::Unknown(_)))
        ),
        "{ancestor_cancelled:?}"
    );
}

#[tokio::test]
async fn invalid_grant_schema_returns_error() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let provider = Arc::new(
        CountingProvider::new(
            b.ids().capability().unwrap(),
            "invalid-schema",
            agent9_types::ApprovalRequirement::Never,
            agent9_types::IdempotencySemantics::None,
        )
        .with_costs(Money::from_dollars(1), Money::from_dollars(1)),
    );
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let schemas = [
        serde_json::json!({"type": 42}),
        serde_json::json!({"$ref": "#/$defs/missing"}),
    ];

    for (index, schema) in schemas.into_iter().enumerate() {
        let child = cp
            .delegate(
                &parent,
                DelegationRequest {
                    principal: PrincipalId::new(10 + index as u64),
                    rights: Rights::INVOKE,
                    expires_at: in_seconds(60),
                    max_calls: Some(10),
                    max_cost: Some(Money::from_dollars(1)),
                    argument_schema: Some(serde_json::from_value(schema).unwrap()),
                    scopes: vec![],
                },
            )
            .unwrap();
        let token = *cp
            .issue_cap(target, child.clone(), TaskId::new(1))
            .unwrap()
            .token_bytes();
        let event_start = b.events().len();

        let error = b
            .invoke(&token, TaskId::new(1), serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(error, BrokerError::InvalidGrantSchema(_)),
            "{error}"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(child.calls_used(), 0);
        assert_eq!(child.cost_spent(), Money::ZERO);
        assert_eq!(parent.calls_used(), 0);
        assert_eq!(parent.cost_spent(), Money::ZERO);

        let entries = b.events().entries();
        let invocation = entries[event_start..]
            .iter()
            .find_map(|entry| match &entry.event {
                Event::CapabilityRequested {
                    invocation,
                    grant,
                    task,
                    ..
                } if *grant == child.id() && *task == TaskId::new(1) => Some(*invocation),
                _ => None,
            })
            .expect("invalid schema has a request event");
        assert!(entries[event_start..].iter().any(|entry| matches!(
            &entry.event,
            Event::InvocationDenied {
                invocation: denied,
                reason,
            } if *denied == invocation && reason.contains("invalid grant schema")
        )));
    }
}

#[tokio::test]
async fn early_denials_have_request_lineage() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let provider = Arc::new(CountingProvider::new(
        b.ids().capability().unwrap(),
        "early-denial",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    ));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let request = |principal| DelegationRequest {
        principal,
        rights: Rights::INVOKE,
        expires_at: in_seconds(60),
        max_calls: Some(1),
        max_cost: Some(Money::from_dollars(1)),
        argument_schema: None,
        scopes: vec![],
    };
    let revoked = cp.delegate(&parent, request(PrincipalId::new(2))).unwrap();
    let exhausted = cp.delegate(&parent, request(PrincipalId::new(3))).unwrap();
    let task = TaskId::new(7);
    let revoked_token = *cp
        .issue_cap(target, revoked.clone(), task)
        .unwrap()
        .token_bytes();
    let exhausted_token = *cp
        .issue_cap(target, exhausted.clone(), task)
        .unwrap()
        .token_bytes();

    cp.revoke(&revoked).unwrap();
    let revoked_start = b.events().len();
    let revoked_error = b
        .invoke(&revoked_token, task, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(revoked_error, BrokerError::Denied(ref reason) if reason.contains("revoked")),
        "{revoked_error}"
    );

    b.invoke(&exhausted_token, task, serde_json::json!({}))
        .await
        .unwrap();
    let exhausted_start = b.events().len();
    let exhausted_error = b
        .invoke(&exhausted_token, task, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(exhausted_error, BrokerError::Denied(ref reason) if reason.contains("call budget")),
        "{exhausted_error}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let entries = b.events().entries();
    let assert_lineage = |event_start: usize, grant: GrantId, reason: &str| {
        let events = &entries[event_start..];
        let invocation = events
            .iter()
            .find_map(|entry| match &entry.event {
                Event::InvocationDenied {
                    invocation,
                    reason: actual,
                } if actual.contains(reason) => Some(*invocation),
                _ => None,
            })
            .expect("denial event exists");
        assert!(
            events.iter().any(|entry| matches!(
                &entry.event,
                Event::CapabilityRequested {
                    invocation: requested,
                    grant: requested_grant,
                    task: requested_task,
                    ..
                } if *requested == invocation
                    && *requested_grant == grant
                    && *requested_task == task
            )),
            "denial {invocation:?} lacks request lineage for {grant:?} and {task:?}"
        );
    };
    assert_lineage(revoked_start, revoked.id(), "revoked");
    assert_lineage(exhausted_start, exhausted.id(), "call budget");
}

/// Bonus: idempotency key replay returns the recorded outcome and emits a
/// terminal event without re-executing.
#[tokio::test]
async fn idempotency_key_replays_outcome() {
    let b = broker();
    let capability = b.ids().capability().unwrap();
    let target = b.register(deploy(capability)).unwrap();
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, g.clone(), TaskId::new(1))
        .unwrap();
    let task = TaskId::new(1);
    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "dup-1",
    });
    // Approve once.
    let digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();
    b.grant_approval(
        g.principal(),
        vec![g.id()],
        capability,
        "0.1.0".into(),
        digest,
        Duration::from_secs(60),
        PrincipalId::new(99),
    )
    .unwrap();
    let first = b
        .invoke(cap.token_bytes(), task, args.clone())
        .await
        .unwrap();
    // Same key, grant, capability, and request: replay, no second execution.
    let second = b.invoke(cap.token_bytes(), task, args).await.unwrap();
    assert_eq!(first.value, second.value);

    let entries = b.events().entries();
    let requested: Vec<_> = entries
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::CapabilityRequested { invocation, .. } => Some(*invocation),
            _ => None,
        })
        .collect();
    assert_eq!(requested.len(), 2);
    assert_ne!(requested[0], requested[1]);
    for invocation in requested {
        assert!(entries.iter().any(|entry| matches!(
            &entry.event,
            Event::InvocationSucceeded {
                invocation: completed,
                terminal: agent9_types::TerminalState::Succeeded,
            } if *completed == invocation
        )));
    }
}

#[tokio::test]
async fn idempotency_replays_structured_unknown() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let provider = Arc::new(CountingProvider::unknown(b.ids().capability().unwrap()));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap = cp.issue_cap(target, grant, TaskId::new(1)).unwrap();
    let args = serde_json::json!({
        "request": "original",
        "idempotency_key": "unknown-key",
    });
    let expected = BrokerError::Provider(CallError::Unknown("ambiguous commit".into()));

    let first = b
        .invoke(cap.token_bytes(), TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert_eq!(first, expected);
    let replay = b
        .invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .unwrap_err();
    assert_eq!(replay, expected);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let entries = b.events().entries();
    let requested: Vec<_> = entries
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::CapabilityRequested { invocation, .. } => Some(*invocation),
            _ => None,
        })
        .collect();
    assert_eq!(requested.len(), 2);
    assert_ne!(requested[0], requested[1]);
    for invocation in requested {
        assert!(entries.iter().any(|entry| matches!(
            &entry.event,
            Event::InvocationFailed {
                invocation: failed,
                terminal: agent9_types::TerminalState::Unknown,
                error,
            } if *failed == invocation && error.contains("ambiguous commit")
        )));
    }
}

#[tokio::test]
async fn idempotency_replays_failed_terminal_audit() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let mut provider = CountingProvider::new(
        b.ids().capability().unwrap(),
        "failed-replay",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    );
    provider.error = Some(CallError::Provider("recorded failure".into()));
    let calls = provider.calls.clone();
    let target = b.register(Arc::new(provider)).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *cp
        .issue_cap(target, grant, TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({"idempotency_key": "failed-replay-key"});
    let expected = BrokerError::Provider(CallError::Provider("recorded failure".into()));

    let original = b
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert_eq!(original, expected);
    let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap_err();
    assert_eq!(replay, expected);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let entries = b.events().entries();
    let requested: Vec<_> = entries
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::CapabilityRequested { invocation, .. } => Some(*invocation),
            _ => None,
        })
        .collect();
    assert_eq!(requested.len(), 2);
    assert_ne!(requested[0], requested[1]);
    for invocation in requested {
        assert!(entries.iter().any(|entry| matches!(
            &entry.event,
            Event::InvocationFailed {
                invocation: failed,
                terminal: agent9_types::TerminalState::Failed,
                error,
            } if *failed == invocation && error.contains("recorded failure")
        )));
    }
}

#[tokio::test]
async fn successful_replay_allowed_after_call_and_cost_exhaustion() {
    for exhausted in ["calls", "cost"] {
        let b = broker();
        let cp = ControlPlane::new(&b);
        let provider = Arc::new(
            CountingProvider::new(
                b.ids().capability().unwrap(),
                "exhausted-success",
                agent9_types::ApprovalRequirement::Never,
                agent9_types::IdempotencySemantics::KeyRequired,
            )
            .with_costs(Money::from_dollars(1), Money::from_dollars(1)),
        );
        let calls = provider.calls.clone();
        let target = b.register(provider).unwrap();
        let (max_calls, max_cost) = match exhausted {
            "calls" => (Some(1), Some(Money::from_dollars(10))),
            "cost" => (Some(10), Some(Money::from_dollars(1))),
            _ => unreachable!(),
        };
        let grant = cp
            .issue_grant(
                PrincipalId::new(1),
                Rights::INVOKE,
                limits(max_calls, max_cost, 0),
            )
            .unwrap();
        let token = *cp
            .issue_cap(target, grant.clone(), TaskId::new(1))
            .unwrap()
            .token_bytes();
        let args = serde_json::json!({"idempotency_key": exhausted});

        let first = b
            .invoke(&token, TaskId::new(1), args.clone())
            .await
            .unwrap();
        assert_eq!(grant.calls_used(), 1);
        assert_eq!(grant.cost_spent(), Money::from_dollars(1));
        let replay = b
            .invoke(&token, TaskId::new(1), args)
            .await
            .unwrap_or_else(|error| panic!("{exhausted} replay denied: {error:?}"));
        assert_eq!(replay.value, first.value);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(grant.calls_used(), 1);
        assert_eq!(grant.cost_spent(), Money::from_dollars(1));
    }
}

#[tokio::test]
async fn unknown_replay_allowed_after_call_and_cost_exhaustion() {
    for exhausted in ["calls", "cost"] {
        let b = broker();
        let cp = ControlPlane::new(&b);
        let provider = Arc::new(
            CountingProvider::unknown(b.ids().capability().unwrap())
                .with_costs(Money::from_dollars(1), Money::from_dollars(1)),
        );
        let calls = provider.calls.clone();
        let target = b.register(provider).unwrap();
        let (max_calls, max_cost) = match exhausted {
            "calls" => (Some(1), Some(Money::from_dollars(10))),
            "cost" => (Some(10), Some(Money::from_dollars(1))),
            _ => unreachable!(),
        };
        let grant = cp
            .issue_grant(
                PrincipalId::new(1),
                Rights::INVOKE,
                limits(max_calls, max_cost, 0),
            )
            .unwrap();
        let token = *cp
            .issue_cap(target, grant.clone(), TaskId::new(1))
            .unwrap()
            .token_bytes();
        let args = serde_json::json!({"idempotency_key": exhausted});
        let expected = BrokerError::Provider(CallError::Unknown("ambiguous commit".into()));

        let first = b
            .invoke(&token, TaskId::new(1), args.clone())
            .await
            .unwrap_err();
        assert_eq!(first, expected);
        assert_eq!(grant.calls_used(), 1);
        assert_eq!(grant.cost_spent(), Money::from_dollars(1));
        let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap_err();
        assert_eq!(replay, expected, "{exhausted} replay");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(grant.calls_used(), 1);
        assert_eq!(grant.cost_spent(), Money::from_dollars(1));
    }
}

#[tokio::test]
async fn idempotency_in_flight_and_conflict_preserve_record_and_audit() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let capability = b.ids().capability().unwrap();
    let (provider, started, release) = CountingProvider::blocking(capability);
    let provider = Arc::new(provider);
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap = cp.issue_cap(target, grant, TaskId::new(1)).unwrap();
    let token = *cap.token_bytes();
    let args = serde_json::json!({
        "request": "original",
        "idempotency_key": "concurrent-key",
    });
    let matching_digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();

    let original = {
        let b = b.clone();
        let args = args.clone();
        tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
    };
    started.notified().await;
    let event_start = b.events().len();

    let in_flight = b
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap_err();
    assert!(matches!(in_flight, BrokerError::IdempotencyInFlight));

    let altered = serde_json::json!({
        "request": "altered",
        "idempotency_key": "concurrent-key",
    });
    let altered_digest = Broker::request_digest(capability, "0.1.0", &altered).unwrap();
    let conflict = b.invoke(&token, TaskId::new(1), altered).await.unwrap_err();
    assert!(matches!(conflict, BrokerError::IdempotencyConflict));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let entries = b.events().entries();
    let audit_events = &entries[event_start..];
    let assert_denied = |digest: &str, expected_reason: &str| {
        let requested = audit_events
            .iter()
            .find_map(|entry| match &entry.event {
                Event::CapabilityRequested {
                    invocation,
                    request_digest,
                    ..
                } if request_digest.as_str() == digest => Some(*invocation),
                _ => None,
            })
            .expect("idempotency rejection has a request event");
        assert!(
            audit_events.iter().any(|entry| matches!(
                &entry.event,
                Event::InvocationDenied { invocation, reason }
                    if *invocation == requested && reason.contains(expected_reason)
            )),
            "request {requested:?} has no matching denial"
        );
    };
    assert_denied(&matching_digest, "in flight");
    assert_denied(&altered_digest, "conflicts");

    release.notify_one();
    let original = original.await.unwrap().unwrap();
    assert_eq!(original.value["source"], "blocking");
    let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap();
    assert_eq!(replay.value, original.value);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn idempotency_does_not_cross_capabilities_or_requests() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let task = TaskId::new(1);
    let capability_a = b.ids().capability().unwrap();
    let capability_b = b.ids().capability().unwrap();
    let provider_a = Arc::new(CountingProvider::new(
        capability_a,
        "idempotency-a",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    ));
    let provider_b = Arc::new(CountingProvider::new(
        capability_b,
        "idempotency-b",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    ));
    let calls_a = provider_a.calls.clone();
    let calls_b = provider_b.calls.clone();
    let target_a = b.register(provider_a).unwrap();
    let target_b = b.register(provider_b).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap_a = cp.issue_cap(target_a, grant.clone(), task).unwrap();
    let cap_b = cp.issue_cap(target_b, grant, task).unwrap();
    let args = serde_json::json!({
        "request": "original",
        "idempotency_key": "shared-key",
    });

    let first_a = b
        .invoke(cap_a.token_bytes(), task, args.clone())
        .await
        .unwrap();
    assert_eq!(first_a.value["source"], "idempotency-a");
    let first_b = b
        .invoke(cap_b.token_bytes(), task, args.clone())
        .await
        .unwrap();
    assert_eq!(first_b.value["source"], "idempotency-b");
    assert_eq!(calls_a.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(calls_b.load(std::sync::atomic::Ordering::SeqCst), 1);

    let altered = serde_json::json!({
        "request": "altered",
        "idempotency_key": "shared-key",
    });
    let err = b
        .invoke(cap_a.token_bytes(), task, altered)
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::IdempotencyConflict), "{err}");
    assert_eq!(calls_a.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(calls_b.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_sibling_invocations_cannot_overspend_parent() {
    let b = broker();
    let target = b
        .register(Arc::new(agent9_capability::TypedAdapter::new(
            b.ids().capability().unwrap(),
            DollarProvider,
        )))
        .unwrap();
    let cp = ControlPlane::new(&b);
    let parent = cp
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(Some(100), Some(Money::from_dollars(3)), 3),
        )
        .unwrap();
    let first = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(100),
                max_cost: Some(Money::from_dollars(3)),
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let second = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(3),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: Some(100),
                max_cost: Some(Money::from_dollars(3)),
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let first_token = *cp
        .issue_cap(target, first.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let second_token = *cp
        .issue_cap(target, second.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let tokens = [first_token, second_token];

    let handles: Vec<_> = (0..8)
        .map(|index| {
            let b = b.clone();
            let token = tokens[index % 2];
            tokio::spawn(async move {
                b.invoke(&token, TaskId::new(1), serde_json::json!({}))
                    .await
            })
        })
        .collect();
    let mut succeeded = 0;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            succeeded += 1;
        }
    }

    assert_eq!(succeeded, 3);
    assert_eq!(parent.cost_spent(), Money::from_dollars(3));
    assert_eq!(parent.calls_used(), 3);
    assert_eq!(first.calls_used() + second.calls_used(), 3);
}

#[tokio::test]
async fn parent_approval_does_not_authorize_child() {
    let b = broker();
    let capability = b.ids().capability().unwrap();
    let target = b.register(deploy(capability)).unwrap();
    let cp = ControlPlane::new(&b);
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let child = cp
        .delegate(
            &parent,
            DelegationRequest {
                principal: parent.principal(),
                rights: Rights::INVOKE,
                expires_at: in_seconds(60),
                max_calls: None,
                max_cost: None,
                argument_schema: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let child_cap = cp.issue_cap(target, child.clone(), TaskId::new(1)).unwrap();
    let task = TaskId::new(1);
    let staging = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "exact-chain"
    });

    let approval = b
        .grant_approval(
            parent.principal(),
            vec![parent.id()],
            capability,
            "0.1.0".into(),
            Broker::request_digest(capability, "0.1.0", &staging).unwrap(),
            Duration::from_secs(60),
            PrincipalId::new(99),
        )
        .unwrap();
    assert!(approval.get() > 0);
    let err = b
        .invoke(child_cap.token_bytes(), task, staging.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::ApprovalRequired(_)), "{err}");

    b.grant_approval(
        child.principal(),
        child.grant_chain(),
        capability,
        "0.1.0".into(),
        Broker::request_digest(capability, "0.1.0", &staging).unwrap(),
        Duration::from_secs(60),
        PrincipalId::new(99),
    )
    .unwrap();
    let out = b
        .invoke(child_cap.token_bytes(), task, staging)
        .await
        .unwrap();
    assert_eq!(out.value["deployed"], "billing-api");
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::CapabilityRequested { grant, .. } if *grant == child.id()
    )));
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::GrantDelegated { grant, parent: parent_id }
            if *grant == child.id() && *parent_id == parent.id()
    )));
}

fn parent_with_tools(
    b: &Broker,
) -> (
    Arc<agent9_grant::Grant>,
    Arc<agent9_namespace::NamespaceSnapshot>,
) {
    let editor = b.register(echo(b.ids().capability().unwrap())).unwrap();
    let deploy = b.register(deploy(b.ids().capability().unwrap())).unwrap();
    let parent = root_grant(b, Rights::INVOKE | Rights::MOUNT | Rights::DELEGATE);
    let cp = ControlPlane::new(b);
    let namespace = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            "/task/tools/editor",
            cp.issue_cap(editor, parent.clone(), TaskId::new(1))
                .unwrap(),
        )
        .unwrap()
        .mount_capability(
            "/task/tools/deploy",
            cp.issue_cap(deploy, parent.clone(), TaskId::new(1))
                .unwrap(),
        )
        .unwrap()
        .build();
    (parent, namespace)
}

fn selected(path: &str, rights: Rights) -> ChildMount {
    ChildMount {
        path: AgentPath::parse(path).unwrap(),
        delegation: DelegationRequest {
            principal: PrincipalId::new(2),
            rights,
            expires_at: in_seconds(60),
            max_calls: Some(1),
            max_cost: Some(Money::from_dollars(1)),
            argument_schema: None,
            scopes: vec![],
        },
    }
}

#[tokio::test]
async fn child_token_rejects_parent_task() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let capability = b.ids().capability().unwrap();
    let provider = Arc::new(CountingProvider::new(
        capability,
        "child",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::None,
    ));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE | Rights::MOUNT);
    let path = AgentPath::parse("/task/tools/editor").unwrap();
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            path.as_str(),
            cp.issue_cap(target, parent, TaskId::new(1)).unwrap(),
        )
        .unwrap()
        .build();
    let child_ns = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected(path.as_str(), Rights::INVOKE)],
        )
        .unwrap();
    let child_cap = match child_ns.resolve(&path) {
        Some(Mount::Capability(cap)) => cap,
        _ => panic!("child capability not mounted"),
    };
    let child_grant = child_cap.grant_id();
    let child_token = *child_cap.token_bytes();

    let err = b
        .invoke(&child_token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, BrokerError::Denied(ref reason) if reason.contains("task")),
        "{err}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let entries = b.events().entries();
    let requested = entries
        .iter()
        .find_map(|entry| match &entry.event {
            Event::CapabilityRequested {
                invocation,
                task: attempted_task,
                grant,
                capability: requested_capability,
                ..
            } if *attempted_task == TaskId::new(1)
                && *grant == child_grant
                && *requested_capability == capability =>
            {
                Some(*invocation)
            }
            _ => None,
        })
        .expect("task mismatch has a capability request event");
    assert!(entries.iter().any(|entry| matches!(
        &entry.event,
        Event::InvocationDenied { invocation, .. } if *invocation == requested
    )));
}

#[tokio::test]
async fn derived_namespace_limits_child_authority() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (parent, parent_ns) = parent_with_tools(&b);
    let editor_path = AgentPath::parse("/task/tools/editor").unwrap();
    let deploy_path = AgentPath::parse("/task/tools/deploy").unwrap();
    let child_ns = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected("/task/tools/editor", Rights::INVOKE)],
        )
        .unwrap();

    assert_eq!(child_ns.task(), TaskId::new(2));
    assert_eq!(parent_ns.task(), TaskId::new(1));
    assert_eq!(child_ns.generation(), 1);
    assert!(child_ns.resolve(&editor_path).is_some());
    assert!(child_ns.resolve(&deploy_path).is_none());
    assert!(parent_ns.resolve(&editor_path).is_some());
    assert!(parent_ns.resolve(&deploy_path).is_some());
    let child_cap = match child_ns.resolve(&editor_path) {
        Some(Mount::Capability(cap)) => cap,
        _ => panic!("child editor not mounted"),
    };
    let child_grant = child_cap.grant().clone();
    let child_token = *child_cap.token_bytes();

    let first = b
        .invoke(
            &child_token,
            TaskId::new(2),
            serde_json::json!({"message": "one"}),
        )
        .await
        .unwrap();
    assert_eq!(first.value["echoed"], "one");
    let second = b
        .invoke(
            &child_token,
            TaskId::new(2),
            serde_json::json!({"message": "two"}),
        )
        .await
        .unwrap_err();
    assert_eq!(second, BrokerError::Denied("call budget exhausted".into()));

    let revocation_start = b.events().len();
    cp.revoke(&parent).unwrap();
    assert!(child_grant.is_revoked());
    assert!(child_grant.cancellation().is_cancelled());
    let entries = b.events().entries();
    let revoked_grants: Vec<GrantId> = entries[revocation_start..]
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::GrantRevoked { grant } => Some(*grant),
            _ => None,
        })
        .collect();
    assert_eq!(revoked_grants, vec![parent.id(), child_grant.id()]);
    let revoked = b
        .invoke(
            &child_token,
            TaskId::new(2),
            serde_json::json!({"message": "three"}),
        )
        .await
        .unwrap_err();
    assert_eq!(revoked, BrokerError::Denied("grant is revoked".into()));
    assert!(b.events().entries().iter().any(|entry| matches!(
        &entry.event,
        Event::NamespaceConstructed { task, generation: 1 } if *task == TaskId::new(2)
    )));
}

#[test]
fn derivation_rejects_missing_and_duplicate_paths() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (_parent, parent_ns) = parent_with_tools(&b);
    let missing = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected("/task/tools/missing", Rights::INVOKE)],
        )
        .unwrap_err();
    assert!(matches!(missing, DeriveNamespaceError::MissingMount(_)));

    let duplicate = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[
                selected("/task/tools/editor", Rights::INVOKE),
                selected("/task/tools/editor", Rights::INVOKE),
            ],
        )
        .unwrap_err();
    assert!(matches!(
        duplicate,
        DeriveNamespaceError::Namespace(agent9_namespace::NamespaceError::Duplicate(_))
    ));
}

#[test]
fn failed_derivation_does_not_publish_partial_authority() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (parent, parent_ns) = parent_with_tools(&b);
    let event_start = b.events().len();
    let err = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[
                selected("/task/tools/editor", Rights::INVOKE),
                selected("/task/tools/deploy", Rights::INVOKE | Rights::WRITE),
            ],
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DeriveNamespaceError::Attenuation(agent9_grant::AttenuationError::RightsEscalation)
    ));

    let events = b.events().entries();
    let new_events = &events[event_start..];
    assert!(!new_events.iter().any(|entry| matches!(
        entry.event,
        Event::GrantDelegated { .. }
            | Event::GrantRevoked { .. }
            | Event::NamespaceConstructed { .. }
            | Event::NamespaceDerived { .. }
    )));
    assert!(new_events.iter().any(|entry| matches!(
        &entry.event,
        Event::NamespaceDerivationFailed { task, grants, .. }
            if *task == TaskId::new(2) && grants.is_empty()
    )));
    assert_eq!(parent.child_link_count(), 0);
}

#[test]
fn derivation_events_reconstruct_provenance() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let (_parent, parent_ns) = parent_with_tools(&b);
    let child_task = TaskId::new(2);
    let child_ns = cp
        .derive_namespace(
            &parent_ns,
            child_task,
            &[selected("/task/tools/editor", Rights::INVOKE)],
        )
        .unwrap();
    let child_grant = match child_ns.resolve(&AgentPath::parse("/task/tools/editor").unwrap()) {
        Some(Mount::Capability(cap)) => cap.grant_id(),
        _ => panic!("child capability not mounted"),
    };

    let second_parent = NamespaceBuilder::new(TaskId::new(1), Some(&parent_ns)).build();
    assert_eq!(second_parent.generation(), 2);
    let failed_task = TaskId::new(3);
    let error = cp
        .derive_namespace(
            &second_parent,
            failed_task,
            &[
                selected("/task/tools/editor", Rights::INVOKE),
                selected("/task/tools/deploy", Rights::INVOKE | Rights::WRITE),
            ],
        )
        .unwrap_err();
    assert!(matches!(
        error,
        DeriveNamespaceError::Attenuation(agent9_grant::AttenuationError::RightsEscalation)
    ));

    let entries = b.events().entries();
    assert!(entries.iter().any(|entry| matches!(
        &entry.event,
        Event::NamespaceDerived {
            task,
            generation,
            parent_task,
            parent_generation,
            grants,
        } if *task == child_task
            && *generation == child_ns.generation()
            && *parent_task == parent_ns.task()
            && *parent_generation == parent_ns.generation()
            && grants.as_slice() == [child_grant]
    )));

    assert!(entries.iter().any(|entry| matches!(
        &entry.event,
        Event::NamespaceDerivationFailed {
            task,
            parent_task,
            parent_generation,
            grants,
            error,
        } if *task == failed_task
            && *parent_task == second_parent.task()
            && *parent_generation == second_parent.generation()
            && grants.is_empty()
            && error.contains("rights")
    )));
    assert!(!entries.iter().any(|entry| matches!(
        &entry.event,
        Event::GrantDelegated { grant, .. } if *grant != child_grant
    )));
    assert!(!entries.iter().any(|entry| matches!(
        &entry.event,
        Event::GrantRevoked { grant } if *grant != child_grant
    )));
}

#[test]
fn delegation_and_revocation_events_are_ordered() {
    let b = broker();
    let cp = ControlPlane::new(&b);

    for index in 0..32 {
        let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
        let request = |principal| DelegationRequest {
            principal,
            rights: Rights::INVOKE,
            expires_at: in_seconds(60),
            max_calls: Some(1),
            max_cost: Some(Money::from_dollars(1)),
            argument_schema: None,
            scopes: vec![],
        };
        let event_start = b.events().len();
        let existing = cp.delegate(&parent, request(PrincipalId::new(2))).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let raced = std::thread::scope(|scope| {
            let delegate = {
                let b = b.clone();
                let parent = parent.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    ControlPlane::new(&b).delegate(&parent, request(PrincipalId::new(3)))
                })
            };
            let revoke = {
                let b = b.clone();
                let parent = parent.clone();
                scope.spawn(move || {
                    barrier.wait();
                    ControlPlane::new(&b).revoke(&parent).unwrap();
                })
            };
            revoke.join().unwrap();
            delegate.join().unwrap().ok()
        });

        assert!(existing.is_revoked());
        let mut expected = vec![existing.id()];
        if let Some(child) = raced {
            assert!(
                child.is_revoked(),
                "raced child survived revocation {index}"
            );
            expected.push(child.id());
        }
        let entries = b.events().entries();
        let events = &entries[event_start..];
        for grant in expected {
            let delegated = events
                .iter()
                .find_map(|entry| match &entry.event {
                    Event::GrantDelegated {
                        grant: delegated, ..
                    } if *delegated == grant => Some(entry.seq),
                    _ => None,
                })
                .expect("child delegation was logged");
            let revoked = events
                .iter()
                .find_map(|entry| match &entry.event {
                    Event::GrantRevoked { grant: revoked } if *revoked == grant => Some(entry.seq),
                    _ => None,
                })
                .expect("revoked child has a revocation event");
            assert!(
                delegated < revoked,
                "child {grant:?} revocation preceded delegation in race {index}"
            );
        }
    }
}

#[tokio::test]
async fn zero_estimate_provider_cannot_repeat_after_exhausting_budget() {
    let b = broker();
    let target = b
        .register(Arc::new(SurpriseCostProvider::new(
            b.ids().capability().unwrap(),
        )))
        .unwrap();
    let cp = ControlPlane::new(&b);
    let grant = cp
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(100), Some(Money::from_dollars(1)), 0),
        )
        .unwrap();
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    let first = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(first.value["ok"], true);
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));

    let err = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        BrokerError::Denied(ref reason) if reason.contains("cost budget exhausted")
    ));
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));
}

struct ForeignArtifactProvider {
    descriptor: Arc<agent9_types::Descriptor>,
    artifact: agent9_types::ArtifactId,
}

#[async_trait::async_trait]
impl agent9_capability::Capability for ForeignArtifactProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, CallError> {
        Ok(agent9_capability::Output {
            value: serde_json::json!({"source": "foreign-artifact"}),
            artifacts: vec![self.artifact],
            cost: Money::ZERO,
        })
    }
}

#[tokio::test]
async fn foreign_artifact_reference_is_unknown() {
    let b = broker();
    let foreign = b.artifacts().put(b"foreign".to_vec()).unwrap();
    let descriptor = Arc::new(agent9_types::Descriptor {
        id: b.ids().capability().unwrap(),
        version: "1.0.0".into(),
        input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
        output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
        effects: Default::default(),
        approval: agent9_types::ApprovalRequirement::Never,
        idempotency: agent9_types::IdempotencySemantics::None,
        declared_cost: Money::from_dollars(1),
    });
    let target = b
        .register(Arc::new(ForeignArtifactProvider {
            descriptor,
            artifact: foreign,
        }))
        .unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *ControlPlane::new(&b)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    let error = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();

    assert!(
        matches!(error, BrokerError::Provider(CallError::Unknown(_))),
        "{error}"
    );
    assert_eq!(grant.cost_spent(), Money::from_dollars(1));
    assert_eq!(grant.calls_used(), 1);
    assert!(!b.events().entries().iter().any(|entry| matches!(
        entry.event,
        Event::ArtifactCommitted { .. } | Event::InvocationSucceeded { .. }
    )));
}

struct RetainedArtifactProvider {
    descriptor: Arc<agent9_types::Descriptor>,
    retained: Arc<std::sync::Mutex<Option<agent9_capability::ScopedArtifactWriter>>>,
}

#[async_trait::async_trait]
impl agent9_capability::Capability for RetainedArtifactProvider {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(
        &self,
        _args: serde_json::Value,
        cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, CallError> {
        let artifact = cx.artifacts.put(b"before settlement".to_vec())?;
        *self.retained.lock().expect("retained writer poisoned") = Some(cx.artifacts.clone());
        Ok(agent9_capability::Output {
            value: serde_json::json!({"source": "retained-artifact"}),
            artifacts: vec![artifact],
            cost: Money::from_dollars(1),
        })
    }
}

#[tokio::test]
async fn retained_artifact_writer_closes_at_settlement() {
    let b = broker();
    let descriptor = Arc::new(agent9_types::Descriptor {
        id: b.ids().capability().unwrap(),
        version: "1.0.0".into(),
        input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
        output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
        effects: Default::default(),
        approval: agent9_types::ApprovalRequirement::Never,
        idempotency: agent9_types::IdempotencySemantics::None,
        declared_cost: Money::from_dollars(1),
    });
    let retained = Arc::new(std::sync::Mutex::new(None));
    let target = b
        .register(Arc::new(RetainedArtifactProvider {
            descriptor,
            retained: retained.clone(),
        }))
        .unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let token = *ControlPlane::new(&b)
        .issue_cap(target, grant, TaskId::new(1))
        .unwrap()
        .token_bytes();

    let output = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(output.artifacts.len(), 1);
    assert_eq!(
        b.artifacts().get(output.artifacts[0]).unwrap(),
        b"before settlement"
    );

    let retained = retained.lock().expect("retained writer poisoned");
    let writer = retained.as_ref().expect("provider retained its writer");
    assert!(writer.put(b"after settlement".to_vec()).is_err());
    let committed: Vec<_> = b
        .events()
        .entries()
        .iter()
        .filter_map(|entry| match entry.event {
            Event::ArtifactCommitted { artifact, .. } => Some(artifact),
            _ => None,
        })
        .collect();
    assert_eq!(committed, output.artifacts);
}

/// Swarm-final blocker: an approval is one-shot. The first invocation that
/// consumes it authorizes; a second identical invocation must be denied even
/// though the approval record still exists and has not expired.
#[tokio::test]
async fn approval_is_consumed_by_the_first_invocation() {
    let b = broker();
    let capability = b.ids().capability().unwrap();
    let provider = Arc::new(CountingProvider::new(
        capability,
        "one-shot-approval",
        agent9_types::ApprovalRequirement::Always,
        agent9_types::IdempotencySemantics::None,
    ));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let grant = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap();
    let args = serde_json::json!({"request": "one-shot-approval"});
    let digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();

    b.grant_approval(
        grant.principal(),
        vec![grant.id()],
        capability,
        "0.1.0".into(),
        digest,
        Duration::from_secs(60),
        PrincipalId::new(99),
    )
    .unwrap();

    let first = b
        .invoke(cap.token_bytes(), TaskId::new(1), args.clone())
        .await;
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Same principal, capability, digest, and a live approval: the approval
    // was consumed, so the second invocation must be refused.
    let second = b
        .invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .unwrap_err();
    assert!(
        matches!(second, BrokerError::ApprovalRequired(_)),
        "replayed approval must be denied, got {second}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Swarm-final blocker guard: the request digest is canonical and never
/// empty. It binds approvals and idempotency, so a serialization fallback
/// to an empty payload would silently collide distinct requests; the digest
/// must be stable across argument map order and distinct per capability and
/// version.
#[test]
fn request_digest_is_canonical_and_nonempty() {
    let capability = agent9_types::CapabilityId::new(42);
    let a = serde_json::json!({"b": 1, "a": 2});
    let b = serde_json::json!({"a": 2, "b": 1});
    let digest_a = Broker::request_digest(capability, "0.1.0", &a).unwrap();
    let digest_b = Broker::request_digest(capability, "0.1.0", &b).unwrap();
    assert_eq!(
        digest_a, digest_b,
        "digest must be canonical regardless of map order"
    );
    assert!(!digest_a.is_empty());
    assert_ne!(
        digest_a,
        Broker::request_digest(capability, "0.2.0", &a).unwrap()
    );
    assert_ne!(
        digest_a,
        Broker::request_digest(agent9_types::CapabilityId::new(43), "0.1.0", &a).unwrap()
    );
}

/// The durable idempotency reservation must be a compare-and-set: if a
/// competing writer claims the key between the broker's in-memory check and
/// the commit, the durable PutIfAbsent rejects the batch instead of silently
/// overwriting the other reservation. The invocation must fail safely and
/// the competing record must survive.
#[tokio::test]
async fn durable_idempotency_reservation_is_compare_and_set() {
    let capability = agent9_types::CapabilityId::new(31);
    // Key layout: grant id (8 BE) + capability id (8 BE) + "k1".
    let grant_id = 1u64;
    let competing_key = {
        let mut key = grant_id.to_be_bytes().to_vec();
        key.extend_from_slice(&capability.get().to_be_bytes());
        key.extend_from_slice(b"k1");
        key
    };
    let (b, store) = InjectedReservations::broker(Duration::from_secs(5), competing_key.clone());
    let provider = Arc::new(CountingProvider::new(
        capability,
        "cas-witness",
        agent9_types::ApprovalRequirement::Never,
        agent9_types::IdempotencySemantics::KeyRequired,
    ));
    let calls = provider.calls.clone();
    let target = b.register(provider).unwrap();
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, g.clone(), TaskId::new(1))
        .unwrap();

    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": "k1",
    });
    let err = b
        .invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .expect_err("a hijacked reservation must not execute");
    match &err {
        BrokerError::Event(agent9_event::EventError::Storage(
            agent9_store::StoreError::RecordExists { namespace, .. },
        ))
        | BrokerError::Storage(agent9_store::StoreError::RecordExists { namespace, .. }) => {
            assert_eq!(*namespace, agent9_store::Namespace::Idempotency);
        }
        other => panic!("expected a durable RecordExists failure, got {other:?}"),
    }
    // The competing record survived: the broker never clobbered it.
    assert!(
        store
            .read(agent9_store::Namespace::Idempotency, &competing_key)
            .expect("store reads")
            .is_some(),
        "competing reservation must survive the rejected batch"
    );
    // The provider never ran.
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// An over-long caller-supplied idempotency key is rejected outright instead
/// of being stored as a durable key or an unbounded in-memory entry.
#[tokio::test]
async fn oversized_idempotency_key_is_denied() {
    let b = broker();
    let capability = b.ids().capability().unwrap();
    let target = b.register(deploy(capability)).unwrap();
    let g = root_grant(&b, Rights::INVOKE);
    let cap = ControlPlane::new(&b)
        .issue_cap(target, g.clone(), TaskId::new(1))
        .unwrap();

    let long_key = "x".repeat(4097);
    let args = serde_json::json!({"idempotency_key": long_key});
    let err = b
        .invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .unwrap_err();
    match err {
        BrokerError::Denied(reason) => {
            assert!(reason.contains("idempotency key exceeds"), "{reason}")
        }
        other => panic!("expected Denied, got {other:?}"),
    }

    // A key exactly at the cap passes the length gate: it must reach the
    // approval stage (deploy is destructive), not be length-denied.
    let ok_key = "x".repeat(4096);
    let args = serde_json::json!({
        "application": "billing-api",
        "environment": "staging",
        "idempotency_key": ok_key,
    });
    let err = b
        .invoke(cap.token_bytes(), TaskId::new(1), args)
        .await
        .unwrap_err();
    assert!(
        matches!(err, BrokerError::ApprovalRequired(_)),
        "cap-length key must clear the length gate, got {err:?}"
    );
}

/// A provider that attests more than the grant's remaining budget must not
/// drive spending past max_cost: the reservation only checks the declared
/// figure, so settlement clamps the attested one. Declared $1 (fits the $2
/// budget), attested $10; spending must land exactly on the cap. (exploits-M2)
#[tokio::test]
async fn settlement_is_clamped_to_remaining_budget() {
    let b = broker();
    let target = b
        .register(Arc::new(OverAttestingProvider::new(
            b.ids().capability().unwrap(),
            Money::from_dollars(1),
            Money::from_dollars(10),
        )))
        .unwrap();
    let cp = ControlPlane::new(&b);
    let grant = cp
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(100), Some(Money::from_dollars(2)), 0),
        )
        .unwrap();
    let token = *cp
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    b.invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
    assert_eq!(grant.remaining_cost(), Some(Money::ZERO));

    // Nothing left: the next call is refused before the provider runs.
    let err = b
        .invoke(&token, TaskId::new(1), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, BrokerError::Denied(_)),
        "unexpected error: {err}"
    );
    assert_eq!(err.to_string(), "denied: cost budget exhausted");
    assert_eq!(grant.cost_spent(), Money::from_dollars(2));
}

/// Deriving a child namespace is an authority transfer: the parent grant must
/// hold MOUNT, not merely DELEGATE. A DELEGATE-only parent is refused before
/// any child grant is issued. (assurance: MOUNT enforcement)
#[test]
fn derivation_requires_mount_right() {
    let b = broker();
    let cp = ControlPlane::new(&b);
    let target = b.register(echo(b.ids().capability().unwrap())).unwrap();
    // DELEGATE but deliberately no MOUNT.
    let parent = root_grant(&b, Rights::INVOKE | Rights::DELEGATE);
    let path = AgentPath::parse("/task/tools/editor").unwrap();
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            path.as_str(),
            cp.issue_cap(target, parent, TaskId::new(1)).unwrap(),
        )
        .unwrap()
        .build();
    let err = cp
        .derive_namespace(
            &parent_ns,
            TaskId::new(2),
            &[selected(path.as_str(), Rights::INVOKE)],
        )
        .unwrap_err();
    assert!(
        matches!(err, DeriveNamespaceError::MissingMountRight),
        "expected MissingMountRight, got {err:?}"
    );

    // With MOUNT the same derivation succeeds.
    let mounted = root_grant(&b, Rights::INVOKE | Rights::DELEGATE | Rights::MOUNT);
    let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
        .mount_capability(
            path.as_str(),
            cp.issue_cap(target, mounted, TaskId::new(1)).unwrap(),
        )
        .unwrap()
        .build();
    cp.derive_namespace(
        &parent_ns,
        TaskId::new(2),
        &[selected(path.as_str(), Rights::INVOKE)],
    )
    .unwrap();
}
