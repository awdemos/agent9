use agent9_broker::{
    Broker, BrokerError, ChildMount, ControlPlane, DeriveNamespaceError, InvocationRecord,
    InvocationStage,
};
use agent9_capability::{CallContext, CallError, Capability, Output};
use agent9_event::{Event, EventError};
use agent9_grant::{DelegationRequest, Grant, in_seconds};
use agent9_namespace::{CapSnapshot, NamespaceBuilder};
use agent9_store::{Namespace, SqliteStore, Store, StoreError, WriteBatch};
use agent9_types::{
    AgentPath, ApprovalRequirement, CapabilityId, Descriptor, GrantId, GrantLimits, IdAllocator,
    IdGenError, IdempotencySemantics, InvocationId, Money, PrincipalId, Rights, TargetId, TaskId,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

#[derive(Debug)]
struct FailingStore {
    inner: Arc<SqliteStore>,
    fail: Mutex<bool>,
    fail_derivation_success: Mutex<bool>,
    fail_derivation_history: Mutex<bool>,
    fail_rollback_after_success: Mutex<bool>,
}

impl FailingStore {
    fn fail_next_commit(&self) {
        *self.fail.lock().expect("failure injector poisoned") = true;
    }

    fn fail_derivation_success_event(&self) {
        *self
            .fail_derivation_success
            .lock()
            .expect("failure injector poisoned") = true;
    }

    fn fail_derivation_history_event(&self) {
        *self
            .fail_derivation_history
            .lock()
            .expect("failure injector poisoned") = true;
    }

    fn fail_rollback_after_success(&self) {
        *self
            .fail_rollback_after_success
            .lock()
            .expect("failure injector poisoned") = true;
    }
}

impl IdAllocator for FailingStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        self.inner.next_id()
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        self.inner.reserve_next(expected, next)
    }
}

impl Store for FailingStore {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.read(namespace, key)
    }

    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        self.inner.entries(namespace)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let success_event = batch.operations.iter().any(|operation| {
            let (agent9_store::Operation::Put {
                namespace: Namespace::Events,
                value,
                ..
            }
            | agent9_store::Operation::PutIfAbsent {
                namespace: Namespace::Events,
                value,
                ..
            }) = operation
            else {
                return false;
            };
            [
                b"NAMESPACE_CONSTRUCTED".as_slice(),
                b"NAMESPACE_DERIVED".as_slice(),
            ]
            .into_iter()
            .any(|needle| value.windows(needle.len()).any(|window| window == needle))
        });
        let mut fail_success = self
            .fail_derivation_success
            .lock()
            .expect("failure injector poisoned");
        if *fail_success && success_event {
            *fail_success = false;
            if *self
                .fail_rollback_after_success
                .lock()
                .expect("failure injector poisoned")
            {
                *self.fail.lock().expect("failure injector poisoned") = true;
            }
            return Err(StoreError::InvalidRecord("injected success event".into()));
        }
        drop(fail_success);
        let history_event = batch.operations.iter().any(|operation| {
            let (agent9_store::Operation::Put {
                namespace: Namespace::Events,
                value,
                ..
            }
            | agent9_store::Operation::PutIfAbsent {
                namespace: Namespace::Events,
                value,
                ..
            }) = operation
            else {
                return false;
            };
            value
                .windows(b"NAMESPACE_DERIVATION_FAILED".len())
                .any(|window| window == b"NAMESPACE_DERIVATION_FAILED")
        });
        let mut fail_history = self
            .fail_derivation_history
            .lock()
            .expect("failure injector poisoned");
        if *fail_history && history_event {
            *fail_history = false;
            return Err(StoreError::InvalidRecord("injected history event".into()));
        }
        drop(fail_history);
        let mut fail = self.fail.lock().expect("failure injector poisoned");
        if *fail {
            *fail = false;
            return Err(StoreError::InvalidRecord("injected".into()));
        }
        drop(fail);
        self.inner.commit(batch)
    }
}

type CommitHook = Box<dyn FnOnce() + Send>;

struct HookStore {
    inner: Arc<SqliteStore>,
    hook: Mutex<Option<CommitHook>>,
}

impl HookStore {
    fn on_next_commit(&self, hook: impl FnOnce() + Send + 'static) {
        *self.hook.lock().expect("commit hook poisoned") = Some(Box::new(hook));
    }
}

impl std::fmt::Debug for HookStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("HookStore").finish_non_exhaustive()
    }
}

impl IdAllocator for HookStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        self.inner.next_id()
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        self.inner.reserve_next(expected, next)
    }
}

impl Store for HookStore {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.read(namespace, key)
    }

    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        self.inner.entries(namespace)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let hook = self.hook.lock().expect("commit hook poisoned").take();
        if let Some(hook) = hook {
            hook();
        }
        self.inner.commit(batch)
    }
}

struct TestProvider {
    descriptor: Arc<Descriptor>,
    calls: Arc<AtomicUsize>,
}

impl TestProvider {
    fn new(id: CapabilityId, calls: Arc<AtomicUsize>) -> Self {
        Self {
            descriptor: Arc::new(Descriptor {
                id,
                version: "1.2.3".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Always,
                idempotency: IdempotencySemantics::KeyRequired,
                declared_cost: Money::ZERO,
            }),
            calls,
        }
    }

    fn with_version(mut self, version: &str) -> Self {
        Arc::get_mut(&mut self.descriptor)
            .expect("descriptor is uniquely owned")
            .version = version.into();
        self
    }

    fn without_approval(mut self) -> Self {
        let descriptor = Arc::get_mut(&mut self.descriptor).expect("descriptor is uniquely owned");
        descriptor.approval = ApprovalRequirement::Never;
        descriptor.idempotency = IdempotencySemantics::None;
        self
    }

    fn with_approval(mut self, approval: ApprovalRequirement) -> Self {
        Arc::get_mut(&mut self.descriptor)
            .expect("descriptor is uniquely owned")
            .approval = approval;
        self
    }

    fn with_idempotency(mut self, idempotency: IdempotencySemantics) -> Self {
        Arc::get_mut(&mut self.descriptor)
            .expect("descriptor is uniquely owned")
            .idempotency = idempotency;
        self
    }
}

#[async_trait::async_trait]
impl Capability for TestProvider {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, args: Value, _cx: CallContext) -> Result<Output, CallError> {
        let calls = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if args["fail"] == true {
            return Err(CallError::Provider("planned failure".into()));
        }
        Ok(Output {
            value: serde_json::json!({"echoed": args["message"], "calls": calls}),
            artifacts: vec![],
            cost: Money::ZERO,
        })
    }
}

struct MutableProvider {
    descriptor: Mutex<Descriptor>,
    calls: AtomicUsize,
    source: &'static str,
}

impl MutableProvider {
    fn new(capability: CapabilityId, source: &'static str) -> Self {
        Self {
            descriptor: Mutex::new(Descriptor {
                id: capability,
                version: "1.0.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Always,
                idempotency: IdempotencySemantics::KeyRequired,
                declared_cost: Money::from_dollars(1),
            }),
            calls: AtomicUsize::new(0),
            source,
        }
    }

    fn mutate(&self, mutate: impl FnOnce(&mut Descriptor)) {
        mutate(&mut self.descriptor.lock().expect("descriptor poisoned"));
    }
}

#[async_trait::async_trait]
impl Capability for MutableProvider {
    fn descriptor(&self) -> Arc<Descriptor> {
        Arc::new(self.descriptor.lock().expect("descriptor poisoned").clone())
    }

    async fn invoke(&self, _args: Value, _cx: CallContext) -> Result<Output, CallError> {
        let calls = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Output {
            value: serde_json::json!({"source": self.source, "calls": calls}),
            artifacts: vec![],
            cost: Money::ZERO,
        })
    }
}

fn limits(depth: u8) -> GrantLimits {
    GrantLimits {
        expires_at: in_seconds(3600),
        max_calls: Some(20),
        max_cost: Some(Money::from_dollars(5)),
        max_delegation_depth: depth,
        argument_schema: None,
        scopes: vec![],
    }
}

fn foreign_grant(id: GrantId) -> Arc<Grant> {
    Grant::issue(id, PrincipalId::new(999), Rights::all(), limits(3))
}

struct DerivationFixture {
    store: Arc<FailingStore>,
    broker: Arc<Broker>,
    parent_ns: Arc<agent9_namespace::NamespaceSnapshot>,
    mounts: Vec<ChildMount>,
    calls: Arc<AtomicUsize>,
}

impl DerivationFixture {
    fn new(name: &str) -> (PathBuf, Self) {
        let path = database_path(name);
        let sqlite = SqliteStore::open(&path).unwrap();
        let store = Arc::new(FailingStore {
            inner: sqlite,
            fail: Mutex::new(false),
            fail_derivation_success: Mutex::new(false),
            fail_derivation_history: Mutex::new(false),
            fail_rollback_after_success: Mutex::new(false),
        });
        let broker = Arc::new(Broker::recover(store.clone()).unwrap());
        let capability = broker.ids().capability().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let target = broker
            .register(Arc::new(
                TestProvider::new(capability, calls.clone()).without_approval(),
            ))
            .unwrap();
        let control = ControlPlane::new(&broker);
        let parent = control
            .issue_grant(
                PrincipalId::new(1),
                Rights::INVOKE | Rights::DELEGATE,
                limits(2),
            )
            .unwrap();
        let first_path = AgentPath::parse("/task/tools/editor").unwrap();
        let second_path = AgentPath::parse("/task/tools/deploy").unwrap();
        let first = control
            .issue_cap(target, parent.clone(), TaskId::new(1))
            .unwrap();
        let second = control.issue_cap(target, parent, TaskId::new(1)).unwrap();
        let parent_ns = NamespaceBuilder::new(TaskId::new(1), None)
            .mount_capability(first_path.as_str(), first)
            .unwrap()
            .mount_capability(second_path.as_str(), second)
            .unwrap()
            .build();
        let delegation = DelegationRequest {
            principal: PrincipalId::new(2),
            rights: Rights::INVOKE,
            expires_at: in_seconds(1800),
            ..Default::default()
        };
        let mounts = vec![
            ChildMount {
                path: first_path,
                delegation: delegation.clone(),
            },
            ChildMount {
                path: second_path,
                delegation,
            },
        ];
        (
            path,
            Self {
                store,
                broker,
                parent_ns,
                mounts,
                calls,
            },
        )
    }

    fn derive(&self) -> Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> {
        ControlPlane::new(&self.broker).derive_namespace(
            &self.parent_ns,
            TaskId::new(2),
            &self.mounts,
        )
    }

    fn issued_grants(&self) -> Vec<GrantId> {
        self.broker
            .events()
            .entries()
            .iter()
            .filter_map(|entry| match entry.event {
                Event::GrantDelegated { grant, .. } => Some(grant),
                _ => None,
            })
            .collect()
    }

    fn child_token(&self, grant: GrantId) -> [u8; 32] {
        self.store
            .entries(Namespace::Capabilities)
            .unwrap()
            .into_iter()
            .map(|(_, value)| serde_json::from_slice::<CapSnapshot>(&value).unwrap())
            .find(|snapshot| snapshot.grant == grant)
            .expect("persisted child capability")
            .token
    }
}

fn assert_grants_unrevoked(broker: &Broker, issued: &[GrantId]) {
    for id in issued {
        let grant = broker.grant(*id).unwrap();
        assert!(!grant.is_revoked());
        assert!(!grant.cancellation().is_cancelled());
    }
}

fn assert_rollback_error(error: &DeriveNamespaceError, rollback_diagnostic: &str) {
    let DeriveNamespaceError::Rollback { original, rollback } = error else {
        panic!("expected composite rollback error: {error:?}");
    };
    assert!(original.to_string().contains("injected success event"));
    assert!(rollback.contains(rollback_diagnostic));
    let source = std::error::Error::source(error).expect("original error source");
    assert!(source.to_string().contains("injected success event"));
}

fn database_path(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "agent9-restart-{name}-{}-{nonce}.sqlite3",
        std::process::id()
    ))
}

fn remove_database(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_os_string();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}

fn approve(broker: &Broker, grant: &Grant, capability: CapabilityId, version: &str, args: &Value) {
    let digest = Broker::request_digest(capability, version, args);
    broker
        .grant_approval(
            grant.principal(),
            grant.grant_chain(),
            capability,
            version.into(),
            digest,
            Duration::from_secs(300),
            PrincipalId::new(999),
        )
        .unwrap();
}

fn assert_limits_equal(actual: &GrantLimits, expected: &GrantLimits) {
    assert_eq!(actual.expires_at, expected.expires_at);
    assert_eq!(actual.max_calls, expected.max_calls);
    assert_eq!(actual.max_cost, expected.max_cost);
    assert_eq!(actual.max_delegation_depth, expected.max_delegation_depth);
    assert_eq!(actual.scopes, expected.scopes);
    assert_eq!(
        actual
            .argument_schema
            .as_ref()
            .map(|schema| schema.as_value()),
        expected
            .argument_schema
            .as_ref()
            .map(|schema| schema.as_value())
    );
}

#[tokio::test]
async fn restart_restores_authority_and_idempotency() {
    let path = database_path("authority");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let original_calls = Arc::new(AtomicUsize::new(0));
    let capability = broker.ids().capability().unwrap();
    let provider = TestProvider::new(capability, original_calls.clone());
    let target = broker.register(Arc::new(provider)).unwrap();
    let task = TaskId::new(41);
    let parent;
    let child;
    let cap;
    let revoked_parent;
    let revoked_child;
    let revoked_token;
    {
        let control = ControlPlane::new(&broker);
        parent = control
            .issue_grant(
                PrincipalId::new(1),
                Rights::INVOKE | Rights::DELEGATE,
                limits(2),
            )
            .unwrap();
        child = control
            .delegate(
                &parent,
                DelegationRequest {
                    principal: PrincipalId::new(2),
                    rights: Rights::INVOKE,
                    expires_at: in_seconds(1800),
                    max_calls: Some(8),
                    max_cost: Some(Money::from_dollars(2)),
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        cap = control.issue_cap(target, child.clone(), task).unwrap();

        revoked_parent = control
            .issue_grant(
                PrincipalId::new(3),
                Rights::INVOKE | Rights::DELEGATE,
                limits(1),
            )
            .unwrap();
        revoked_child = control
            .delegate(
                &revoked_parent,
                DelegationRequest {
                    principal: PrincipalId::new(4),
                    rights: Rights::INVOKE,
                    expires_at: in_seconds(1800),
                    ..Default::default()
                },
            )
            .unwrap();
        revoked_token = *control
            .issue_cap(target, revoked_child.clone(), task)
            .unwrap()
            .token_bytes();
        control.revoke(&revoked_parent).unwrap();
    }

    let success_args = serde_json::json!({
        "idempotency_key": "success-key",
        "message": "persisted"
    });
    let failure_args = serde_json::json!({
        "idempotency_key": "failure-key",
        "message": "failed",
        "fail": true
    });
    approve(&broker, &child, capability, "1.2.3", &success_args);
    approve(&broker, &child, capability, "1.2.3", &failure_args);
    let first = broker
        .invoke(cap.token_bytes(), task, success_args.clone())
        .await
        .unwrap();
    assert_eq!(first.value["echoed"], "persisted");
    let original_error = broker
        .invoke(cap.token_bytes(), task, failure_args.clone())
        .await
        .unwrap_err();
    assert_eq!(
        original_error,
        BrokerError::Provider(CallError::Provider("planned failure".into()))
    );
    assert_eq!(original_calls.load(Ordering::SeqCst), 2);

    let original_token = *cap.token_bytes();
    let original_target = cap.target();
    let original_grant = cap.grant_id();
    let original_task = cap.task();
    let expected_parent_limits = parent.limits().clone();
    let expected_child_limits = child.limits().clone();
    let last_pre_restart_id = broker.ids().target().unwrap();
    drop(cap);
    drop(broker);
    drop(store);
    let store = SqliteStore::open(&path).unwrap();

    let recovered = Arc::new(Broker::recover(store.clone()).unwrap());
    let restored_parent = recovered.grant(parent.id()).expect("restored parent");
    let restored_child = recovered.grant(child.id()).expect("restored child");
    assert_eq!(restored_parent.principal(), PrincipalId::new(1));
    assert_eq!(restored_parent.rights(), Rights::INVOKE | Rights::DELEGATE);
    assert_eq!(restored_parent.depth(), 0);
    assert_eq!(restored_parent.parent(), None);
    assert_limits_equal(restored_parent.limits(), &expected_parent_limits);
    assert_eq!(restored_child.principal(), PrincipalId::new(2));
    assert_eq!(restored_child.rights(), Rights::INVOKE);
    assert_eq!(restored_child.depth(), 1);
    assert_eq!(restored_child.parent(), Some(parent.id()));
    assert_eq!(restored_child.grant_chain(), vec![child.id(), parent.id()]);
    assert_limits_equal(restored_child.limits(), &expected_child_limits);

    let restored_revoked_parent = recovered
        .grant(revoked_parent.id())
        .expect("restored revoked parent");
    let restored_revoked_child = recovered
        .grant(revoked_child.id())
        .expect("restored revoked child");
    for grant in [restored_revoked_parent, restored_revoked_child] {
        assert!(grant.is_revoked());
        assert!(grant.cancellation().is_cancelled());
    }

    let restored_cap = recovered
        .capability(&original_token)
        .expect("restored capability");
    assert_eq!(restored_cap.token_bytes(), &original_token);
    assert_eq!(restored_cap.target(), original_target);
    assert_eq!(restored_cap.grant_id(), original_grant);
    assert_eq!(restored_cap.task(), original_task);
    assert!(Arc::ptr_eq(restored_cap.grant(), &restored_child));

    let rebound_calls = Arc::new(AtomicUsize::new(0));
    recovered
        .rebind_provider(
            target,
            Arc::new(TestProvider::new(capability, rebound_calls.clone())),
        )
        .unwrap();
    let success_replay = recovered
        .invoke(&original_token, original_task, success_args)
        .await
        .unwrap();
    assert_eq!(success_replay.value, first.value);
    let failure_replay = recovered
        .invoke(&original_token, original_task, failure_args)
        .await
        .unwrap_err();
    assert_eq!(
        failure_replay,
        BrokerError::Provider(CallError::Provider("planned failure".into()))
    );
    assert_eq!(rebound_calls.load(Ordering::SeqCst), 0);

    let revoked_result = recovered
        .invoke(
            &revoked_token,
            task,
            serde_json::json!({"idempotency_key": "revoked", "message": "no"}),
        )
        .await;
    assert_eq!(
        revoked_result.unwrap_err(),
        BrokerError::Denied("grant is revoked".into())
    );
    assert_eq!(rebound_calls.load(Ordering::SeqCst), 0);
    assert!(recovered.events().verify().is_ok());
    assert!(recovered.ids().target().unwrap() > last_pre_restart_id);

    drop(restored_cap);
    drop(restored_parent);
    drop(restored_child);
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn duplicate_capability_identity_is_rejected() {
    let path = database_path("duplicate-provider-registration");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0))).without_approval(),
        ))
        .unwrap();
    let events_before = broker.events().len();

    let error = broker
        .register(Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0))).without_approval(),
        ))
        .unwrap_err();
    assert!(
        matches!(
            error,
            BrokerError::DuplicateProviderIdentity {
                capability: actual,
                ref version,
            } if actual == capability && version == "1.2.3"
        ),
        "unexpected duplicate registration error: {error}"
    );
    assert_eq!(store.entries(Namespace::Providers).unwrap().len(), 1);
    assert_eq!(broker.events().len(), events_before);

    let other_version = broker
        .register(Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))
                .with_version("1.2.4")
                .without_approval(),
        ))
        .expect("approval binding already distinguishes provider versions");
    assert_ne!(other_version, target);

    let raced_capability = broker.ids().capability().unwrap();
    let providers_before = store.entries(Namespace::Providers).unwrap().len();
    let events_before = broker.events().len();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (first, second) = std::thread::scope(|scope| {
        let first = {
            let broker = broker.clone();
            let barrier = barrier.clone();
            scope.spawn(move || {
                barrier.wait();
                broker.register(Arc::new(
                    TestProvider::new(raced_capability, Arc::new(AtomicUsize::new(0)))
                        .without_approval(),
                ))
            })
        };
        let second = {
            let broker = broker.clone();
            let barrier = barrier.clone();
            scope.spawn(move || {
                barrier.wait();
                broker.register(Arc::new(
                    TestProvider::new(raced_capability, Arc::new(AtomicUsize::new(0)))
                        .without_approval(),
                ))
            })
        };
        (first.join().unwrap(), second.join().unwrap())
    });
    let results = [first, second];
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    for error in results.iter().filter_map(|result| result.as_ref().err()) {
        assert!(
            matches!(
                error,
                BrokerError::DuplicateProviderIdentity {
                    capability: actual,
                    version,
                } if *actual == raced_capability && version == "1.2.3"
            ),
            "unexpected concurrent duplicate error: {error}"
        );
    }
    assert_eq!(
        store.entries(Namespace::Providers).unwrap().len(),
        providers_before + 1
    );
    assert_eq!(broker.events().len(), events_before + 1);
    drop(broker);
    drop(store);
    remove_database(&path);

    let path = database_path("duplicate-provider-recovery");
    let store = SqliteStore::open(&path).unwrap();
    let descriptor = TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))
        .without_approval()
        .descriptor
        .as_ref()
        .clone();
    for target in [TargetId::new(1), TargetId::new(2)] {
        let record = serde_json::json!({
            "target": target,
            "descriptor": descriptor,
        });
        let mut batch = WriteBatch::new();
        batch.put(
            Namespace::Providers,
            target.get().to_be_bytes().to_vec(),
            serde_json::to_vec(&record).unwrap(),
        );
        store.commit(batch).unwrap();
    }

    let error = match Broker::recover(store.clone()) {
        Ok(_) => panic!("persisted duplicate provider identities recovered"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("duplicate provider identity"),
        "unexpected recovery error: {error}"
    );
    drop(store);
    remove_database(&path);
}

#[test]
fn rebind_rejects_malformed_descriptor_schemas() {
    let path = database_path("malformed-descriptor-rebind");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Broker::recover(store.clone()).unwrap();
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0))).without_approval(),
        ))
        .unwrap();
    drop(broker);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let broker = Broker::recover(store.clone()).unwrap();
    for field in ["input", "output"] {
        let mut provider =
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0))).without_approval();
        let descriptor = Arc::get_mut(&mut provider.descriptor).expect("unique descriptor");
        let schema = serde_json::from_value(serde_json::json!({"type": 42})).unwrap();
        match field {
            "input" => descriptor.input_schema = schema,
            "output" => descriptor.output_schema = schema,
            _ => unreachable!(),
        }
        let error = broker
            .rebind_provider(target, Arc::new(provider))
            .unwrap_err();
        assert!(
            matches!(
                error,
                BrokerError::InvalidProviderDescriptor(ref message)
                    if message.contains(&format!("{field} schema"))
            ),
            "unexpected malformed {field} rebind error: {error}"
        );
    }

    drop(broker);
    drop(store);
    remove_database(&path);
}

#[test]
fn malformed_descriptor_recovery_does_not_reconcile_invocations() {
    for field in ["input", "output"] {
        let path = database_path(&format!("malformed-descriptor-{field}-recovery"));
        let store = SqliteStore::open(&path).unwrap();
        let capability = CapabilityId::new(41);
        let mut descriptor = TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))
            .without_approval()
            .descriptor
            .as_ref()
            .clone();
        let schema = serde_json::from_value(serde_json::json!({"type": 42})).unwrap();
        match field {
            "input" => descriptor.input_schema = schema,
            "output" => descriptor.output_schema = schema,
            _ => unreachable!(),
        }
        let target = TargetId::new(1);
        let provider_record = serde_json::json!({
            "target": target,
            "descriptor": descriptor,
        });
        let invocation = InvocationRecord {
            invocation: InvocationId::new(1),
            task: TaskId::new(2),
            capability,
            grant: GrantId::new(3),
            principal: PrincipalId::new(4),
            request_digest: "digest".into(),
            declared_cost: Money::from_dollars(1),
            idempotency_key: Some("key".into()),
            stage: InvocationStage::Started,
            terminal: None,
        };
        let mut batch = WriteBatch::new();
        batch.put(
            Namespace::Providers,
            target.get().to_be_bytes().to_vec(),
            serde_json::to_vec(&provider_record).unwrap(),
        );
        batch.put(
            Namespace::Invocations,
            invocation.invocation.get().to_be_bytes().to_vec(),
            serde_json::to_vec(&invocation).unwrap(),
        );
        store.commit(batch).unwrap();

        let error = match Broker::recover(store.clone()) {
            Ok(_) => panic!("malformed {field} descriptor recovered"),
            Err(error) => error,
        };
        assert!(
            matches!(
                error,
                BrokerError::Storage(StoreError::InvalidRecord(ref message))
                    if message.contains("invalid provider descriptor")
                        && message.contains(&format!("{field} schema"))
            ),
            "unexpected malformed {field} recovery error: {error}"
        );

        let stored = store
            .read(
                Namespace::Invocations,
                &invocation.invocation.get().to_be_bytes(),
            )
            .unwrap()
            .expect("interrupted invocation remains stored");
        let stored: InvocationRecord = serde_json::from_slice(&stored).unwrap();
        assert_eq!(stored.stage, InvocationStage::Started);
        assert_eq!(stored.terminal, None);
        assert!(store.entries(Namespace::Events).unwrap().is_empty());
        assert!(store.entries(Namespace::Idempotency).unwrap().is_empty());
        drop(store);
        remove_database(&path);
    }
}

#[test]
fn issue_cap_requires_the_exact_broker_owned_grant() {
    let path = database_path("capability-grant-identity");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Broker::recover(store.clone()).unwrap();
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(TestProvider::new(
            capability,
            Arc::new(AtomicUsize::new(0)),
        )))
        .unwrap();
    let control = ControlPlane::new(&broker);
    let grant = control
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    let events_before = broker.events().len();
    let unknown = foreign_grant(GrantId::new(999));
    let same_id = foreign_grant(grant.id());

    let unknown_error = control
        .issue_cap(target, unknown, TaskId::new(1))
        .unwrap_err();
    assert!(matches!(
        unknown_error,
        DeriveNamespaceError::Broker(BrokerError::UnregisteredGrant(id)) if id == GrantId::new(999)
    ));
    let same_id_error = control
        .issue_cap(target, same_id, TaskId::new(1))
        .unwrap_err();
    assert!(matches!(
        same_id_error,
        DeriveNamespaceError::Broker(BrokerError::UnregisteredGrant(id)) if id == grant.id()
    ));
    assert!(store.entries(Namespace::Capabilities).unwrap().is_empty());
    assert_eq!(broker.capability_count(), 0);
    assert_eq!(store.entries(Namespace::Grants).unwrap().len(), 1);
    assert_eq!(broker.events().len(), events_before);

    let cap = control
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap();
    let token = *cap.token_bytes();
    drop(broker);
    drop(store);
    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    let restored = recovered.capability(&token).unwrap();
    assert_eq!(restored.target(), target);
    assert_eq!(restored.grant_id(), grant.id());
    assert_eq!(restored.grant().principal(), PrincipalId::new(1));
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn delegate_requires_the_exact_broker_owned_grant() {
    let path = database_path("delegation-grant-identity");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Broker::recover(store.clone()).unwrap();
    let control = ControlPlane::new(&broker);
    let parent = control
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(2),
        )
        .unwrap();
    let events_before = broker.events().len();
    let grants_before = store.entries(Namespace::Grants).unwrap();
    let request = DelegationRequest {
        principal: PrincipalId::new(2),
        rights: Rights::INVOKE,
        expires_at: in_seconds(1800),
        ..Default::default()
    };
    let unknown = foreign_grant(GrantId::new(999));
    let same_id = foreign_grant(parent.id());

    let unknown_error = control.delegate(&unknown, request.clone()).unwrap_err();
    assert!(matches!(
        unknown_error,
        DeriveNamespaceError::Broker(BrokerError::UnregisteredGrant(id)) if id == GrantId::new(999)
    ));
    let same_id_error = control.delegate(&same_id, request.clone()).unwrap_err();
    assert!(matches!(
        same_id_error,
        DeriveNamespaceError::Broker(BrokerError::UnregisteredGrant(id)) if id == parent.id()
    ));
    let same_id_revoke_error = control.revoke(&same_id).unwrap_err();
    assert!(matches!(
        same_id_revoke_error,
        DeriveNamespaceError::Broker(BrokerError::UnregisteredGrant(id)) if id == parent.id()
    ));
    let unknown_revoke_error = control.revoke(&unknown).unwrap_err();
    assert!(matches!(
        unknown_revoke_error,
        DeriveNamespaceError::Broker(BrokerError::UnregisteredGrant(id)) if id == GrantId::new(999)
    ));
    for foreign in [&unknown, &same_id] {
        assert_eq!(foreign.child_link_count(), 0);
        assert!(!foreign.is_revoked());
        assert!(!foreign.cancellation().is_cancelled());
    }
    assert_eq!(parent.child_link_count(), 0);
    assert!(!parent.is_revoked());
    assert!(!parent.cancellation().is_cancelled());
    assert_eq!(store.entries(Namespace::Grants).unwrap(), grants_before);
    assert_eq!(broker.events().len(), events_before);

    let child = control.delegate(&parent, request).unwrap();
    assert_eq!(parent.child_link_count(), 1);
    drop(broker);
    drop(store);
    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    let restored_child = recovered.grant(child.id()).unwrap();
    assert_eq!(restored_child.parent(), Some(parent.id()));
    assert_eq!(restored_child.principal(), PrincipalId::new(2));
    assert_eq!(restored_child.rights(), Rights::INVOKE);
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn delegation_finalizes_revocation_during_commit_and_recovers_same_state() {
    let path = database_path("delegation-revocation-finalization");
    let sqlite = SqliteStore::open(&path).unwrap();
    let store = Arc::new(HookStore {
        inner: sqlite,
        hook: Mutex::new(None),
    });
    let broker = Broker::recover(store.clone()).unwrap();
    let control = ControlPlane::new(&broker);
    let parent = control
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(1),
        )
        .unwrap();
    let parent_during_commit = parent.clone();
    store.on_next_commit(move || parent_during_commit.revoke());

    let child = control
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(1800),
                ..Default::default()
            },
        )
        .unwrap();

    assert!(child.is_revoked());
    assert!(child.cancellation().is_cancelled());
    assert_eq!(parent.child_link_count(), 1);
    assert!(Arc::ptr_eq(&broker.grant(child.id()).unwrap(), &child));
    control.revoke(&parent).unwrap();
    drop(broker);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    let restored_parent = recovered.grant(parent.id()).unwrap();
    let restored_child = recovered.grant(child.id()).unwrap();
    assert!(restored_parent.is_revoked());
    assert!(restored_parent.cancellation().is_cancelled());
    assert!(restored_child.is_revoked());
    assert!(restored_child.cancellation().is_cancelled());
    assert_eq!(restored_parent.child_link_count(), 1);
    assert_eq!(restored_child.parent(), Some(parent.id()));
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn delegation_finalizes_expiry_during_commit_and_recovers_same_state() {
    let path = database_path("delegation-expiry-finalization");
    let sqlite = SqliteStore::open(&path).unwrap();
    let store = Arc::new(HookStore {
        inner: sqlite,
        hook: Mutex::new(None),
    });
    let broker = Broker::recover(store.clone()).unwrap();
    let control = ControlPlane::new(&broker);
    let mut parent_limits = limits(1);
    parent_limits.expires_at = SystemTime::now() + Duration::from_millis(50);
    let parent = control
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            parent_limits,
        )
        .unwrap();
    store.on_next_commit(|| std::thread::sleep(Duration::from_millis(80)));

    let child = control
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: parent.limits().expires_at,
                ..Default::default()
            },
        )
        .unwrap();

    assert!(parent.is_expired());
    assert_eq!(child.limits().expires_at, parent.limits().expires_at);
    assert!(matches!(
        child.check_invoke(),
        Err(agent9_grant::GrantCheckError::Expired)
    ));
    assert_eq!(parent.child_link_count(), 1);
    assert!(Arc::ptr_eq(&broker.grant(child.id()).unwrap(), &child));
    drop(broker);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    let restored_parent = recovered.grant(parent.id()).unwrap();
    let restored_child = recovered.grant(child.id()).unwrap();
    assert!(restored_parent.is_expired());
    assert!(matches!(
        restored_child.check_invoke(),
        Err(agent9_grant::GrantCheckError::Expired)
    ));
    assert_eq!(restored_parent.child_link_count(), 1);
    assert_eq!(restored_child.parent(), Some(parent.id()));
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn failed_delegation_commit_leaves_no_child_state_and_allows_retry() {
    let path = database_path("failed-delegation");
    let sqlite = SqliteStore::open(&path).unwrap();
    let store = Arc::new(FailingStore {
        inner: sqlite,
        fail: Mutex::new(false),
        fail_derivation_success: Mutex::new(false),
        fail_derivation_history: Mutex::new(false),
        fail_rollback_after_success: Mutex::new(false),
    });
    let broker = Broker::recover(store.clone()).unwrap();
    let control = ControlPlane::new(&broker);
    let parent = control
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(1),
        )
        .unwrap();
    let child_id = GrantId::new(store.next_id().unwrap());
    let events_before = broker.events().len();
    let request = DelegationRequest {
        principal: PrincipalId::new(2),
        rights: Rights::INVOKE,
        expires_at: in_seconds(1800),
        ..Default::default()
    };
    store.fail_next_commit();

    let error = control.delegate(&parent, request.clone()).unwrap_err();

    assert!(matches!(
        error,
        DeriveNamespaceError::Event(EventError::Storage(StoreError::InvalidRecord(_)))
    ));
    assert_eq!(parent.child_link_count(), 0);
    assert!(broker.grant(child_id).is_none());
    assert_eq!(broker.events().len(), events_before);
    assert_eq!(
        store
            .read(Namespace::Grants, &child_id.get().to_be_bytes())
            .unwrap(),
        None
    );

    let child = control.delegate(&parent, request).unwrap();
    assert!(child.id() > child_id);
    assert_eq!(parent.child_link_count(), 1);
    assert!(Arc::ptr_eq(&broker.grant(child.id()).unwrap(), &child));
    assert_eq!(broker.events().len(), events_before + 1);
    drop(broker);
    drop(store);
    remove_database(&path);
}

#[tokio::test]
async fn derivation_success_event_failure_rolls_back_everything() {
    let (path, fixture) = DerivationFixture::new("derivation-success-event-failure");
    fixture.store.fail_derivation_success_event();

    let error = fixture.derive().unwrap_err();

    assert!(matches!(
        error,
        DeriveNamespaceError::Event(EventError::Storage(StoreError::InvalidRecord(ref message)))
            if message.contains("injected success event")
    ));
    let issued = fixture.issued_grants();
    assert_eq!(issued.len(), 2);
    for id in &issued {
        let grant = fixture.broker.grant(*id).unwrap();
        assert!(grant.is_revoked());
        assert!(grant.cancellation().is_cancelled());
    }
    let entries = fixture.broker.events().entries();
    let history: Vec<_> = entries
        .iter()
        .filter(|entry| matches!(entry.event, Event::NamespaceDerivationFailed { .. }))
        .collect();
    assert_eq!(history.len(), 1);
    assert!(matches!(
        &history[0].event,
        Event::NamespaceDerivationFailed {
            task,
            parent_task,
            parent_generation,
            grants,
            error,
        } if *task == TaskId::new(2)
            && *parent_task == TaskId::new(1)
            && *parent_generation == 1
            && grants == &issued
            && error.contains("injected success event")
    ));
    assert!(!entries.iter().any(|entry| matches!(
        entry.event,
        Event::NamespaceConstructed { task, .. } | Event::NamespaceDerived { task, .. }
            if task == TaskId::new(2)
    )));

    let token = fixture.child_token(issued[0]);
    let error = fixture
        .broker
        .invoke(
            &token,
            TaskId::new(2),
            serde_json::json!({"message": "must not execute"}),
        )
        .await
        .unwrap_err();
    assert_eq!(error, BrokerError::Denied("grant is revoked".into()));
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
    drop(fixture.broker);
    drop(fixture.store);
    remove_database(&path);
}

#[test]
fn derivation_rollback_batch_failure_is_composite_and_atomic() {
    let (path, fixture) = DerivationFixture::new("derivation-rollback-batch-failure");
    fixture.store.fail_derivation_success_event();
    fixture.store.fail_rollback_after_success();

    let error = fixture.derive().unwrap_err();

    assert_rollback_error(&error, "injected");
    let issued = fixture.issued_grants();
    assert_eq!(issued.len(), 2);
    assert_grants_unrevoked(&fixture.broker, &issued);
    let entries = fixture.broker.events().entries();
    assert!(!entries.iter().any(|entry| matches!(
        entry.event,
        Event::GrantRevoked { .. } | Event::NamespaceDerivationFailed { .. }
    )));
    assert!(!entries.iter().any(|entry| matches!(
        entry.event,
        Event::NamespaceConstructed { task, .. } | Event::NamespaceDerived { task, .. }
            if task == TaskId::new(2)
    )));
    drop(fixture.broker);
    drop(fixture.store);

    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    assert_grants_unrevoked(&recovered, &issued);
    assert!(!recovered.events().entries().iter().any(|entry| matches!(
        entry.event,
        Event::GrantRevoked { .. } | Event::NamespaceDerivationFailed { .. }
    )));
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn derivation_history_failure_is_composite_and_atomic() {
    let (path, fixture) = DerivationFixture::new("derivation-history-failure");
    fixture.store.fail_derivation_success_event();
    fixture.store.fail_derivation_history_event();

    let error = fixture.derive().unwrap_err();

    assert_rollback_error(&error, "injected history event");
    let issued = fixture.issued_grants();
    assert_eq!(issued.len(), 2);
    assert_grants_unrevoked(&fixture.broker, &issued);
    let entries = fixture.broker.events().entries();
    assert!(!entries.iter().any(|entry| matches!(
        entry.event,
        Event::GrantRevoked { .. } | Event::NamespaceDerivationFailed { .. }
    )));
    assert!(!entries.iter().any(|entry| matches!(
        entry.event,
        Event::NamespaceConstructed { task, .. } | Event::NamespaceDerived { task, .. }
            if task == TaskId::new(2)
    )));
    drop(fixture.broker);
    drop(fixture.store);

    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    assert_grants_unrevoked(&recovered, &issued);
    assert!(!recovered.events().entries().iter().any(|entry| matches!(
        entry.event,
        Event::GrantRevoked { .. } | Event::NamespaceDerivationFailed { .. }
    )));
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn failed_revocation_commit_does_not_revoke_in_memory() {
    let path = database_path("failed-revocation");
    let sqlite = SqliteStore::open(&path).unwrap();
    let store = Arc::new(FailingStore {
        inner: sqlite,
        fail: Mutex::new(false),
        fail_derivation_success: Mutex::new(false),
        fail_derivation_history: Mutex::new(false),
        fail_rollback_after_success: Mutex::new(false),
    });
    let broker = Broker::recover(store.clone()).unwrap();
    let control = ControlPlane::new(&broker);
    let parent = control
        .issue_grant(
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(1),
        )
        .unwrap();
    let child = control
        .delegate(
            &parent,
            DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: in_seconds(1800),
                ..Default::default()
            },
        )
        .unwrap();
    let events_before = broker.events().len();
    store.fail_next_commit();

    let error = control.revoke(&parent).unwrap_err();

    assert!(matches!(
        error,
        DeriveNamespaceError::Event(EventError::Storage(StoreError::InvalidRecord(_)))
    ));
    assert!(!parent.is_revoked());
    assert!(!child.is_revoked());
    assert!(!parent.cancellation().is_cancelled());
    assert!(!child.cancellation().is_cancelled());
    assert_eq!(broker.events().len(), events_before);
    drop(broker);
    drop(store);
    remove_database(&path);
}

#[tokio::test]
async fn expired_approval_remains_expired_after_reopen() {
    let path = database_path("expired-approval");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(TestProvider::new(
            capability,
            Arc::new(AtomicUsize::new(0)),
        )))
        .unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({
        "idempotency_key": "fresh-after-restart",
        "message": "requires approval"
    });
    let digest = Broker::request_digest(capability, "1.2.3", &args);
    broker
        .grant_approval(
            grant.principal(),
            grant.grant_chain(),
            capability,
            "1.2.3".into(),
            digest,
            Duration::ZERO,
            PrincipalId::new(999),
        )
        .unwrap();
    drop(broker);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let recovered = Arc::new(Broker::recover(store.clone()).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    recovered
        .rebind_provider(
            target,
            Arc::new(TestProvider::new(capability, calls.clone())),
        )
        .unwrap();
    let error = recovered
        .invoke(&token, TaskId::new(1), args)
        .await
        .unwrap_err();
    assert!(matches!(error, BrokerError::ApprovalRequired(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[tokio::test]
async fn provider_rebind_requires_matching_descriptor() {
    let path = database_path("provider-binding");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0))).without_approval(),
        ))
        .unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, grant, TaskId::new(1))
        .unwrap()
        .token_bytes();
    drop(broker);

    let recovered = Arc::new(Broker::recover(store.clone()).unwrap());
    let wrong_id = recovered.ids().capability().unwrap();
    let mismatch = recovered.rebind_provider(
        target,
        Arc::new(TestProvider::new(wrong_id, Arc::new(AtomicUsize::new(0))).without_approval()),
    );
    assert_eq!(mismatch.unwrap_err(), BrokerError::ProviderBindingMismatch);
    let mismatch = recovered.rebind_provider(
        target,
        Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))
                .with_version("9.9.9")
                .without_approval(),
        ),
    );
    assert_eq!(mismatch.unwrap_err(), BrokerError::ProviderBindingMismatch);
    let unavailable = recovered
        .invoke(
            &token,
            TaskId::new(1),
            serde_json::json!({"message": "unavailable"}),
        )
        .await
        .unwrap_err();
    assert_eq!(unavailable, BrokerError::UnknownHandle);

    let calls = Arc::new(AtomicUsize::new(0));
    recovered
        .rebind_provider(
            target,
            Arc::new(TestProvider::new(capability, calls.clone()).without_approval()),
        )
        .unwrap();
    let output = recovered
        .invoke(
            &token,
            TaskId::new(1),
            serde_json::json!({"message": "available"}),
        )
        .await
        .unwrap();
    assert_eq!(output.value["echoed"], "available");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(recovered.events().verify().is_ok());

    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[test]
fn rebind_rejects_idempotency_and_approval_changes() {
    let path = database_path("provider-semantics");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Broker::recover(store.clone()).unwrap();
    let capability = broker.ids().capability().unwrap();
    let target = broker
        .register(Arc::new(TestProvider::new(
            capability,
            Arc::new(AtomicUsize::new(0)),
        )))
        .unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    ControlPlane::new(&broker)
        .issue_cap(target, grant, TaskId::new(1))
        .unwrap();
    drop(broker);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let recovered = Broker::recover(store.clone()).unwrap();
    let without_key = recovered.rebind_provider(
        target,
        Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))
                .with_idempotency(IdempotencySemantics::None),
        ),
    );
    assert_eq!(without_key, Err(BrokerError::ProviderBindingMismatch));
    let weakened_approval = recovered.rebind_provider(
        target,
        Arc::new(
            TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))
                .with_approval(ApprovalRequirement::Never),
        ),
    );
    assert_eq!(weakened_approval, Err(BrokerError::ProviderBindingMismatch));
    recovered
        .rebind_provider(
            target,
            Arc::new(TestProvider::new(capability, Arc::new(AtomicUsize::new(0)))),
        )
        .unwrap();
    drop(recovered);
    drop(store);
    remove_database(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_during_started_commit_prevents_provider_execution() {
    let path = database_path("started-cancellation");
    let sqlite = SqliteStore::open(&path).unwrap();
    let store = Arc::new(HookStore {
        inner: sqlite,
        hook: Mutex::new(None),
    });
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let target = broker
        .register(Arc::new(
            TestProvider::new(capability, calls.clone()).without_approval(),
        ))
        .unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();

    let first = store.clone();
    let cancelling_broker = broker.clone();
    let cancelling_grant = grant.clone();
    store.on_next_commit(move || {
        let second = first.clone();
        first.on_next_commit(move || {
            second.on_next_commit({
                let broker = cancelling_broker.clone();
                let grant = cancelling_grant.clone();
                move || broker.cancel_in_flight(grant.id())
            });
        });
    });
    let result = broker
        .invoke(
            &token,
            TaskId::new(1),
            serde_json::json!({"message": "cancel during start"}),
        )
        .await;

    assert!(
        matches!(result, Err(BrokerError::Provider(CallError::Cancelled))),
        "provider escaped Started cancellation: {result:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(broker);
    drop(store);
    remove_database(&path);
}

#[tokio::test]
async fn registration_pins_mutable_provider_policy() {
    let path = database_path("mutable-registration");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let provider = Arc::new(MutableProvider::new(capability, "registered"));
    let target = broker.register(provider.clone()).unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({
        "idempotency_key": "registered-key",
        "message": "registered policy",
    });
    let digest = Broker::request_digest(capability, "1.0.0", &args);
    broker
        .grant_approval(
            grant.principal(),
            grant.grant_chain(),
            capability,
            "1.0.0".into(),
            digest.clone(),
            Duration::from_secs(60),
            PrincipalId::new(999),
        )
        .unwrap();
    provider.mutate(|descriptor| {
        descriptor.approval = ApprovalRequirement::Never;
        descriptor.idempotency = IdempotencySemantics::None;
        descriptor.declared_cost = Money::from_dollars(100);
        descriptor.version = "9.9.9".into();
    });

    let first = broker
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap();
    assert_eq!(first.value["source"], "registered");
    let replay = broker.invoke(&token, TaskId::new(1), args).await.unwrap();
    assert_eq!(replay.value, first.value);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(grant.calls_used(), 1);
    assert_eq!(grant.cost_spent(), Money::ZERO);
    let requested: Vec<_> = broker
        .events()
        .entries()
        .iter()
        .filter_map(|entry| match &entry.event {
            Event::CapabilityRequested {
                version,
                request_digest,
                ..
            } => Some((version.clone(), request_digest.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(requested.len(), 2);
    for (version, request_digest) in requested {
        assert_eq!(version, "1.0.0");
        assert_eq!(request_digest, digest);
    }
    for (_, value) in store.entries(Namespace::Invocations).unwrap() {
        let record: agent9_broker::InvocationRecord = serde_json::from_slice(&value).unwrap();
        assert_eq!(record.declared_cost, Money::from_dollars(1));
    }
    drop(broker);
    drop(store);
    remove_database(&path);
}

#[tokio::test]
async fn rebind_pins_mutable_provider_policy() {
    let path = database_path("mutable-rebind");
    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let capability = broker.ids().capability().unwrap();
    let original = Arc::new(MutableProvider::new(capability, "original"));
    let target = broker.register(original).unwrap();
    let grant = ControlPlane::new(&broker)
        .issue_grant(PrincipalId::new(1), Rights::INVOKE, limits(0))
        .unwrap();
    let token = *ControlPlane::new(&broker)
        .issue_cap(target, grant.clone(), TaskId::new(1))
        .unwrap()
        .token_bytes();
    let args = serde_json::json!({
        "idempotency_key": "original-key",
        "message": "original policy",
    });
    let digest = Broker::request_digest(capability, "1.0.0", &args);
    broker
        .grant_approval(
            grant.principal(),
            grant.grant_chain(),
            capability,
            "1.0.0".into(),
            digest,
            Duration::from_secs(60),
            PrincipalId::new(999),
        )
        .unwrap();
    broker
        .invoke(&token, TaskId::new(1), args.clone())
        .await
        .unwrap();
    drop(broker);
    drop(store);

    let store = SqliteStore::open(&path).unwrap();
    let broker = Arc::new(Broker::recover(store.clone()).unwrap());
    let rebound = Arc::new(MutableProvider::new(capability, "rebound"));
    broker.rebind_provider(target, rebound.clone()).unwrap();
    rebound.mutate(|descriptor| {
        descriptor.approval = ApprovalRequirement::Never;
        descriptor.idempotency = IdempotencySemantics::None;
        descriptor.declared_cost = Money::ZERO;
        descriptor.version = "9.9.9".into();
    });
    let unapproved = serde_json::json!({
        "idempotency_key": "unapproved-key",
        "message": "approval must still be required",
    });
    let error = broker
        .invoke(&token, TaskId::new(1), unapproved)
        .await
        .unwrap_err();
    assert!(
        matches!(error, BrokerError::ApprovalRequired(_)),
        "{error:?}"
    );
    assert_eq!(rebound.calls.load(Ordering::SeqCst), 0);

    let replay = broker.invoke(&token, TaskId::new(1), args).await.unwrap();
    assert_eq!(replay.value["source"], "original");
    assert_eq!(rebound.calls.load(Ordering::SeqCst), 0);
    drop(broker);
    drop(store);
    remove_database(&path);
}
