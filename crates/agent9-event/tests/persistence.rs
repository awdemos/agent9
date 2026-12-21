use agent9_event::{ArtifactStore, Event, EventLog};
use agent9_store::{Namespace, SqliteStore, Store, StoreError, WriteBatch};
use agent9_types::{ArtifactId, IdAllocator, IdGen, IdGenError, TaskId};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

struct TestDatabase {
    path: PathBuf,
}

impl TestDatabase {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "agent9-event-{}-{name}.sqlite3",
            std::process::id()
        ));
        let database = Self { path };
        database.remove_files();
        database
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn remove_files(&self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = OsString::from(&self.path);
            path.push(suffix);
            let _ = fs::remove_file(PathBuf::from(path));
        }
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        self.remove_files();
    }
}

#[test]
fn persistent_ids_advance_across_reopen() {
    let database = TestDatabase::new("persistent-ids");
    let store = SqliteStore::open(database.path()).unwrap();
    let ids = IdGen::persistent(store.clone());
    let first = ids.capability().unwrap();

    drop(ids);
    drop(store);
    let reopened = SqliteStore::open(database.path()).unwrap();
    let recovered = IdGen::persistent(reopened);
    let second = recovered.capability().unwrap();

    assert!(second > first, "second ID {second} must follow {first}");
}

#[test]
fn interleaved_generators_claim_unique_monotonic_ids() {
    let database = TestDatabase::new("interleaved-ids");
    let store = SqliteStore::open(database.path()).unwrap();
    let first_generator = IdGen::persistent(store.clone());
    let second_generator = IdGen::persistent(store.clone());
    let mut allocated = Vec::new();
    let mut high_water = Vec::new();

    allocated.push(first_generator.task().unwrap());
    high_water.push(read_next_id(&store));
    allocated.push(second_generator.task().unwrap());
    high_water.push(read_next_id(&store));

    allocated.push(first_generator.task().unwrap());
    high_water.push(read_next_id(&store));
    allocated.push(second_generator.task().unwrap());
    high_water.push(read_next_id(&store));

    assert_eq!(
        allocated,
        [0, 1, 2, 3].map(TaskId::new),
        "interleaved generators must not reuse a stale high-water value"
    );
    assert_eq!(high_water, [1, 2, 3, 4]);
}

fn read_next_id(store: &SqliteStore) -> u64 {
    let bytes: [u8; 8] = store
        .read(Namespace::Meta, b"next_id")
        .unwrap()
        .unwrap()
        .try_into()
        .unwrap();
    u64::from_be_bytes(bytes)
}

#[test]
fn events_and_artifacts_survive_reopen() {
    let database = TestDatabase::new("events-artifacts");
    let store = SqliteStore::open(database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let artifacts = ArtifactStore::recover(store.clone()).unwrap();
    let logged = events
        .append(Event::NamespaceConstructed {
            task: TaskId::new(7),
            generation: 3,
        })
        .unwrap();
    let bytes = vec![0, 255, 1, 0, 128, 42];
    let digest = blake3::hash(&bytes);
    let artifact = artifacts.put(bytes.clone()).unwrap();

    drop(artifacts);
    drop(events);
    drop(store);
    let reopened = SqliteStore::open(database.path()).unwrap();
    let recovered_events = EventLog::recover(reopened.clone()).unwrap();
    let recovered_artifacts = ArtifactStore::recover(reopened).unwrap();

    assert_eq!(recovered_events.len(), 1);
    assert_eq!(recovered_events.entries()[0].hash, logged.hash);
    assert_eq!(recovered_events.entries()[0].prev_hash, logged.prev_hash);
    assert_eq!(recovered_events.entries()[0].seq, logged.seq);
    recovered_events.verify().unwrap();
    assert!(recovered_artifacts.contains(artifact));
    assert_eq!(recovered_artifacts.get(artifact).unwrap(), bytes);
    assert_eq!(
        blake3::hash(&recovered_artifacts.get(artifact).unwrap()),
        digest
    );
    assert_eq!(recovered_artifacts.put(bytes).unwrap(), artifact);
}

#[test]
fn dual_artifact_stores_cannot_reuse_ids() {
    let database = TestDatabase::new("dual-artifact-stores");
    let store = SqliteStore::open(database.path()).unwrap();
    let first = ArtifactStore::recover(store.clone()).unwrap();
    let second = ArtifactStore::recover(store.clone()).unwrap();

    let shared = b"shared".to_vec();
    let shared_id = first.put(shared.clone()).unwrap();
    assert_eq!(second.put(shared.clone()).unwrap(), shared_id);
    assert_eq!(first.put(shared.clone()).unwrap(), shared_id);
    assert_eq!(first.get(shared_id).unwrap(), shared);
    assert_eq!(second.get(shared_id).unwrap(), shared);

    let first_id = first.put(b"first".to_vec()).unwrap();
    let second_id = second.put(b"second".to_vec()).unwrap();
    assert_eq!(shared_id, ArtifactId::new(0));
    assert_eq!(first_id, ArtifactId::new(1));
    assert_eq!(second_id, ArtifactId::new(2));
    assert_eq!(first.get(first_id).unwrap(), b"first");
    assert_eq!(second.get(second_id).unwrap(), b"second");

    drop(first);
    drop(second);
    drop(store);
    let reopened = SqliteStore::open(database.path()).unwrap();
    let recovered = ArtifactStore::recover(reopened).unwrap();
    assert_eq!(recovered.get(shared_id).unwrap(), shared);
    assert_eq!(recovered.get(first_id).unwrap(), b"first");
    assert_eq!(recovered.get(second_id).unwrap(), b"second");
}

#[test]
fn append_with_commits_event_and_batch_atomically() {
    let database = TestDatabase::new("append-with");
    let store = SqliteStore::open(database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let mut batch = WriteBatch::new();
    batch.put(Namespace::Meta, b"state".to_vec(), b"snapshot".to_vec());

    events
        .append_with(
            Event::NamespaceConstructed {
                task: TaskId::new(9),
                generation: 2,
            },
            batch,
        )
        .unwrap();

    assert_eq!(
        store.read(Namespace::Meta, b"state").unwrap(),
        Some(b"snapshot".to_vec())
    );
    let recovered = EventLog::recover(store).unwrap();
    assert_eq!(recovered.len(), 1);
    recovered.verify().unwrap();
}

#[test]
fn append_many_with_commits_all_events_and_state_atomically() {
    let database = TestDatabase::new("append-many-with");
    let store = SqliteStore::open(database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let mut batch = WriteBatch::new();
    batch.put(Namespace::Meta, b"state".to_vec(), b"snapshot".to_vec());

    events
        .append_many_with(
            vec![
                Event::GrantRevoked {
                    grant: agent9_types::GrantId::new(1),
                },
                Event::GrantRevoked {
                    grant: agent9_types::GrantId::new(2),
                },
            ],
            batch,
        )
        .unwrap();

    assert_eq!(events.len(), 2);
    assert!(events.verify().is_ok());
    assert_eq!(
        store.read(Namespace::Meta, b"state").unwrap(),
        Some(b"snapshot".to_vec())
    );
    let recovered = EventLog::recover(store).unwrap();
    assert_eq!(recovered.len(), 2);
    assert!(recovered.verify().is_ok());
    assert_eq!(recovered.entries()[1].hash, events.entries()[1].hash);
}

#[test]
fn dual_event_logs_cannot_overwrite_history() {
    let database = TestDatabase::new("dual-event-logs");
    let store = SqliteStore::open(database.path()).unwrap();
    let first = EventLog::recover(store.clone()).unwrap();
    let stale = EventLog::recover(store.clone()).unwrap();
    let logged = first
        .append(Event::NamespaceConstructed {
            task: TaskId::new(1),
            generation: 1,
        })
        .unwrap();
    let mut batch = WriteBatch::new();
    batch.put(
        Namespace::Meta,
        b"stale-state".to_vec(),
        b"rejected".to_vec(),
    );

    let error = stale
        .append_with(
            Event::NamespaceConstructed {
                task: TaskId::new(2),
                generation: 2,
            },
            batch,
        )
        .unwrap_err();

    assert!(matches!(
        error,
        agent9_event::EventError::Storage(StoreError::RecordExists {
            namespace: Namespace::Events,
            ..
        })
    ));
    assert_eq!(
        store.read(Namespace::Events, &0_u64.to_be_bytes()).unwrap(),
        Some(serde_json::to_vec(&logged).unwrap())
    );
    assert_eq!(store.read(Namespace::Meta, b"stale-state").unwrap(), None);
    assert_eq!(stale.len(), 0);
    let recovered = EventLog::recover(store).unwrap();
    assert_eq!(recovered.entries()[0].hash, logged.hash);
}

#[test]
fn event_batches_cannot_mutate_event_namespace() {
    let delete_database = TestDatabase::new("event-batch-delete");
    let store = SqliteStore::open(delete_database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let logged = events
        .append(Event::NamespaceConstructed {
            task: TaskId::new(3),
            generation: 1,
        })
        .unwrap();
    let persisted = serde_json::to_vec(&logged).unwrap();
    let mut delete = WriteBatch::new();
    delete.delete(Namespace::Events, 0_u64.to_be_bytes().to_vec());

    let error = events.append_many_with(Vec::new(), delete).unwrap_err();

    assert!(matches!(
        error,
        agent9_event::EventError::Storage(StoreError::InvalidRecord(_))
    ));
    assert_eq!(
        store.read(Namespace::Events, &0_u64.to_be_bytes()).unwrap(),
        Some(persisted)
    );
    assert_eq!(events.len(), 1);

    let put_database = TestDatabase::new("event-batch-put");
    let store = SqliteStore::open(put_database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let mut put = WriteBatch::new();
    put.put(
        Namespace::Events,
        99_u64.to_be_bytes().to_vec(),
        b"caller-controlled".to_vec(),
    );

    let error = events
        .append_many_with(
            vec![Event::NamespaceConstructed {
                task: TaskId::new(4),
                generation: 1,
            }],
            put,
        )
        .unwrap_err();

    assert!(matches!(
        error,
        agent9_event::EventError::Storage(StoreError::InvalidRecord(_))
    ));
    assert!(store.entries(Namespace::Events).unwrap().is_empty());
    assert_eq!(events.len(), 0);
}

#[test]
fn recovery_rejects_a_broken_event_chain() {
    let database = TestDatabase::new("broken-chain");
    let store = SqliteStore::open(database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let mut logged = events
        .append(Event::NamespaceConstructed {
            task: TaskId::new(4),
            generation: 1,
        })
        .unwrap();
    logged.hash = [0; 32];
    let mut batch = WriteBatch::new();
    batch.put(
        Namespace::Events,
        0_u64.to_be_bytes().to_vec(),
        serde_json::to_vec(&logged).unwrap(),
    );
    store.commit(batch).unwrap();

    let error = EventLog::recover(store).unwrap_err();
    assert!(
        matches!(
            error,
            agent9_event::EventError::Storage(
                StoreError::EventChain(_) | StoreError::InvalidRecord(_)
            )
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn recovery_rejects_an_event_under_the_wrong_sequence_key() {
    let database = TestDatabase::new("misplaced-event");
    let store = SqliteStore::open(database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    let logged = events
        .append(Event::NamespaceConstructed {
            task: TaskId::new(5),
            generation: 1,
        })
        .unwrap();
    let value = serde_json::to_vec(&logged).unwrap();
    let mut batch = WriteBatch::new();
    batch.delete(Namespace::Events, 0_u64.to_be_bytes().to_vec());
    batch.put(
        Namespace::Events,
        1_u64.to_be_bytes().to_vec(),
        value.clone(),
    );
    store.commit(batch).unwrap();

    let error = EventLog::recover(store.clone()).unwrap_err();

    assert!(matches!(
        error,
        agent9_event::EventError::Storage(StoreError::InvalidRecord(_))
    ));
    assert_eq!(
        store.read(Namespace::Events, &1_u64.to_be_bytes()).unwrap(),
        Some(value),
        "rejecting recovery must leave the original event untouched"
    );
}

#[test]
fn missing_next_id_metadata_is_a_storage_error() {
    let database = TestDatabase::new("missing-next-id");
    let store = SqliteStore::open(database.path()).unwrap();
    let mut batch = WriteBatch::new();
    batch.delete(Namespace::Meta, b"next_id".to_vec());
    store.commit(batch).unwrap();

    let error = store.next_id().unwrap_err();

    assert_eq!(
        error,
        IdGenError::Storage("missing next_id metadata".into())
    );
}

#[test]
fn artifact_recovery_rejects_a_digest_mismatch() {
    let database = TestDatabase::new("broken-artifact");
    let store = SqliteStore::open(database.path()).unwrap();
    let artifacts = ArtifactStore::recover(store.clone()).unwrap();
    let artifact = artifacts.put(b"original".to_vec()).unwrap();
    let key = artifact.get().to_be_bytes().to_vec();
    let (_, value) = store
        .entries(Namespace::Artifacts)
        .unwrap()
        .into_iter()
        .find(|(stored_key, _)| stored_key == &key)
        .unwrap();
    let mut record: serde_json::Value = serde_json::from_slice(&value).unwrap();
    record["digest"] = serde_json::Value::String(blake3::hash(b"changed").to_hex().to_string());
    let mut batch = WriteBatch::new();
    batch.put(
        Namespace::Artifacts,
        key,
        serde_json::to_vec(&record).unwrap(),
    );
    store.commit(batch).unwrap();

    let error = ArtifactStore::recover(store).unwrap_err();
    assert!(matches!(
        error,
        agent9_event::ArtifactError::Storage(StoreError::InvalidRecord(_))
    ));
}

#[test]
fn artifact_recovery_rejects_duplicate_digests_without_overwriting_history() {
    let database = TestDatabase::new("duplicate-artifact-digest");
    let store = SqliteStore::open(database.path()).unwrap();
    let artifacts = ArtifactStore::recover(store.clone()).unwrap();
    let artifact = artifacts.put(b"original".to_vec()).unwrap();
    let (_, value) = store
        .entries(Namespace::Artifacts)
        .unwrap()
        .into_iter()
        .find(|(key, _)| key == &artifact.get().to_be_bytes())
        .unwrap();
    let mut duplicate: serde_json::Value = serde_json::from_slice(&value).unwrap();
    duplicate["id"] = serde_json::Value::Number(1.into());
    let duplicate_value = serde_json::to_vec(&duplicate).unwrap();
    let mut batch = WriteBatch::new();
    batch.put(
        Namespace::Artifacts,
        1_u64.to_be_bytes().to_vec(),
        duplicate_value.clone(),
    );
    store.commit(batch).unwrap();

    let error = ArtifactStore::recover(store.clone()).unwrap_err();

    assert!(matches!(
        error,
        agent9_event::ArtifactError::Storage(StoreError::InvalidRecord(message)) if message == "duplicate artifact digest"
    ));
    assert_eq!(
        store
            .read(Namespace::Artifacts, &0_u64.to_be_bytes())
            .unwrap(),
        Some(value)
    );
    assert_eq!(
        store
            .read(Namespace::Artifacts, &1_u64.to_be_bytes())
            .unwrap(),
        Some(duplicate_value)
    );
}

#[derive(Debug)]
struct FailSecondCommitStore {
    inner: Arc<SqliteStore>,
    commits: Mutex<usize>,
}

impl Store for FailSecondCommitStore {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.read(namespace, key)
    }

    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        self.inner.entries(namespace)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let mut commits = self.commits.lock().expect("commit counter poisoned");
        *commits += 1;
        if *commits == 2 {
            return Err(StoreError::InvalidRecord("injected retry failure".into()));
        }
        drop(commits);
        self.inner.commit(batch)
    }
}

impl IdAllocator for FailSecondCommitStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        self.inner.next_id()
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        self.inner.reserve_next(expected, next)
    }
}

#[test]
fn failed_artifact_retry_preserves_only_adopted_winner() {
    let database = TestDatabase::new("failed-artifact-retry");
    let store = SqliteStore::open(database.path()).unwrap();
    let failing = Arc::new(FailSecondCommitStore {
        inner: store.clone(),
        commits: Mutex::new(0),
    });
    let stale = ArtifactStore::recover(failing).unwrap();
    let winner_store = ArtifactStore::recover(store).unwrap();
    let winner = winner_store.put(b"winner".to_vec()).unwrap();

    let error = stale.put(b"candidate".to_vec()).unwrap_err();

    assert!(matches!(
        error,
        agent9_event::ArtifactError::Storage(StoreError::InvalidRecord(message))
            if message == "injected retry failure"
    ));
    assert_eq!(stale.get(winner).unwrap(), b"winner");
    assert_eq!(stale.get(ArtifactId::new(1)), None);
    assert_eq!(stale.put(b"winner".to_vec()).unwrap(), winner);
}

#[derive(Debug)]
struct FailingStore;

impl Store for FailingStore {
    fn read(&self, _namespace: Namespace, _key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }

    fn entries(&self, _namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        Ok(Vec::new())
    }

    fn commit(&self, _batch: WriteBatch) -> Result<(), StoreError> {
        Err(StoreError::InvalidRecord("injected".into()))
    }
}

impl IdAllocator for FailingStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        Err(IdGenError::Storage("ID allocation unsupported".into()))
    }

    fn reserve_next(&self, _expected: u64, _next: u64) -> Result<(), IdGenError> {
        Err(IdGenError::Storage("ID allocation unsupported".into()))
    }
}

#[test]
fn failed_append_does_not_update_cache() {
    let events = EventLog::recover(Arc::new(FailingStore)).unwrap();

    let error = events
        .append(Event::NamespaceConstructed {
            task: TaskId::new(1),
            generation: 1,
        })
        .unwrap_err();

    assert!(matches!(
        error,
        agent9_event::EventError::Storage(StoreError::InvalidRecord(message)) if message == "injected"
    ));
    assert_eq!(events.len(), 0);
}

#[test]
fn failed_artifact_commit_does_not_update_caches() {
    let artifacts = ArtifactStore::recover(Arc::new(FailingStore)).unwrap();

    let error = artifacts.put(b"persistent".to_vec()).unwrap_err();

    assert!(matches!(
        error,
        agent9_event::ArtifactError::Storage(StoreError::InvalidRecord(message)) if message == "injected"
    ));
    assert!(!artifacts.contains(ArtifactId::new(0)));
    assert_eq!(artifacts.get(ArtifactId::new(0)), None);
}

#[test]
fn recovery_rejects_a_truncated_event_chain_tail() {
    let database = TestDatabase::new("truncated-tail");
    let store = SqliteStore::open(database.path()).unwrap();
    let events = EventLog::recover(store.clone()).unwrap();
    for _ in 0..3 {
        events
            .append(Event::NamespaceConstructed {
                task: TaskId::new(4),
                generation: 1,
            })
            .unwrap();
    }
    drop(events);

    // An attacker deletes the most recent entries. The surviving prefix still
    // chains internally, so only the head anchor can expose the truncation.
    let mut batch = WriteBatch::new();
    batch.delete(Namespace::Events, 2_u64.to_be_bytes().to_vec());
    batch.delete(Namespace::Events, 1_u64.to_be_bytes().to_vec());
    store.commit(batch).unwrap();

    let error = EventLog::recover(store).unwrap_err();
    assert!(
        matches!(
            error,
            agent9_event::EventError::Storage(StoreError::InvalidRecord(_))
        ),
        "truncation must be rejected, got: {error:?}"
    );
}
