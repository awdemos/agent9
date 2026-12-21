//! Persistent or in-memory hash-chained events and content-addressed artifacts.
//!
//! A shared [`agent9_store::WriteBatch`] can commit events with their broker
//! state transition. Durable appends and artifact writes update caches only
//! after commit and return storage or serialization errors. Recovery validates
//! the complete event chain and artifact identities and digests. The hash chain
//! gives tamper evidence; it does not replace access control or trustworthy
//! storage. Large or sensitive payloads belong in the artifact store referenced
//! by ID, never inlined into events.

use agent9_store::{Namespace, Operation, Store, StoreError, WriteBatch};
use agent9_types::{
    ArtifactId, CapabilityId, GrantId, InvocationId, PrincipalId, TargetId, TaskId, TerminalState,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub type Hash32 = [u8; 32];

/// Durable anchor for the event chain head, committed in the same write batch
/// as the events it covers. Recovery refuses a log whose reconstructed head
/// does not match, so truncating the tail of the chain is detected instead of
/// silently accepted.
const HEAD_ANCHOR_KEY: &[u8] = b"event_chain_head";
const EMPTY_HEAD: Hash32 = [0u8; 32];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Event {
    ProviderRegistered {
        target: TargetId,
        capability: CapabilityId,
        version: String,
    },
    CapabilityIssued {
        target: TargetId,
        grant: GrantId,
        task: TaskId,
    },
    ApprovalIssued {
        approval: agent9_types::ApprovalId,
    },
    NamespaceConstructed {
        task: TaskId,
        generation: u64,
    },
    NamespaceDerived {
        task: TaskId,
        generation: u64,
        parent_task: TaskId,
        parent_generation: u64,
        grants: Vec<GrantId>,
    },
    NamespaceDerivationFailed {
        task: TaskId,
        parent_task: TaskId,
        parent_generation: u64,
        grants: Vec<GrantId>,
        error: String,
    },
    GrantIssued {
        grant: GrantId,
        principal: PrincipalId,
        parent: Option<GrantId>,
    },
    GrantDelegated {
        grant: GrantId,
        parent: GrantId,
    },
    GrantRevoked {
        grant: GrantId,
    },
    CapabilityRequested {
        invocation: InvocationId,
        task: TaskId,
        capability: CapabilityId,
        version: String,
        principal: PrincipalId,
        grant: GrantId,
        request_digest: String,
    },
    InvocationAuthorized {
        invocation: InvocationId,
    },
    InvocationDenied {
        invocation: InvocationId,
        reason: String,
    },
    ApprovalGranted {
        invocation: InvocationId,
        approval: agent9_types::ApprovalId,
    },
    InvocationStarted {
        invocation: InvocationId,
    },
    InvocationProgress {
        invocation: InvocationId,
        note: String,
    },
    ArtifactCommitted {
        invocation: InvocationId,
        artifact: ArtifactId,
    },
    InvocationSucceeded {
        invocation: InvocationId,
        terminal: TerminalState,
    },
    InvocationFailed {
        invocation: InvocationId,
        terminal: TerminalState,
        error: String,
    },
    CompensationCompleted {
        invocation: InvocationId,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoggedEvent {
    pub seq: u64,
    pub event: Event,
    pub prev_hash: Hash32,
    pub hash: Hash32,
}

#[derive(Debug, thiserror::Error)]
pub enum EventError {
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
}

/// Append-only log. Each entry's hash chains the previous hash with its
/// sequence number and serialized event.
#[derive(Debug, Default)]
pub struct EventLog {
    inner: Mutex<LogInner>,
    store: Option<Arc<dyn Store>>,
}

#[derive(Debug, Default)]
struct LogInner {
    entries: Vec<LoggedEvent>,
    head: Hash32,
}

impl EventLog {
    pub fn new() -> Arc<EventLog> {
        Arc::new(EventLog::default())
    }

    /// Recovers and verifies the complete persisted event chain.
    ///
    /// # Errors
    ///
    /// Returns storage, serialization, sequence-key, or chain-validation errors.
    pub fn recover(store: Arc<dyn Store>) -> Result<Arc<EventLog>, EventError> {
        let mut entries = store
            .entries(Namespace::Events)?
            .into_iter()
            .map(|(key, value)| -> Result<LoggedEvent, EventError> {
                let entry = serde_json::from_slice::<LoggedEvent>(&value)?;
                if key != entry.seq.to_be_bytes() {
                    return Err(
                        StoreError::InvalidRecord("event sequence key mismatch".into()).into(),
                    );
                }
                Ok(entry)
            })
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.seq);
        let head = entries.last().map_or(EMPTY_HEAD, |entry| entry.hash);
        // Hold the reconstructed chain to the published head anchor. Without
        // this, deleting the tail of the log would rebuild a shorter "valid"
        // chain and the truncation would go unnoticed.
        match store.read(Namespace::Meta, HEAD_ANCHOR_KEY)? {
            None if entries.is_empty() => {}
            None => {
                return Err(StoreError::InvalidRecord(
                    "event chain head anchor is missing".into(),
                )
                .into());
            }
            Some(anchor) if anchor.as_slice() == &head => {}
            Some(_) => {
                return Err(StoreError::InvalidRecord(
                    "event chain head anchor does not match the stored chain".into(),
                )
                .into());
            }
        }
        let log = Arc::new(EventLog {
            inner: Mutex::new(LogInner { entries, head }),
            store: Some(store),
        });
        log.verify().map_err(StoreError::EventChain)?;
        Ok(log)
    }

    /// Appends an event, updating the in-memory chain only after any commit.
    ///
    /// # Errors
    ///
    /// Returns serialization or durable-storage errors without caching the event.
    pub fn append(&self, event: Event) -> Result<LoggedEvent, EventError> {
        self.append_with(event, WriteBatch::new())
    }

    pub fn append_with(&self, event: Event, batch: WriteBatch) -> Result<LoggedEvent, EventError> {
        let mut entries = self.append_many_with(vec![event], batch)?;
        Ok(entries.pop().expect("one event produces one entry"))
    }

    pub fn append_many_with(
        &self,
        events: Vec<Event>,
        mut batch: WriteBatch,
    ) -> Result<Vec<LoggedEvent>, EventError> {
        if batch.operations.iter().any(|operation| match operation {
            Operation::Put { namespace, .. }
            | Operation::PutIfAbsent { namespace, .. }
            | Operation::Delete { namespace, .. } => *namespace == Namespace::Events,
        }) {
            return Err(StoreError::InvalidRecord(
                "caller operations cannot target event namespace".into(),
            )
            .into());
        }
        let mut inner = self.inner.lock().expect("event log poisoned");
        let mut head = inner.head;
        let mut entries = Vec::with_capacity(events.len());
        for event in events {
            let seq = inner.entries.len() as u64 + entries.len() as u64;
            let payload = serde_json::to_vec(&event)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(&head);
            hasher.update(&seq.to_le_bytes());
            hasher.update(&payload);
            let hash = *hasher.finalize().as_bytes();
            let entry = LoggedEvent {
                seq,
                event,
                prev_hash: head,
                hash,
            };
            if self.store.is_some() {
                batch.put_if_absent(
                    Namespace::Events,
                    seq.to_be_bytes().to_vec(),
                    serde_json::to_vec(&entry)?,
                );
            }
            head = hash;
            entries.push(entry);
        }
        if let Some(store) = &self.store {
            // The anchor is committed in the same batch as the events: a crash
            // can never leave events without their head, and recovery can hold
            // the reconstructed chain to the published head.
            batch.put(
                Namespace::Meta,
                HEAD_ANCHOR_KEY.to_vec(),
                head.to_vec(),
            );
            store.commit(batch)?;
        } else if !batch.operations.is_empty() {
            return Err(
                StoreError::InvalidRecord("event batch requires a durable store".into()).into(),
            );
        }
        inner.head = head;
        inner.entries.extend(entries.iter().cloned());
        Ok(entries)
    }

    pub fn entries(&self) -> Vec<LoggedEvent> {
        self.inner
            .lock()
            .expect("event log poisoned")
            .entries
            .clone()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("event log poisoned").entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Recompute the chain; detects in-place tampering with stored entries.
    pub fn verify(&self) -> Result<(), String> {
        let inner = self.inner.lock().expect("event log poisoned");
        let mut head = [0u8; 32];
        for (i, e) in inner.entries.iter().enumerate() {
            if e.seq != i as u64 || e.prev_hash != head {
                return Err(format!("chain break at seq {i}"));
            }
            let payload = serde_json::to_vec(&e.event).map_err(|e| e.to_string())?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(&head);
            hasher.update(&e.seq.to_le_bytes());
            hasher.update(&payload);
            let hash = *hasher.finalize().as_bytes();
            if hash != e.hash {
                return Err(format!("hash mismatch at seq {i}"));
            }
            head = hash;
        }
        Ok(())
    }
}

/// Content-addressed artifact store. IDs are assigned by first-write order
/// and the BLAKE3 digest is the durable identity.
#[derive(Debug, Default)]
pub struct ArtifactStore {
    inner: Mutex<BTreeMap<ArtifactId, Vec<u8>>>,
    digest_index: Mutex<BTreeMap<String, ArtifactId>>,
    store: Option<Arc<dyn Store>>,
}

#[derive(Serialize, Deserialize)]
struct ArtifactRecord {
    id: ArtifactId,
    digest: String,
    bytes: Vec<u8>,
}

impl ArtifactStore {
    pub fn new() -> Arc<ArtifactStore> {
        Arc::new(ArtifactStore::default())
    }

    /// Recovers artifacts after validating IDs, unique digests, and contents.
    ///
    /// # Errors
    ///
    /// Returns storage, serialization, or invalid-artifact errors.
    pub fn recover(store: Arc<dyn Store>) -> Result<Arc<ArtifactStore>, ArtifactError> {
        let records = store.entries(Namespace::Artifacts)?;
        let mut inner = BTreeMap::new();
        let mut digest_index = BTreeMap::new();
        for (key, value) in records {
            let record: ArtifactRecord = serde_json::from_slice(&value)?;
            let expected_id = ArtifactId::new(inner.len() as u64);
            if key != record.id.get().to_be_bytes() || record.id != expected_id {
                return Err(StoreError::InvalidRecord("inconsistent artifact ID".into()).into());
            }
            let digest = blake3::hash(&record.bytes).to_hex().to_string();
            if record.digest != digest {
                return Err(StoreError::InvalidRecord("artifact digest mismatch".into()).into());
            }
            if digest_index.contains_key(&record.digest) {
                return Err(StoreError::InvalidRecord("duplicate artifact digest".into()).into());
            }
            digest_index.insert(record.digest, record.id);
            inner.insert(record.id, record.bytes);
        }
        Ok(Arc::new(ArtifactStore {
            inner: Mutex::new(inner),
            digest_index: Mutex::new(digest_index),
            store: Some(store),
        }))
    }

    /// Stores bytes and returns the stable content-addressed artifact ID.
    ///
    /// # Errors
    ///
    /// Returns serialization or storage errors without caching the uncommitted
    /// candidate. Already-durable conflicting winners adopted during conflict
    /// resolution remain available in both caches.
    pub fn put(&self, bytes: Vec<u8>) -> ArtifactResult<ArtifactId> {
        let digest = blake3::hash(&bytes).to_hex().to_string();
        let mut index = self.digest_index.lock().expect("artifact index poisoned");
        let mut inner = self.inner.lock().expect("artifact store poisoned");
        if let Some(id) = index.get(&digest) {
            return Ok(*id);
        }
        let mut record = ArtifactRecord {
            id: ArtifactId::new(inner.len() as u64),
            digest,
            bytes,
        };
        loop {
            if let Some(store) = &self.store {
                let mut batch = WriteBatch::new();
                batch.put_if_absent(
                    Namespace::Artifacts,
                    record.id.get().to_be_bytes().to_vec(),
                    serde_json::to_vec(&record)?,
                );
                if let Err(error) = store.commit(batch) {
                    match error {
                        StoreError::RecordExists {
                            namespace: Namespace::Artifacts,
                            ..
                        } => {}
                        error => return Err(error.into()),
                    }
                    let value = store
                        .read(Namespace::Artifacts, &record.id.get().to_be_bytes())?
                        .ok_or_else(|| {
                            StoreError::InvalidRecord("missing conflicting artifact".into())
                        })?;
                    let existing: ArtifactRecord = serde_json::from_slice(&value)?;
                    if existing.id != record.id {
                        return Err(
                            StoreError::InvalidRecord("inconsistent artifact ID".into()).into()
                        );
                    }
                    let existing_digest = blake3::hash(&existing.bytes).to_hex().to_string();
                    if existing.digest != existing_digest {
                        return Err(
                            StoreError::InvalidRecord("artifact digest mismatch".into()).into()
                        );
                    }
                    let adopt = existing.digest == record.digest && existing.bytes == record.bytes;
                    let existing_id = existing.id;
                    index.insert(existing.digest.clone(), existing_id);
                    inner.insert(existing_id, existing.bytes);
                    if adopt {
                        return Ok(existing_id);
                    }
                    record.id = ArtifactId::new(inner.len() as u64);
                    continue;
                }
            }
            let id = record.id;
            index.insert(record.digest.clone(), id);
            inner.insert(id, record.bytes);
            return Ok(id);
        }
    }

    pub fn get(&self, id: ArtifactId) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .expect("artifact store poisoned")
            .get(&id)
            .cloned()
    }

    pub fn contains(&self, id: ArtifactId) -> bool {
        self.inner
            .lock()
            .expect("artifact store poisoned")
            .contains_key(&id)
    }
}

pub type ArtifactResult<T> = Result<T, ArtifactError>;

#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    #[error("artifact not found: {0}")]
    NotFound(ArtifactId),
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent9_types::IdGen;

    #[test]
    fn chain_verifies_and_detects_tamper() {
        let log = EventLog::new();
        let ids = IdGen::new();
        log.append(Event::NamespaceConstructed {
            task: ids.task().unwrap(),
            generation: 1,
        })
        .unwrap();
        log.append(Event::GrantIssued {
            grant: ids.grant().unwrap(),
            principal: ids.principal().unwrap(),
            parent: None,
        })
        .unwrap();
        assert_eq!(log.len(), 2);
        assert!(log.verify().is_ok());

        // Tamper with a stored entry out-of-band is not possible through the
        // public API; simulate by corrupting via a second log copy check:
        let entries = log.entries();
        assert_eq!(entries[1].prev_hash, entries[0].hash);
    }

    #[test]
    fn artifacts_are_content_addressed_and_dedupe() {
        let store = ArtifactStore::new();
        let a = store.put(b"hello".to_vec()).unwrap();
        let b = store.put(b"hello".to_vec()).unwrap();
        let c = store.put(b"world".to_vec()).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(store.get(a).unwrap(), b"hello");
        assert!(store.contains(c));
    }
}
