use crate::{Approval, BrokerError};
use agent9_capability::CallError;
use agent9_event::{Event, EventLog};
use agent9_grant::{Grant, GrantSnapshot};
use agent9_namespace::{CapRegistry, CapSnapshot};
use agent9_store::{Namespace, Store, StoreError, WriteBatch};
use agent9_types::{
    ApprovalId, ArtifactId, CapabilityId, Descriptor, GrantId, IdAllocator, IdGen, InvocationId,
    Money, PrincipalId, TargetId, TaskId, TerminalState,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ProviderRecord {
    pub target: TargetId,
    pub descriptor: Descriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InvocationStage {
    Requested,
    Reserved,
    Started,
    Completed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvocationRecord {
    pub invocation: InvocationId,
    pub task: TaskId,
    pub capability: CapabilityId,
    pub grant: GrantId,
    pub principal: PrincipalId,
    pub request_digest: String,
    pub declared_cost: Money,
    pub idempotency_key: Option<String>,
    pub stage: InvocationStage,
    pub terminal: Option<TerminalState>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum IdempotencyOutcome {
    InFlight,
    Completed {
        result: Result<Value, CallError>,
        terminal: TerminalState,
        #[serde(default)]
        artifacts: Vec<ArtifactId>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct IdempotencyRecord {
    pub grant: GrantId,
    pub capability: CapabilityId,
    pub key: String,
    pub invocation: InvocationId,
    pub request_digest: String,
    pub outcome: IdempotencyOutcome,
}

pub(crate) fn persistent_ids(store: Arc<dyn Store>) -> IdGen {
    let allocator: Arc<dyn IdAllocator> = store;
    IdGen::persistent(allocator)
}

pub(crate) fn put_grant(
    batch: &mut WriteBatch,
    snapshot: &GrantSnapshot,
) -> Result<(), StoreError> {
    batch.put(
        Namespace::Grants,
        snapshot.id.get().to_be_bytes().to_vec(),
        serde_json::to_vec(snapshot)?,
    );
    Ok(())
}

pub(crate) fn put_capability(
    batch: &mut WriteBatch,
    snapshot: &CapSnapshot,
) -> Result<(), StoreError> {
    batch.put(
        Namespace::Capabilities,
        snapshot.token.to_vec(),
        serde_json::to_vec(snapshot)?,
    );
    Ok(())
}

pub(crate) fn put_provider(
    batch: &mut WriteBatch,
    record: &ProviderRecord,
) -> Result<(), StoreError> {
    batch.put(
        Namespace::Providers,
        record.target.get().to_be_bytes().to_vec(),
        serde_json::to_vec(record)?,
    );
    Ok(())
}

pub(crate) fn put_approval(batch: &mut WriteBatch, approval: &Approval) -> Result<(), StoreError> {
    batch.put(
        Namespace::Approvals,
        approval.id.get().to_be_bytes().to_vec(),
        serde_json::to_vec(approval)?,
    );
    Ok(())
}

pub(crate) fn put_invocation(
    batch: &mut WriteBatch,
    record: &InvocationRecord,
) -> Result<(), StoreError> {
    batch.put(
        Namespace::Invocations,
        record.invocation.get().to_be_bytes().to_vec(),
        serde_json::to_vec(record)?,
    );
    Ok(())
}

pub(crate) fn put_idempotency(
    batch: &mut WriteBatch,
    record: &IdempotencyRecord,
) -> Result<(), StoreError> {
    batch.put(
        Namespace::Idempotency,
        idempotency_key(record.grant, record.capability, &record.key),
        serde_json::to_vec(record)?,
    );
    Ok(())
}

/// Reserves a key for execution. Fails with `RecordExists` if the key is
/// already claimed: two writers must never both reserve the same key and
/// both execute. Replacing a record is only allowed through
/// [`finalize_idempotency`], which the owner of the reservation calls.
pub(crate) fn reserve_idempotency(
    batch: &mut WriteBatch,
    record: &IdempotencyRecord,
) -> Result<(), StoreError> {
    batch.put_if_absent(
        Namespace::Idempotency,
        idempotency_key(record.grant, record.capability, &record.key),
        serde_json::to_vec(record)?,
    );
    Ok(())
}

/// Replaces a reservation with its final outcome. Only ever called by the
/// invocation that owns the reservation (broker guards the in-memory table
/// on `record.invocation == invocation && InFlight` before reaching here).
pub(crate) fn finalize_idempotency(
    batch: &mut WriteBatch,
    record: &IdempotencyRecord,
) -> Result<(), StoreError> {
    put_idempotency(batch, record)
}

pub(crate) fn delete_idempotency(
    batch: &mut WriteBatch,
    grant: GrantId,
    capability: CapabilityId,
    key: &str,
) {
    batch.delete(
        Namespace::Idempotency,
        idempotency_key(grant, capability, key),
    );
}

pub(crate) fn load_grants(
    store: &Arc<dyn Store>,
) -> Result<HashMap<GrantId, Arc<Grant>>, BrokerError> {
    let mut snapshots = Vec::new();
    for (key, value) in store.entries(Namespace::Grants)? {
        let snapshot: GrantSnapshot = serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != snapshot.id.get().to_be_bytes() {
            return Err(invalid_record("grant key mismatch"));
        }
        snapshots.push(snapshot);
    }
    Grant::restore_snapshots(snapshots)
        .map_err(|error| invalid_record(&format!("invalid grant records: {error}")))
}

pub(crate) fn load_capabilities(
    store: &Arc<dyn Store>,
    grants: &HashMap<GrantId, Arc<Grant>>,
) -> Result<CapRegistry, BrokerError> {
    let mut snapshots = Vec::new();
    for (key, value) in store.entries(Namespace::Capabilities)? {
        let snapshot: CapSnapshot = serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != snapshot.token {
            return Err(invalid_record("capability key mismatch"));
        }
        snapshots.push(snapshot);
    }
    CapRegistry::restore(snapshots, grants)
        .map_err(|error| invalid_record(&format!("invalid capability records: {error}")))
}

pub(crate) fn load_providers(
    store: &Arc<dyn Store>,
) -> Result<HashMap<TargetId, Arc<Descriptor>>, BrokerError> {
    let mut providers = HashMap::new();
    let mut identities = HashSet::new();
    for (key, value) in store.entries(Namespace::Providers)? {
        let record: ProviderRecord = serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != record.target.get().to_be_bytes() {
            return Err(invalid_record("provider key mismatch"));
        }
        crate::validate_descriptor_input_schema(&record.descriptor)
            .map_err(|error| invalid_record(&format!("invalid provider descriptor: {error}")))?;
        crate::validate_descriptor_output_schema(&record.descriptor)
            .map_err(|error| invalid_record(&format!("invalid provider descriptor: {error}")))?;
        let identity = (record.descriptor.id, record.descriptor.version.clone());
        if !identities.insert(identity) {
            return Err(invalid_record(&format!(
                "duplicate provider identity: {:?} version {}",
                record.descriptor.id, record.descriptor.version
            )));
        }
        providers.insert(record.target, Arc::new(record.descriptor));
    }
    Ok(providers)
}

pub(crate) fn load_approvals(
    store: &Arc<dyn Store>,
) -> Result<HashMap<ApprovalId, Approval>, BrokerError> {
    let mut approvals = HashMap::new();
    for (key, value) in store.entries(Namespace::Approvals)? {
        let approval: Approval = serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != approval.id.get().to_be_bytes() {
            return Err(invalid_record("approval key mismatch"));
        }
        approvals.insert(approval.id, approval);
    }
    Ok(approvals)
}

pub(crate) fn load_idempotency(
    store: &Arc<dyn Store>,
) -> Result<HashMap<(GrantId, CapabilityId, String), IdempotencyRecord>, BrokerError> {
    let mut records = HashMap::new();
    for (key, value) in store.entries(Namespace::Idempotency)? {
        let record: IdempotencyRecord = serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != idempotency_key(record.grant, record.capability, &record.key) {
            return Err(invalid_record("idempotency key mismatch"));
        }
        records.insert(
            (record.grant, record.capability, record.key.clone()),
            record,
        );
    }
    Ok(records)
}

pub(crate) fn reconcile_interrupted(
    store: &Arc<dyn Store>,
    events: &Arc<EventLog>,
    idempotency: &mut HashMap<(GrantId, CapabilityId, String), IdempotencyRecord>,
) -> Result<(), BrokerError> {
    for (key, value) in store.entries(Namespace::Invocations)? {
        let mut record: InvocationRecord =
            serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != record.invocation.get().to_be_bytes() {
            return Err(invalid_record("invocation key mismatch"));
        }
        if record.stage == InvocationStage::Completed {
            continue;
        }

        let error = CallError::Unknown(format!(
            "invocation interrupted after {:?} stage",
            record.stage
        ));
        record.stage = InvocationStage::Completed;
        record.terminal = Some(TerminalState::Unknown);
        let mut batch = WriteBatch::new();
        put_invocation(&mut batch, &record)?;
        let completed = record.idempotency_key.as_ref().and_then(|key| {
            let cache_key = (record.grant, record.capability, key.clone());
            if idempotency
                .get(&cache_key)
                .is_some_and(|existing| existing.invocation != record.invocation)
            {
                return None;
            }
            Some(IdempotencyRecord {
                grant: record.grant,
                capability: record.capability,
                key: key.clone(),
                invocation: record.invocation,
                request_digest: record.request_digest.clone(),
                outcome: IdempotencyOutcome::Completed {
                    result: Err(error.clone()),
                    terminal: TerminalState::Unknown,
                    artifacts: vec![],
                },
            })
        });
        if let Some(completed) = &completed {
            put_idempotency(&mut batch, completed)?;
        }
        events.append_with(
            Event::InvocationFailed {
                invocation: record.invocation,
                terminal: TerminalState::Unknown,
                error: error.to_string(),
            },
            batch,
        )?;
        if let Some(completed) = completed {
            idempotency.insert(
                (completed.grant, completed.capability, completed.key.clone()),
                completed,
            );
        }
    }
    Ok(())
}

fn idempotency_key(grant: GrantId, capability: CapabilityId, key: &str) -> Vec<u8> {
    let mut storage_key = Vec::with_capacity(16 + key.len());
    storage_key.extend_from_slice(&grant.get().to_be_bytes());
    storage_key.extend_from_slice(&capability.get().to_be_bytes());
    storage_key.extend_from_slice(key.as_bytes());
    storage_key
}

fn invalid_record(message: &str) -> BrokerError {
    StoreError::InvalidRecord(message.into()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_preserves_newer_invocation_completed_outcome() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "agent9-keyed-recovery-{}-{nonce}.sqlite3",
            std::process::id()
        ));
        let store: Arc<dyn Store> = agent9_store::SqliteStore::open(&path).unwrap();
        let first = InvocationId::new(1);
        let second = InvocationId::new(2);
        let grant = GrantId::new(3);
        let capability = CapabilityId::new(4);
        let key = "shared-key".to_string();
        let interrupted = InvocationRecord {
            invocation: first,
            task: TaskId::new(5),
            capability,
            grant,
            principal: PrincipalId::new(6),
            request_digest: "matching-digest".into(),
            declared_cost: Money::from_dollars(1),
            idempotency_key: Some(key.clone()),
            stage: InvocationStage::Requested,
            terminal: None,
        };
        let completed = IdempotencyRecord {
            grant,
            capability,
            key: key.clone(),
            invocation: second,
            request_digest: "matching-digest".into(),
            outcome: IdempotencyOutcome::Completed {
                result: Ok(serde_json::json!({"winner": "second"})),
                terminal: TerminalState::Succeeded,
                artifacts: vec![],
            },
        };
        let mut batch = WriteBatch::new();
        put_invocation(&mut batch, &interrupted).unwrap();
        put_idempotency(&mut batch, &completed).unwrap();
        store.commit(batch).unwrap();
        let events = EventLog::recover(store.clone()).unwrap();
        let mut idempotency = load_idempotency(&store).unwrap();

        reconcile_interrupted(&store, &events, &mut idempotency).unwrap();

        let stored = store
            .read(
                Namespace::Idempotency,
                &idempotency_key(grant, capability, &key),
            )
            .unwrap()
            .expect("completed outcome remains stored");
        let stored: IdempotencyRecord = serde_json::from_slice(&stored).unwrap();
        assert_eq!(stored.invocation, second);
        assert!(matches!(
            stored.outcome,
            IdempotencyOutcome::Completed {
                result: Ok(Value::Object(_)),
                terminal: TerminalState::Succeeded,
                ..
            }
        ));
        let cached = idempotency.get(&(grant, capability, key)).unwrap();
        assert_eq!(cached.invocation, second);
        let interrupted = store
            .read(Namespace::Invocations, &first.get().to_be_bytes())
            .unwrap()
            .expect("interrupted record remains stored");
        let interrupted: InvocationRecord = serde_json::from_slice(&interrupted).unwrap();
        assert_eq!(interrupted.stage, InvocationStage::Completed);
        assert_eq!(interrupted.terminal, Some(TerminalState::Unknown));
        assert!(events.entries().iter().any(|entry| matches!(
            &entry.event,
            Event::InvocationFailed { invocation, terminal, .. }
                if *invocation == first && *terminal == TerminalState::Unknown
        )));
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }

    #[test]
    fn legacy_completed_outcome_decodes_without_artifacts() {
        let legacy = serde_json::json!({
            "Completed": {
                "result": {"Ok": {"legacy": true}},
                "terminal": "Succeeded"
            }
        });

        let decoded: IdempotencyOutcome = serde_json::from_value(legacy).unwrap();
        let encoded = serde_json::to_value(decoded).unwrap();

        assert_eq!(encoded["Completed"]["artifacts"], serde_json::json!([]));
    }
}
