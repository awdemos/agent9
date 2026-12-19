use crate::{Approval, BrokerError};
use agent9_capability::CallError;
use agent9_event::{Event, EventLog};
use agent9_grant::{Grant, GrantSnapshot};
use agent9_namespace::{CapRegistry, CapSnapshot};
use agent9_store::{Namespace, Store, StoreError, WriteBatch};
use agent9_types::{
    ApprovalId, CapabilityId, Descriptor, GrantId, IdAllocator, IdGen, InvocationId, Money,
    PrincipalId, TargetId, TaskId, TerminalState,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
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
    for (key, value) in store.entries(Namespace::Providers)? {
        let record: ProviderRecord = serde_json::from_slice(&value).map_err(StoreError::from)?;
        if key != record.target.get().to_be_bytes() {
            return Err(invalid_record("provider key mismatch"));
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
        let completed = record
            .idempotency_key
            .as_ref()
            .map(|key| IdempotencyRecord {
                grant: record.grant,
                capability: record.capability,
                key: key.clone(),
                invocation: record.invocation,
                request_digest: record.request_digest.clone(),
                outcome: IdempotencyOutcome::Completed {
                    result: Err(error.clone()),
                    terminal: TerminalState::Unknown,
                },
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
