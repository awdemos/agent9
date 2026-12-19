use crate::{Approval, BrokerError};
use agent9_capability::CallError;
use agent9_grant::{Grant, GrantSnapshot};
use agent9_namespace::{CapRegistry, CapSnapshot};
use agent9_store::{Namespace, Store, StoreError, WriteBatch};
use agent9_types::{
    ApprovalId, CapabilityId, Descriptor, GrantId, IdAllocator, IdGen, InvocationId, TargetId,
    TerminalState,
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
