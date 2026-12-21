//! The capability broker: the single authorized path to every provider.
//!
//! Persistent invocations commit Requested, Reserved, Started, and Completed
//! stages. Exact ancestor budget snapshots and idempotency transitions share
//! those transactions with their events. [`Broker::recover`] restores authority
//! and stable tokens, reconciles every interrupted invocation as structured
//! `Unknown` without provider execution, and leaves completed outcomes intact.
//! Providers must be rebound with complete descriptor equality after recovery.
//!
//! Crash controls used by the subprocess recovery tests are gated by `test-util`.
//! They are test support, not production crash hooks.

mod persistence;

pub(crate) use persistence::{IdempotencyOutcome, IdempotencyRecord};
pub use persistence::{InvocationRecord, InvocationStage};

use agent9_capability::{CallContext, CallError, Capability, Output, ScopedArtifactWriter};
use agent9_event::{ArtifactStore, Event, EventError, EventLog};
use agent9_grant::{Grant, GrantCheckError};
use agent9_namespace::{Cap, CapRegistry};
use agent9_store::{Namespace, Store, StoreError, WriteBatch};
use agent9_types::{
    AgentPath, ApprovalId, ApprovalRequirement, CapabilityId, GrantId, IdGen, IdGenError,
    InvocationId, Money, PrincipalId, TaskId, TerminalState,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const MAX_RESOURCE_BINDINGS: usize = 128;
const MAX_RESOURCE_BINDING_BYTES: usize = 4096;
/// Idempotency keys become durable store keys and in-memory table entries,
/// so an unbounded caller-supplied key is an unbounded-memory vector. Capped
/// at the same 4096 bytes the resource bindings allow.
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("unknown capability token")]
    UnknownHandle,
    #[error("grant check failed: {0}")]
    Grant(#[from] GrantCheckError),
    #[error("denied: {0}")]
    Denied(String),
    #[error("invalid grant schema: {0}")]
    InvalidGrantSchema(String),
    #[error("invalid provider descriptor: {0}")]
    InvalidProviderDescriptor(String),
    #[error("invocation timeout exceeds the supported deadline")]
    InvalidTimeout,
    #[error("approval expiry exceeds the supported system time")]
    InvalidApprovalExpiry,
    #[error("approval required (id {0:?})")]
    ApprovalRequired(ApprovalId),
    #[error("idempotency key conflicts with a different request")]
    IdempotencyConflict,
    #[error("idempotency request is in flight")]
    IdempotencyInFlight,
    #[error("approval {0:?} was already consumed by an earlier invocation")]
    ApprovalConsumed(ApprovalId),
    #[error("provider error: {0}")]
    Provider(#[from] CallError),
    #[error(transparent)]
    Id(#[from] IdGenError),
    #[error(transparent)]
    Event(#[from] EventError),
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("provider descriptor does not match the persisted target")]
    ProviderBindingMismatch,
    #[error("duplicate provider identity: {capability:?} version {version}")]
    DuplicateProviderIdentity {
        capability: CapabilityId,
        version: String,
    },
    #[error("grant is not registered with this broker: {0}")]
    UnregisteredGrant(GrantId),
}

impl PartialEq for BrokerError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::UnknownHandle, Self::UnknownHandle)
            | (Self::InvalidTimeout, Self::InvalidTimeout)
            | (Self::InvalidApprovalExpiry, Self::InvalidApprovalExpiry)
            | (Self::ProviderBindingMismatch, Self::ProviderBindingMismatch)
            | (Self::IdempotencyConflict, Self::IdempotencyConflict)
            | (Self::IdempotencyInFlight, Self::IdempotencyInFlight) => true,
            (
                Self::DuplicateProviderIdentity {
                    capability: left_capability,
                    version: left_version,
                },
                Self::DuplicateProviderIdentity {
                    capability: right_capability,
                    version: right_version,
                },
            ) => left_capability == right_capability && left_version == right_version,
            (Self::Grant(left), Self::Grant(right)) => left == right,
            (Self::Denied(left), Self::Denied(right)) => left == right,
            (Self::InvalidGrantSchema(left), Self::InvalidGrantSchema(right)) => left == right,
            (Self::InvalidProviderDescriptor(left), Self::InvalidProviderDescriptor(right)) => {
                left == right
            }
            (Self::ApprovalRequired(left), Self::ApprovalRequired(right)) => left == right,
            (Self::ApprovalConsumed(left), Self::ApprovalConsumed(right)) => left == right,
            (Self::UnregisteredGrant(left), Self::UnregisteredGrant(right)) => left == right,
            (Self::Provider(left), Self::Provider(right)) => left == right,
            (Self::Id(left), Self::Id(right)) => left == right,
            (Self::Event(left), Self::Event(right)) => left.to_string() == right.to_string(),
            (Self::Storage(left), Self::Storage(right)) => left.to_string() == right.to_string(),
            _ => false,
        }
    }
}

impl Eq for BrokerError {}

/// A bound approval. Bindings per DESIGN.md section 5: principal + grant
/// chain + capability identity and version + canonical arguments + request
/// digest + expiry + nonce. Replaying an approval against altered arguments
/// fails.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Approval {
    pub id: ApprovalId,
    pub principal: PrincipalId,
    pub grant_chain: Vec<GrantId>,
    pub capability: CapabilityId,
    pub capability_version: String,
    pub request_digest: String,
    pub expires_at: SystemTime,
    pub nonce: [u8; 16],
    pub decided_by: PrincipalId,
}

struct InFlight {
    cancellation: tokio_util::sync::CancellationToken,
    grant_chain: Vec<GrantId>,
}

#[cfg(test)]
type FinalizationHook = Arc<dyn Fn(&Broker) + Send + Sync>;
#[cfg(test)]
type RevocationHook = Arc<dyn Fn() + Send + Sync>;

pub struct Broker {
    ids: IdGen,
    store: Option<Arc<dyn Store>>,
    registry: CapRegistry,
    grants: Mutex<HashMap<GrantId, Arc<Grant>>>,
    providers: Mutex<HashMap<agent9_types::TargetId, Arc<dyn Capability>>>,
    provider_descriptors: Mutex<HashMap<agent9_types::TargetId, Arc<agent9_types::Descriptor>>>,
    events: Arc<EventLog>,
    artifacts: Arc<ArtifactStore>,
    approvals: Mutex<HashMap<ApprovalId, Approval>>,
    control: Mutex<()>,
    /// (grant, capability, key) -> record. Lives for the grant's lifetime; a
    /// revoked grant's keys die with it because reservations fail first.
    idempotency: Mutex<HashMap<(GrantId, CapabilityId, String), IdempotencyRecord>>,
    #[cfg(test)]
    finalization_hook: std::sync::OnceLock<FinalizationHook>,
    #[cfg(test)]
    revocation_hook: std::sync::OnceLock<RevocationHook>,
    /// Invocations currently in flight, for cancellation fan-out.
    in_flight: Mutex<HashMap<InvocationId, InFlight>>,
    default_timeout: Duration,
    /// Test-only: when set, `derive_namespace` mints each child capability with
    /// this fixed token instead of a random one, so a regression test can force
    /// an in-batch token collision deterministically. Never set in production.
    #[cfg(feature = "test-util")]
    forced_child_token: std::sync::Mutex<Option<[u8; 32]>>,
}

impl Broker {
    pub fn new(events: Arc<EventLog>, artifacts: Arc<ArtifactStore>) -> Broker {
        Broker {
            ids: IdGen::new(),
            store: None,
            registry: CapRegistry::new(),
            grants: Mutex::new(HashMap::new()),
            providers: Mutex::new(HashMap::new()),
            provider_descriptors: Mutex::new(HashMap::new()),
            events,
            artifacts,
            approvals: Mutex::new(HashMap::new()),
            control: Mutex::new(()),
            idempotency: Mutex::new(HashMap::new()),
            #[cfg(test)]
            finalization_hook: std::sync::OnceLock::new(),
            #[cfg(test)]
            revocation_hook: std::sync::OnceLock::new(),
            in_flight: Mutex::new(HashMap::new()),
            default_timeout: Duration::from_secs(30),
            #[cfg(feature = "test-util")]
            forced_child_token: std::sync::Mutex::new(None),
        }
    }

    /// Recovers durable authority and reconciles interrupted invocations.
    ///
    /// Every interrupted stage emits one `Unknown` terminal event and completes
    /// a matching key with structured `CallError::Unknown`. Requested-only
    /// recovery adds no budget. Reserved and started recovery preserves exact
    /// estimates and call attempts. Repeated recovery is idempotent and no
    /// provider executes.
    ///
    /// # Errors
    ///
    /// Returns invalid-record, storage, serialization, event-chain, artifact,
    /// or reconciliation-commit errors. Providers must subsequently be rebound.
    pub fn recover(store: Arc<dyn Store>) -> Result<Broker, BrokerError> {
        let events = EventLog::recover(store.clone())?;
        let artifacts = ArtifactStore::recover(store.clone()).map_err(|error| match error {
            agent9_event::ArtifactError::Storage(error) => BrokerError::Storage(error),
            agent9_event::ArtifactError::Serialization(error) => {
                BrokerError::Storage(StoreError::Serialization(error))
            }
            agent9_event::ArtifactError::NotFound(id) => BrokerError::Storage(
                StoreError::InvalidRecord(format!("missing recovered artifact {id}")),
            ),
        })?;
        let grants = persistence::load_grants(&store)?;
        let registry = persistence::load_capabilities(&store, &grants)?;
        let provider_descriptors = persistence::load_providers(&store)?;
        let approvals = persistence::load_approvals(&store)?;
        let mut idempotency = persistence::load_idempotency(&store)?;
        persistence::reconcile_interrupted(&store, &events, &mut idempotency)?;
        let ids = persistence::persistent_ids(store.clone());
        Ok(Broker {
            ids,
            store: Some(store),
            registry,
            grants: Mutex::new(grants),
            providers: Mutex::new(HashMap::new()),
            provider_descriptors: Mutex::new(provider_descriptors),
            events,
            artifacts,
            approvals: Mutex::new(approvals),
            control: Mutex::new(()),
            idempotency: Mutex::new(idempotency),
            #[cfg(test)]
            finalization_hook: std::sync::OnceLock::new(),
            #[cfg(test)]
            revocation_hook: std::sync::OnceLock::new(),
            in_flight: Mutex::new(HashMap::new()),
            default_timeout: Duration::from_secs(30),
            #[cfg(feature = "test-util")]
            forced_child_token: std::sync::Mutex::new(None),
        })
    }

    pub fn grant(&self, id: GrantId) -> Option<Arc<Grant>> {
        self.grants
            .lock()
            .expect("grants poisoned")
            .get(&id)
            .cloned()
    }

    fn require_owned_grant(&self, grant: &Arc<Grant>) -> Result<(), BrokerError> {
        let grants = self.grants.lock().expect("grants poisoned");
        if grants
            .get(&grant.id())
            .is_some_and(|registered| Arc::ptr_eq(registered, grant))
        {
            Ok(())
        } else {
            Err(BrokerError::UnregisteredGrant(grant.id()))
        }
    }

    pub fn capability(&self, token: &[u8; 32]) -> Option<Cap> {
        self.registry.resolve(token).map(|(cap, _)| cap)
    }

    pub fn capability_count(&self) -> usize {
        self.registry.snapshots().len()
    }

    /// Rebinds a recovered target without changing its stable tokens or grants.
    ///
    /// ID, version, schemas, effects, approval, idempotency, and declared cost
    /// must all equal the persisted descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`BrokerError::ProviderBindingMismatch`] for an unknown target or
    /// any descriptor mismatch, or [`BrokerError::InvalidProviderDescriptor`]
    /// when either schema does not compile.
    pub fn rebind_provider(
        &self,
        target: agent9_types::TargetId,
        provider: Arc<dyn Capability>,
    ) -> Result<(), BrokerError> {
        let expected = self
            .provider_descriptors
            .lock()
            .expect("provider descriptors poisoned")
            .get(&target)
            .cloned()
            .ok_or(BrokerError::ProviderBindingMismatch)?;
        let descriptor = provider.descriptor();
        validate_descriptor_input_schema(&descriptor)
            .map_err(BrokerError::InvalidProviderDescriptor)?;
        validate_descriptor_output_schema(&descriptor)
            .map_err(BrokerError::InvalidProviderDescriptor)?;
        if !descriptors_match(&descriptor, &expected) {
            return Err(BrokerError::ProviderBindingMismatch);
        }
        self.providers
            .lock()
            .expect("providers poisoned")
            .insert(target, provider);
        Ok(())
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Broker {
        self.default_timeout = timeout;
        self
    }

    pub fn ids(&self) -> &IdGen {
        &self.ids
    }

    pub fn events(&self) -> &Arc<EventLog> {
        &self.events
    }

    pub fn artifacts(&self) -> &Arc<ArtifactStore> {
        &self.artifacts
    }

    /// Registers a provider and returns its private target ID.
    ///
    /// The caller binds the target into a `Cap` and mounts it. Agents never see
    /// the provider object. Persistent registration stores the complete
    /// descriptor before publishing either provider map. A `(CapabilityId,
    /// version)` pair identifies at most one provider; different versions remain
    /// distinct because approvals bind the exact version.
    ///
    /// # Errors
    ///
    /// Returns ID allocation, serialization, event, storage, invalid descriptor,
    /// or duplicate identity errors. A failed commit can leave a durable ID gap
    /// but does not publish the provider.
    pub fn register(
        &self,
        provider: Arc<dyn Capability>,
    ) -> Result<agent9_types::TargetId, BrokerError> {
        let _guard = self.control.lock().expect("control poisoned");
        let descriptor = provider.descriptor();
        validate_descriptor_input_schema(&descriptor)
            .map_err(BrokerError::InvalidProviderDescriptor)?;
        validate_descriptor_output_schema(&descriptor)
            .map_err(BrokerError::InvalidProviderDescriptor)?;
        if self
            .provider_descriptors
            .lock()
            .expect("provider descriptors poisoned")
            .values()
            .any(|registered| {
                registered.id == descriptor.id && registered.version == descriptor.version
            })
        {
            return Err(BrokerError::DuplicateProviderIdentity {
                capability: descriptor.id,
                version: descriptor.version.clone(),
            });
        }
        let target = self.ids.target()?;
        let mut batch = WriteBatch::new();
        if self.store.is_some() {
            persistence::put_provider(
                &mut batch,
                &persistence::ProviderRecord {
                    target,
                    descriptor: (*descriptor).clone(),
                },
            )?;
        }
        self.events.append_with(
            Event::ProviderRegistered {
                target,
                capability: descriptor.id,
                version: descriptor.version.clone(),
            },
            batch,
        )?;
        self.provider_descriptors
            .lock()
            .expect("provider descriptors poisoned")
            .insert(target, descriptor);
        self.providers
            .lock()
            .expect("providers poisoned")
            .insert(target, provider);
        Ok(target)
    }

    fn provider(&self, target: agent9_types::TargetId) -> Option<Arc<dyn Capability>> {
        self.providers
            .lock()
            .expect("providers poisoned")
            .get(&target)
            .cloned()
    }

    fn lookup(
        &self,
        cap: &Cap,
    ) -> Result<(Arc<dyn Capability>, Arc<agent9_types::Descriptor>), BrokerError> {
        let provider = self
            .provider(cap.target())
            .ok_or(BrokerError::UnknownHandle)?;
        let descriptor = self
            .provider_descriptors
            .lock()
            .expect("provider descriptors poisoned")
            .get(&cap.target())
            .cloned()
            .ok_or(BrokerError::UnknownHandle)?;
        Ok((provider, descriptor))
    }

    /// Issues an approval bound to a canonical request.
    ///
    /// The approver must be distinct from the requester, as checked by the
    /// caller or control plane. The broker records who decided.
    ///
    /// # Errors
    ///
    /// Returns invalid-expiry, ID allocation, event, or storage errors. Approval
    /// state is published only after its durable record and event commit.
    #[expect(
        clippy::too_many_arguments,
        reason = "approval bindings are explicit at this trusted API"
    )]
    pub fn grant_approval(
        &self,
        principal: PrincipalId,
        grant_chain: Vec<GrantId>,
        capability: CapabilityId,
        capability_version: String,
        request_digest: String,
        ttl: Duration,
        decided_by: PrincipalId,
    ) -> Result<ApprovalId, BrokerError> {
        let _guard = self.control.lock().expect("control poisoned");
        let expires_at = SystemTime::now()
            .checked_add(ttl)
            .ok_or(BrokerError::InvalidApprovalExpiry)?;
        let mut nonce = [0u8; 16];
        rand_fill(&mut nonce);
        let id = self.ids.approval()?;
        let approval = Approval {
            id,
            principal,
            grant_chain,
            capability,
            capability_version,
            request_digest,
            expires_at,
            nonce,
            decided_by,
        };
        let mut batch = WriteBatch::new();
        if self.store.is_some() {
            persistence::put_approval(&mut batch, &approval)?;
        }
        self.events
            .append_with(Event::ApprovalIssued { approval: id }, batch)?;
        self.approvals
            .lock()
            .expect("approvals poisoned")
            .insert(id, approval);
        Ok(id)
    }

    fn check_approval(
        &self,
        descriptor: &agent9_types::Descriptor,
        principal: PrincipalId,
        grant: &agent9_grant::Grant,
        digest: &str,
    ) -> Result<Option<ApprovalId>, BrokerError> {
        let needed = match descriptor.approval {
            ApprovalRequirement::Never => return Ok(None),
            ApprovalRequirement::Always => true,
            ApprovalRequirement::WhenDestructive => descriptor.effects.potentially_irreversible,
            ApprovalRequirement::WhenCostExceeds => {
                descriptor.declared_cost > Money::from_dollars(1)
            }
        };
        if !needed {
            return Ok(None);
        }
        let grant_chain = grant.grant_chain();
        let approvals = self.approvals.lock().expect("approvals poisoned");
        let approval = approvals
            .values()
            .find(|approval| {
                Self::approval_matches(approval, descriptor, principal, &grant_chain, digest)
            })
            .map(|approval| approval.id);
        if let Some(approval) = approval {
            Ok(Some(approval))
        } else {
            Err(BrokerError::ApprovalRequired(ApprovalId::new(0)))
        }
    }

    fn recheck_approval(
        &self,
        selected: Option<ApprovalId>,
        descriptor: &agent9_types::Descriptor,
        principal: PrincipalId,
        grant: &agent9_grant::Grant,
        digest: &str,
    ) -> Result<Option<ApprovalId>, BrokerError> {
        let Some(selected) = selected else {
            return Ok(None);
        };
        let grant_chain = grant.grant_chain();
        let approvals = self.approvals.lock().expect("approvals poisoned");
        if approvals.get(&selected).is_some_and(|approval| {
            Self::approval_matches(approval, descriptor, principal, &grant_chain, digest)
        }) {
            Ok(Some(selected))
        } else {
            Err(BrokerError::ApprovalRequired(ApprovalId::new(0)))
        }
    }

    fn approval_matches(
        approval: &Approval,
        descriptor: &agent9_types::Descriptor,
        principal: PrincipalId,
        grant_chain: &[GrantId],
        digest: &str,
    ) -> bool {
        approval.principal == principal
            && approval.capability == descriptor.id
            && approval.capability_version == descriptor.version
            && approval.request_digest == digest
            && approval.expires_at > SystemTime::now()
            && approval.grant_chain == grant_chain
    }

    /// Canonical digest of an invocation: blake3 over the capability identity,
    /// version, and sorted-key JSON serialization of the arguments. serde_json
    /// maps are BTreeMap-ordered by default, so this is stable.
    pub fn request_digest(
        capability: CapabilityId,
        capability_version: &str,
        args: &Value,
    ) -> Result<String, BrokerError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&capability.get().to_le_bytes());
        hasher.update(&[0u8]);
        hasher.update(capability_version.as_bytes());
        hasher.update(&[0u8]);
        let payload = serde_json::to_vec(args)
            .map_err(|_| BrokerError::Denied("request arguments could not be serialized".into()))?;
        hasher.update(&payload);
        Ok(hasher.finalize().to_hex().to_string())
    }

    /// Resolves an opaque token and invokes through the live registered grant.
    ///
    /// A completed keyed replay returns its recorded outcome before the budget
    /// check, including structured `Unknown` after budget exhaustion. Approval
    /// bindings and expiry are rechecked while holding the budget locks. An
    /// expired deadline cannot enter the provider, and aborting a provider after
    /// entry produces `Unknown` while retaining its declared estimate. Scoped
    /// side-effecting calls must declare absolute concrete `resources` covered
    /// by every scoped grant in the ancestor chain. Supplied bindings are limited
    /// to 128 entries of at most 4096 bytes each.
    ///
    /// # Errors
    ///
    /// Returns handle, authority, approval, idempotency, provider, ID, event, or
    /// storage errors. Interrupted and audit-incomplete outcomes, plus successful
    /// provider output that violates its descriptor, are `Unknown`; recovery
    /// never re-executes a provider.
    pub async fn invoke(
        self: &Arc<Self>,
        token: &[u8; 32],
        task_id: TaskId,
        args: Value,
    ) -> Result<Output, BrokerError> {
        let broker = self.clone();
        let token = *token;
        tokio::spawn(async move { broker.invoke_inner(token, task_id, args).await })
            .await
            .unwrap_or_else(|error| {
                Err(BrokerError::Provider(CallError::Unknown(format!(
                    "invocation supervisor failed: {error}"
                ))))
            })
    }

    async fn invoke_inner(
        self: Arc<Self>,
        token: [u8; 32],
        task_id: TaskId,
        args: Value,
    ) -> Result<Output, BrokerError> {
        let (cap, _) = self
            .registry
            .resolve(&token)
            .ok_or(BrokerError::UnknownHandle)?;
        let invocation = self.ids.invocation()?;
        let grant = cap.grant().clone();
        let (provider, descriptor) = self.lookup(&cap)?;

        // 1. Canonical digest + request lineage.
        let digest = Self::request_digest(descriptor.id, &descriptor.version, &args)?;
        let idempotency_key = if matches!(
            descriptor.idempotency,
            agent9_types::IdempotencySemantics::KeyRequired
        ) {
            let key = args
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(key) = &key
                && key.len() > MAX_IDEMPOTENCY_KEY_BYTES
            {
                return Err(self.deny(
                    InvocationRecord {
                        invocation,
                        task: task_id,
                        capability: descriptor.id,
                        grant: grant.id(),
                        principal: grant.principal(),
                        request_digest: digest.clone(),
                        declared_cost: descriptor.declared_cost,
                        idempotency_key: None,
                        stage: InvocationStage::Requested,
                        terminal: None,
                    },
                    "idempotency key exceeds the maximum length",
                ));
            }
            key
        } else {
            None
        };
        let mut invocation_record = InvocationRecord {
            invocation,
            task: task_id,
            capability: descriptor.id,
            grant: grant.id(),
            principal: grant.principal(),
            request_digest: digest.clone(),
            declared_cost: descriptor.declared_cost,
            idempotency_key,
            stage: InvocationStage::Requested,
            terminal: None,
        };
        let mut batch = WriteBatch::new();
        if self.store.is_some() {
            persistence::put_invocation(&mut batch, &invocation_record)?;
        }
        self.events.append_with(
            Event::CapabilityRequested {
                invocation,
                task: task_id,
                capability: descriptor.id,
                version: descriptor.version.clone(),
                principal: grant.principal(),
                grant: grant.id(),
                request_digest: digest.clone(),
            },
            batch,
        )?;
        crash_after("requested");

        // 2. Authority, scoped resources, descriptor input, and approval policy.
        if let Err(error) = grant.check_authority() {
            return Err(self.deny(invocation_record, &error.to_string()));
        }
        if cap.task() != task_id {
            return Err(self.deny(
                invocation_record,
                &format!(
                    "capability task mismatch: expected {}, actual {}",
                    cap.task(),
                    task_id
                ),
            ));
        }
        if let Err(reason) = self.validate_resource_bindings(&grant, &descriptor, &args) {
            return Err(self.deny(invocation_record, &reason));
        }
        let input_validator = match jsonschema::validator_for(descriptor.input_schema.as_value()) {
            Ok(validator) => validator,
            Err(error) => {
                return Err(self.deny(
                    invocation_record,
                    &format!("invalid provider input schema: {error}"),
                ));
            }
        };
        if !input_validator.is_valid(&args) {
            return Err(self.deny(invocation_record, "provider input schema violation"));
        }

        // 3. Grant argument constraints (narrowing schemas on the grant).
        if let Some(schema) = &grant.limits().argument_schema {
            let validator = match jsonschema::validator_for(schema.as_value()) {
                Ok(validator) => validator,
                Err(error) => {
                    let error = BrokerError::InvalidGrantSchema(error.to_string());
                    self.persist_denial(invocation_record, &error.to_string())?;
                    return Err(error);
                }
            };
            if !validator.is_valid(&args) {
                return Err(self.deny(invocation_record, "grant argument constraint violated"));
            }
        }

        let deadline = match tokio::time::Instant::now().checked_add(self.default_timeout) {
            Some(deadline) => deadline,
            None => {
                let error = BrokerError::InvalidTimeout;
                self.persist_denial(invocation_record, &error.to_string())?;
                return Err(error);
            }
        };

        // 4. Idempotency: reserve the key atomically.
        let idem_key = match descriptor.idempotency {
            agent9_types::IdempotencySemantics::KeyRequired => {
                let Some(key) = invocation_record.idempotency_key.clone() else {
                    return Err(self.deny(invocation_record, "missing idempotency_key"));
                };
                let mut table = self.idempotency.lock().expect("idempotency poisoned");
                let cache_key = (grant.id(), descriptor.id, key.to_string());
                let mut replay_event = None;
                let mut replay_terminal = None;
                let replay = if let Some(record) = table.get(&cache_key) {
                    if record.request_digest != digest {
                        // A reserved key carrying a different digest is a
                        // conflict, but the approval check runs first:
                        // approvals bind to one specific request, so an
                        // unapproved altered request must report
                        // ApprovalRequired rather than the conflict. Only
                        // an approved altered request surfaces the conflict.
                        drop(table);
                        match self.check_approval(&descriptor, grant.principal(), &grant, &digest) {
                            Ok(_) => {}
                            Err(error) => {
                                self.persist_denial(invocation_record, &error.to_string())?;
                                return Err(error);
                            }
                        }
                        let result = Err(BrokerError::IdempotencyConflict);
                        if let Err(error) = &result {
                            self.persist_denial(invocation_record, &error.to_string())?;
                        }
                        return result;
                    } else {
                        // Replay: return the recorded outcome, never re-execute.
                        Some(match &record.outcome {
                            IdempotencyOutcome::InFlight => Err(BrokerError::IdempotencyInFlight),
                            IdempotencyOutcome::Completed {
                                result: Ok(value),
                                terminal,
                                artifacts,
                            } => {
                                replay_terminal = Some(*terminal);
                                replay_event = Some(Event::InvocationSucceeded {
                                    invocation,
                                    terminal: *terminal,
                                });
                                Ok(Output {
                                    value: value.clone(),
                                    artifacts: artifacts.clone(),
                                    cost: Money::ZERO,
                                })
                            }
                            IdempotencyOutcome::Completed {
                                result: Err(error),
                                terminal,
                                ..
                            } => {
                                replay_terminal = Some(*terminal);
                                replay_event = Some(Event::InvocationFailed {
                                    invocation,
                                    terminal: *terminal,
                                    error: error.to_string(),
                                });
                                Err(BrokerError::Provider(error.clone()))
                            }
                        })
                    }
                } else {
                    None
                };
                if let Some(result) = replay {
                    drop(table);
                    if let Some(event) = replay_event {
                        self.persist_replay(
                            invocation_record,
                            event,
                            replay_terminal.expect("replay has a terminal state"),
                        )?;
                        return result;
                    }
                    if let Err(error) = &result
                        && matches!(
                            error,
                            BrokerError::IdempotencyConflict | BrokerError::IdempotencyInFlight
                        )
                    {
                        self.persist_denial(invocation_record, &error.to_string())?;
                    }
                    return result;
                }
                table.insert(
                    cache_key,
                    IdempotencyRecord {
                        grant: grant.id(),
                        capability: descriptor.id,
                        key: key.to_string(),
                        invocation,
                        request_digest: digest.clone(),
                        outcome: IdempotencyOutcome::InFlight,
                    },
                );
                Some(key.to_string())
            }
            agent9_types::IdempotencySemantics::None => None,
        };

        // Approvals are checked after the replay lookup, but before any
        // conflict is reported: a reserved key carrying a different digest is
        // a digest conflict that fails authorization regardless (approval
        // never carries), so the caller always sees ApprovalRequired for an
        // unapproved altered request. A completed keyed replay is different:
        // it replays the recorded outcome without executing, so it neither
        // needs nor consumes an approval. A failed check must not strand the
        // key this invocation just reserved.
        let approval = match self.check_approval(&descriptor, grant.principal(), &grant, &digest) {
            Ok(approval) => approval,
            Err(error) => {
                self.persist_denial(invocation_record, &error.to_string())?;
                self.remove_new_idempotency(
                    invocation,
                    grant.id(),
                    descriptor.id,
                    idem_key.as_deref(),
                );
                return Err(error);
            }
        };

        if let Err(error) = grant.check_invoke() {
            let denial = self.deny(invocation_record, &error.to_string());
            self.remove_new_idempotency(invocation, grant.id(), descriptor.id, idem_key.as_deref());
            return Err(denial);
        }

        // 5. Recheck approval and atomically reserve and authorize under budget locks.
        invocation_record.stage = InvocationStage::Reserved;
        let mut authorization_event_error = None;
        let mut approval_recheck_error = None;
        let reservation = grant.reserve_with(descriptor.declared_cost, |snapshots| {
            let approval = match self.recheck_approval(
                approval,
                &descriptor,
                grant.principal(),
                &grant,
                &digest,
            ) {
                Ok(approval) => approval,
                Err(error) => {
                    approval_recheck_error = Some(error);
                    return Err(StoreError::InvalidRecord(
                        "approval expired before authorization".into(),
                    ));
                }
            };
            let mut authorized_events = Vec::with_capacity(2);
            if let Some(approval) = approval {
                // Consume the approval: an approval authorizes exactly one
                // invocation. Remove it from memory here and delete the
                // durable record in the same batch so a restart cannot
                // resurrect a spent approval.
                self.approvals
                    .lock()
                    .expect("approvals poisoned")
                    .remove(&approval);
                authorized_events.push(Event::ApprovalGranted {
                    invocation,
                    approval,
                });
            }
            authorized_events.push(Event::InvocationAuthorized { invocation });
            let mut batch = WriteBatch::new();
            if self.store.is_some() {
                for snapshot in snapshots {
                    persistence::put_grant(&mut batch, snapshot)?;
                }
                persistence::put_invocation(&mut batch, &invocation_record)?;
                if let Some(approval) = approval {
                    batch.delete(Namespace::Approvals, approval.get().to_be_bytes().to_vec());
                }
                if let Some(key) = &idem_key {
                    persistence::reserve_idempotency(
                        &mut batch,
                        &IdempotencyRecord {
                            grant: grant.id(),
                            capability: descriptor.id,
                            key: key.clone(),
                            invocation,
                            request_digest: digest.clone(),
                            outcome: IdempotencyOutcome::InFlight,
                        },
                    )?;
                }
            }
            if let Err(error) = self.events.append_many_with(authorized_events, batch) {
                authorization_event_error = Some(error);
                return Err(StoreError::InvalidRecord(
                    "authorization event commit failed".into(),
                ));
            }
            Ok(())
        });
        let reservation = match reservation {
            Ok(reservation) => reservation,
            Err(agent9_grant::GrantTransactionError::Check(error)) => {
                let denial = self.deny(invocation_record, &error.to_string());
                self.remove_new_idempotency(
                    invocation,
                    grant.id(),
                    descriptor.id,
                    idem_key.as_deref(),
                );
                return Err(denial);
            }
            Err(agent9_grant::GrantTransactionError::Store(error)) => {
                let original = match approval_recheck_error {
                    Some(approval_error) => approval_error,
                    None => match authorization_event_error {
                        Some(event_error) => BrokerError::Event(event_error),
                        None => BrokerError::Storage(error),
                    },
                };
                let denial = self.persist_denial(invocation_record, &original.to_string());
                self.remove_new_idempotency(
                    invocation,
                    grant.id(),
                    descriptor.id,
                    idem_key.as_deref(),
                );
                denial?;
                return Err(original);
            }
        };
        crash_after("reserved");

        // 6. Execute with deadline + cancellation.
        if tokio::time::Instant::now() >= deadline {
            let error = CallError::Deadline;
            self.cleanup_pre_start(
                invocation_record,
                descriptor.id,
                idem_key.as_deref(),
                reservation,
                &error.to_string(),
            )?;
            return Err(BrokerError::Provider(error));
        }
        let cancel = grant.cancellation().child_token();
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel();
        let cx = CallContext {
            task_id,
            invocation_id: invocation,
            deadline,
            cancellation: cancel.clone(),
            artifacts: ScopedArtifactWriter::new(self.artifacts.clone(), invocation),
            progress: progress_tx,
        };
        self.in_flight.lock().expect("in-flight poisoned").insert(
            invocation,
            InFlight {
                cancellation: cancel.clone(),
                grant_chain: grant.grant_chain(),
            },
        );
        invocation_record.stage = InvocationStage::Started;
        let started = (|| {
            let mut batch = WriteBatch::new();
            if self.store.is_some() {
                persistence::put_invocation(&mut batch, &invocation_record)?;
            }
            self.events
                .append_with(Event::InvocationStarted { invocation }, batch)?;
            Ok::<(), BrokerError>(())
        })();
        if let Err(error) = started {
            self.cleanup_started(
                invocation_record,
                descriptor.id,
                idem_key.as_deref(),
                reservation,
                &error.to_string(),
            );
            return Err(error);
        }
        crash_after("started");

        // Drain progress notes with attribution from the broker-owned channel.
        let events_for_progress = self.events.clone();
        let (progress_shutdown_tx, progress_shutdown_rx) = tokio::sync::oneshot::channel();
        let progress_task = tokio::spawn(async move {
            let mut shutdown = progress_shutdown_rx;
            let record = |note: agent9_capability::ProgressNote| -> Result<(), BrokerError> {
                events_for_progress.append(Event::InvocationProgress {
                    invocation,
                    note: note.note,
                })?;
                Ok(())
            };
            loop {
                tokio::select! {
                    note = progress_rx.recv() => {
                        match note {
                            Some(note) => record(note)?,
                            None => break,
                        }
                    }
                    _ = &mut shutdown => {
                        progress_rx.close();
                        while let Some(note) = progress_rx.recv().await {
                            record(note)?;
                        }
                        break;
                    }
                }
            }
            Ok::<(), BrokerError>(())
        });

        // Run the provider on its own task so a panic surfaces as
        // `Unknown` (the side effect may or may not have committed)
        // instead of unwinding into the broker (DESIGN.md section 6).
        let provider_for_task = provider.clone();
        let cx_for_task = cx.clone();
        let provider_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entered_for_task = provider_entered.clone();
        let (args_tx, args_rx) = tokio::sync::oneshot::channel();
        let mut handle = tokio::spawn(async move {
            let args = args_rx.await.expect("broker sends args");
            invoke_provider(provider_for_task, args, cx_for_task, entered_for_task).await
        });
        let _ = args_tx.send(args);
        let abort = handle.abort_handle();
        let outcome = tokio::select! {
            biased;
            joined = &mut handle => provider_join_result(
                joined,
                None,
                provider_entered.load(std::sync::atomic::Ordering::SeqCst),
            ),
            _ = cancel.cancelled() => {
                abort.abort();
                provider_join_result(
                    handle.await,
                    Some(CallError::Cancelled),
                    provider_entered.load(std::sync::atomic::Ordering::SeqCst),
                )
            }
            _ = tokio::time::sleep_until(cx.deadline) => {
                abort.abort();
                provider_join_result(
                    handle.await,
                    Some(CallError::Deadline),
                    provider_entered.load(std::sync::atomic::Ordering::SeqCst),
                )
            }
        };
        self.in_flight
            .lock()
            .expect("in-flight poisoned")
            .remove(&invocation);
        let _ = progress_shutdown_tx.send(());
        let mut audit_error = match progress_task.await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(error) => Some(format!("progress task failed: {error}")),
        };

        let outcome = outcome.and_then(|output| {
            let written = cx.artifacts.written();
            if let Some(artifact) = output
                .artifacts
                .iter()
                .find(|artifact| !written.contains(artifact))
            {
                return Err(CallError::Unknown(format!(
                    "provider returned an artifact outside its invocation: {artifact}"
                )));
            }
            let validator = match jsonschema::validator_for(descriptor.output_schema.as_value()) {
                Ok(validator) => validator,
                Err(error) => {
                    return Err(CallError::Unknown(format!(
                        "invalid provider output schema: {error}"
                    )));
                }
            };
            if validator.is_valid(&output.value) {
                Ok(output)
            } else {
                Err(CallError::Unknown(
                    "provider output schema violation".into(),
                ))
            }
        });

        // 7. Settle budget, log terminal outcome, record idempotency result.
        let (actual, mut terminal, mut result) = match outcome {
            Ok(output) => (output.cost, TerminalState::Succeeded, Ok(output)),
            Err(CallError::Unknown(msg)) => (
                descriptor.declared_cost,
                TerminalState::Unknown,
                Err(CallError::Unknown(msg)),
            ),
            Err(error) => (
                Money::ZERO,
                match error {
                    CallError::Cancelled | CallError::Deadline => TerminalState::Cancelled,
                    _ => TerminalState::Failed,
                },
                Err(error),
            ),
        };

        if let Some(audit_error) = audit_error.take() {
            apply_audit_failure(&mut terminal, &mut result, audit_error);
        }

        // A provider-attested cost is capped at the grant's budget: spending
        // may never exceed max_cost. The reservation pre-charged this call's
        // declared estimate (reserve adds it to cost_spent, settle_with
        // releases it and books `actual`), so the honest ceiling is the budget
        // minus spend from earlier calls. An over-attesting provider lands the
        // grant exactly on the cap and further invocations are refused.
        let actual = if let Some(maximum) = grant.limits().max_cost {
            let spent_before_this_call = grant
                .cost_spent()
                .micros
                .saturating_sub(descriptor.declared_cost.micros);
            let remaining = maximum.micros.saturating_sub(spent_before_this_call);
            actual.min(Money { micros: remaining })
        } else {
            actual
        };

        let cache_key = idem_key
            .as_ref()
            .map(|key| (grant.id(), descriptor.id, key.clone()));
        let mut table = cache_key
            .as_ref()
            .map(|_| self.idempotency.lock().expect("idempotency poisoned"));
        #[cfg(test)]
        if table.is_some()
            && let Some(hook) = self.finalization_hook.get()
        {
            hook(self.as_ref());
        }
        let mut terminal_events = match &result {
            Ok(output) => output
                .artifacts
                .iter()
                .map(|artifact| Event::ArtifactCommitted {
                    invocation,
                    artifact: *artifact,
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        terminal_events.push(match &result {
            Ok(_) => Event::InvocationSucceeded {
                invocation,
                terminal,
            },
            Err(error) => Event::InvocationFailed {
                invocation,
                terminal,
                error: error.to_string(),
            },
        });
        invocation_record.stage = InvocationStage::Completed;
        invocation_record.terminal = Some(terminal);
        let completed = cache_key.as_ref().map(|_| IdempotencyRecord {
            grant: grant.id(),
            capability: descriptor.id,
            key: idem_key.as_ref().expect("completed cache key").clone(),
            invocation,
            request_digest: digest.clone(),
            outcome: IdempotencyOutcome::Completed {
                result: match &result {
                    Ok(output) => Ok(output.value.clone()),
                    Err(error) => Err(error.clone()),
                },
                terminal,
                artifacts: match &result {
                    Ok(output) => output.artifacts.clone(),
                    Err(_) => vec![],
                },
            },
        });
        let mut terminal_event_error = None;
        let adjustment = reservation.settle_with(actual, |snapshots| {
            let mut batch = WriteBatch::new();
            if self.store.is_some() {
                for snapshot in snapshots {
                    persistence::put_grant(&mut batch, snapshot)?;
                }
                persistence::put_invocation(&mut batch, &invocation_record)?;
                if let Some(completed) = &completed {
                    persistence::finalize_idempotency(&mut batch, completed)?;
                }
            }
            if let Err(error) = self.events.append_many_with(terminal_events, batch) {
                terminal_event_error = Some(error.to_string());
                return Err(StoreError::InvalidRecord(
                    "terminal event commit failed".into(),
                ));
            }
            Ok(())
        });
        if let Err(error) = adjustment {
            apply_audit_failure(
                &mut terminal,
                &mut result,
                terminal_event_error.unwrap_or_else(|| error.to_string()),
            );
        } else {
            crash_after("completed");
        }
        if let (Some(cache_key), Some(table)) = (cache_key, table.as_mut()) {
            let replace = table.get(&cache_key).is_some_and(|record| {
                record.invocation == invocation
                    && matches!(record.outcome, IdempotencyOutcome::InFlight)
            });
            if replace {
                let recorded_result = match &result {
                    Ok(output) => Ok(output.value.clone()),
                    Err(error) => Err(error.clone()),
                };
                table.insert(
                    cache_key,
                    IdempotencyRecord {
                        grant: grant.id(),
                        capability: descriptor.id,
                        key: idem_key.as_ref().expect("completed cache key").clone(),
                        invocation,
                        request_digest: digest.clone(),
                        outcome: IdempotencyOutcome::Completed {
                            result: recorded_result,
                            terminal,
                            artifacts: match &result {
                                Ok(output) => output.artifacts.clone(),
                                Err(_) => vec![],
                            },
                        },
                    },
                );
            }
        }

        cx.artifacts.close();
        result.map_err(BrokerError::Provider)
    }

    /// Cancel in-flight invocations whose grant chain contains the grant.
    pub fn cancel_in_flight(&self, grant_id: GrantId) {
        let tokens: Vec<_> = self
            .in_flight
            .lock()
            .expect("in-flight poisoned")
            .values()
            .filter(|entry| entry.grant_chain.contains(&grant_id))
            .map(|entry| entry.cancellation.clone())
            .collect();
        for token in tokens {
            token.cancel();
        }
    }

    fn cleanup_pre_start(
        &self,
        mut record: InvocationRecord,
        capability: CapabilityId,
        idem_key: Option<&str>,
        reservation: agent9_grant::Reservation,
        reason: &str,
    ) -> Result<(), BrokerError> {
        let invocation = record.invocation;
        let grant = record.grant;
        record.stage = InvocationStage::Completed;
        record.terminal = Some(TerminalState::Cancelled);
        let mut cleanup_event_error = None;
        let cleanup = reservation.release_with(|snapshots| {
            let mut batch = WriteBatch::new();
            if self.store.is_some() {
                for snapshot in snapshots {
                    persistence::put_grant(&mut batch, snapshot)?;
                }
                persistence::put_invocation(&mut batch, &record)?;
                if let Some(key) = idem_key {
                    persistence::delete_idempotency(&mut batch, grant, capability, key);
                }
            }
            if let Err(error) = self.events.append_with(
                Event::InvocationFailed {
                    invocation,
                    terminal: TerminalState::Cancelled,
                    error: reason.to_string(),
                },
                batch,
            ) {
                cleanup_event_error = Some(error);
                return Err(StoreError::InvalidRecord(
                    "pre-start cleanup event commit failed".into(),
                ));
            }
            Ok(())
        });
        match cleanup {
            Ok(()) => {
                self.remove_new_idempotency(invocation, grant, capability, idem_key);
                Ok(())
            }
            Err(agent9_grant::GrantTransactionError::Check(error)) => {
                Err(BrokerError::Grant(error))
            }
            Err(agent9_grant::GrantTransactionError::Store(error)) => match cleanup_event_error {
                Some(event_error) => Err(BrokerError::Event(event_error)),
                None => Err(BrokerError::Storage(error)),
            },
        }
    }

    fn cleanup_started(
        &self,
        mut record: InvocationRecord,
        capability: CapabilityId,
        idem_key: Option<&str>,
        reservation: agent9_grant::Reservation,
        reason: &str,
    ) {
        let invocation = record.invocation;
        let grant = record.grant;
        record.stage = InvocationStage::Completed;
        record.terminal = Some(TerminalState::Failed);
        let cleanup = reservation.release_with(|snapshots| {
            let mut batch = WriteBatch::new();
            if self.store.is_some() {
                for snapshot in snapshots {
                    persistence::put_grant(&mut batch, snapshot)?;
                }
                persistence::put_invocation(&mut batch, &record)?;
                if let Some(key) = idem_key {
                    persistence::delete_idempotency(&mut batch, grant, capability, key);
                }
            }
            self.events
                .append_with(
                    Event::InvocationDenied {
                        invocation,
                        reason: reason.to_string(),
                    },
                    batch,
                )
                .map_err(|error| StoreError::InvalidRecord(error.to_string()))?;
            Ok(())
        });
        if cleanup.is_ok() {
            self.remove_new_idempotency(invocation, grant, capability, idem_key);
        }
        self.in_flight
            .lock()
            .expect("in-flight poisoned")
            .remove(&invocation);
    }

    fn remove_new_idempotency(
        &self,
        invocation: InvocationId,
        grant: GrantId,
        capability: CapabilityId,
        idem_key: Option<&str>,
    ) {
        if let Some(key) = idem_key {
            let cache_key = (grant, capability, key.to_string());
            let mut table = self.idempotency.lock().expect("idempotency poisoned");
            let remove = table.get(&cache_key).is_some_and(|record| {
                record.invocation == invocation
                    && matches!(record.outcome, IdempotencyOutcome::InFlight)
            });
            if remove {
                table.remove(&cache_key);
            }
        }
    }

    fn validate_resource_bindings(
        &self,
        grant: &Grant,
        descriptor: &agent9_types::Descriptor,
        args: &Value,
    ) -> Result<(), String> {
        let chain = {
            let grants = self.grants.lock().expect("grants poisoned");
            grant
                .grant_chain()
                .into_iter()
                .map(|id| grants.get(&id).cloned())
                .collect::<Option<Vec<_>>>()
        };
        let Some(chain) = chain else {
            return Err("resource scope chain is unavailable".into());
        };
        let scoped: Vec<_> = chain
            .iter()
            .filter(|grant| !grant.limits().scopes.is_empty())
            .collect();
        let side_effecting = descriptor.effects.mutates_state
            || descriptor.effects.external_side_effects
            || descriptor.effects.potentially_irreversible;
        let Some(bindings) = args.get("resources") else {
            if !scoped.is_empty() && side_effecting {
                return Err("scoped side-effecting invocation requires resources".into());
            }
            return Ok(());
        };
        let bindings = bindings
            .as_array()
            .ok_or_else(|| "resource bindings must be an array".to_string())?;
        if bindings.len() > MAX_RESOURCE_BINDINGS {
            return Err(format!(
                "too many resource bindings: maximum {MAX_RESOURCE_BINDINGS}"
            ));
        }
        if bindings.is_empty() {
            return Err("resource bindings must not be empty".into());
        }
        for binding in bindings {
            let raw = binding
                .as_str()
                .ok_or_else(|| "resource binding must be a string".to_string())?;
            if raw.len() > MAX_RESOURCE_BINDING_BYTES {
                return Err(format!(
                    "resource binding exceeds {MAX_RESOURCE_BINDING_BYTES} bytes"
                ));
            }
            if raw.contains('*') {
                return Err(format!("resource binding contains a wildcard: {raw}"));
            }
            let path = AgentPath::parse(raw)
                .map_err(|error| format!("invalid resource binding {raw:?}: {error}"))?;
            for grant in &scoped {
                if !grant
                    .limits()
                    .scopes
                    .iter()
                    .any(|scope| scope.matches(path.as_str()))
                {
                    return Err(format!(
                        "resource binding {path} is outside grant {} scope",
                        grant.id()
                    ));
                }
            }
        }
        Ok(())
    }

    fn deny(&self, record: InvocationRecord, reason: &str) -> BrokerError {
        if let Err(error) = self.persist_denial(record, reason) {
            return error;
        }
        BrokerError::Denied(reason.to_string())
    }

    fn persist_denial(
        &self,
        mut record: InvocationRecord,
        reason: &str,
    ) -> Result<(), BrokerError> {
        record.stage = InvocationStage::Completed;
        record.terminal = Some(TerminalState::Failed);
        let mut batch = WriteBatch::new();
        if self.store.is_some() {
            persistence::put_invocation(&mut batch, &record)?;
        }
        self.events.append_with(
            Event::InvocationDenied {
                invocation: record.invocation,
                reason: reason.to_string(),
            },
            batch,
        )?;
        Ok(())
    }

    fn persist_replay(
        &self,
        mut record: InvocationRecord,
        event: Event,
        terminal: TerminalState,
    ) -> Result<(), BrokerError> {
        record.stage = InvocationStage::Completed;
        record.terminal = Some(terminal);
        let mut batch = WriteBatch::new();
        if self.store.is_some() {
            persistence::put_invocation(&mut batch, &record)?;
        }
        self.events.append_with(event, batch)?;
        Ok(())
    }
}

fn validate_descriptor_input_schema(descriptor: &agent9_types::Descriptor) -> Result<(), String> {
    jsonschema::validator_for(descriptor.input_schema.as_value())
        .map(|_| ())
        .map_err(|error| format!("invalid input schema: {error}"))
}

fn validate_descriptor_output_schema(descriptor: &agent9_types::Descriptor) -> Result<(), String> {
    jsonschema::validator_for(descriptor.output_schema.as_value())
        .map(|_| ())
        .map_err(|error| format!("invalid output schema: {error}"))
}

fn descriptors_match(
    actual: &agent9_types::Descriptor,
    expected: &agent9_types::Descriptor,
) -> bool {
    actual.id == expected.id
        && actual.version == expected.version
        && actual.input_schema.as_value() == expected.input_schema.as_value()
        && actual.output_schema.as_value() == expected.output_schema.as_value()
        && actual.effects.mutates_state == expected.effects.mutates_state
        && actual.effects.external_side_effects == expected.effects.external_side_effects
        && actual.effects.potentially_irreversible == expected.effects.potentially_irreversible
        && actual.effects.declared_write_scopes == expected.effects.declared_write_scopes
        && actual.effects.compensation == expected.effects.compensation
        && actual.approval == expected.approval
        && actual.idempotency == expected.idempotency
        && actual.declared_cost == expected.declared_cost
}

fn apply_audit_failure(
    terminal: &mut TerminalState,
    result: &mut Result<Output, CallError>,
    audit_error: String,
) {
    let error = match &result {
        Ok(_) => format!("invocation audit incomplete: {audit_error}"),
        Err(error) => format!("{error}; invocation audit incomplete: {audit_error}"),
    };
    *result = Err(CallError::Unknown(error));
    *terminal = TerminalState::Unknown;
}

async fn invoke_provider(
    provider: Arc<dyn Capability>,
    args: Value,
    cx: CallContext,
    provider_entered: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Output, CallError> {
    if tokio::time::Instant::now() >= cx.deadline {
        return Err(CallError::Deadline);
    }
    if cx.cancellation.is_cancelled() {
        return Err(CallError::Cancelled);
    }
    provider_entered.store(true, std::sync::atomic::Ordering::SeqCst);
    provider.invoke(args, cx).await
}

fn provider_join_result(
    joined: Result<Result<Output, CallError>, tokio::task::JoinError>,
    aborted: Option<CallError>,
    provider_entered: bool,
) -> Result<Output, CallError> {
    match joined {
        Ok(result) => result,
        Err(error) if error.is_panic() => {
            let panic = error.into_panic();
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            Err(CallError::Unknown(format!("provider panicked: {message}")))
        }
        Err(error) if error.is_cancelled() => match aborted {
            Some(reason) if provider_entered => Err(CallError::Unknown(format!(
                "provider execution aborted after entry: {reason}"
            ))),
            Some(reason) => Err(reason),
            None => Err(CallError::Unknown(format!("provider task failed: {error}"))),
        },
        Err(error) => Err(CallError::Unknown(format!("provider task failed: {error}"))),
    }
}

#[cfg(feature = "test-util")]
fn crash_after(stage: &str) {
    if std::env::var("AGENT9_CRASH_AFTER").as_deref() == Ok(stage) {
        std::process::exit(86);
    }
}

#[cfg(not(feature = "test-util"))]
fn crash_after(_stage: &str) {}

fn rand_fill(buf: &mut [u8; 16]) {
    use rand::Rng;
    rand::rng().fill_bytes(buf);
}

#[derive(Clone, Debug)]
pub struct ChildMount {
    pub path: agent9_types::AgentPath,
    pub delegation: agent9_grant::DelegationRequest,
}

#[derive(Debug, thiserror::Error)]
pub enum DeriveNamespaceError {
    #[error("parent mount not found: {0}")]
    MissingMount(agent9_types::AgentPath),
    #[error("parent capability is not registered with this broker: {0}")]
    UnregisteredCapability(agent9_types::AgentPath),
    #[error("parent grant lacks MOUNT right")]
    MissingMountRight,
    #[error(transparent)]
    Attenuation(#[from] agent9_grant::AttenuationError),
    #[error(transparent)]
    Namespace(#[from] agent9_namespace::NamespaceError),
    #[error(transparent)]
    Broker(#[from] BrokerError),
    #[error(transparent)]
    Id(#[from] IdGenError),
    #[error(transparent)]
    Event(#[from] EventError),
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("derivation failed: {original}; rollback failed: {rollback}")]
    Rollback {
        #[source]
        original: Box<DeriveNamespaceError>,
        rollback: String,
    },
}

impl PartialEq for DeriveNamespaceError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MissingMount(left), Self::MissingMount(right)) => left == right,
            (Self::UnregisteredCapability(left), Self::UnregisteredCapability(right)) => {
                left == right
            }
            (Self::Attenuation(left), Self::Attenuation(right)) => left == right,
            (Self::Namespace(left), Self::Namespace(right)) => left == right,
            (Self::Broker(left), Self::Broker(right)) => left == right,
            (Self::Id(left), Self::Id(right)) => left == right,
            (Self::Event(left), Self::Event(right)) => left.to_string() == right.to_string(),
            (Self::Storage(left), Self::Storage(right)) => left.to_string() == right.to_string(),
            (
                Self::Rollback {
                    original: left_original,
                    rollback: left_rollback,
                },
                Self::Rollback {
                    original: right_original,
                    rollback: right_rollback,
                },
            ) => left_original == right_original && left_rollback == right_rollback,
            _ => false,
        }
    }
}

impl Eq for DeriveNamespaceError {}

fn validate_parent_capability_task(
    parent_task: TaskId,
    parent_cap: &Cap,
) -> Result<(), DeriveNamespaceError> {
    if parent_cap.task() != parent_task {
        return Err(agent9_namespace::NamespaceError::TaskMismatch {
            expected: parent_task,
            actual: parent_cap.task(),
        }
        .into());
    }
    Ok(())
}

/// Control-plane helpers: issuance and delegation with event logging.
pub struct ControlPlane<'a> {
    broker: &'a Broker,
}

impl<'a> ControlPlane<'a> {
    pub fn new(broker: &'a Broker) -> ControlPlane<'a> {
        ControlPlane { broker }
    }

    /// Test-only: forces every child capability minted by `derive_namespace` to
    /// use `token`, so a regression test can produce an in-batch token collision
    /// deterministically instead of waiting for a 2^-256 random accident. This
    /// is gated behind `test-util` and is never reachable in production.
    #[cfg(feature = "test-util")]
    pub fn force_child_token(&self, token: [u8; 32]) {
        *self
            .broker
            .forced_child_token
            .lock()
            .expect("forced child token poisoned") = Some(token);
    }

    /// Mints and registers a capability for a provider target and grant.
    ///
    /// Issuance checks live and persistent token uniqueness before publishing
    /// the stable token.
    ///
    /// # Errors
    ///
    /// Returns grant-identity, duplicate-token, event, or storage errors.
    pub fn issue_cap(
        &self,
        target: agent9_types::TargetId,
        grant: Arc<agent9_grant::Grant>,
        task: TaskId,
    ) -> Result<Cap, DeriveNamespaceError> {
        let _guard = self.broker.control.lock().expect("control poisoned");
        self.broker.require_owned_grant(&grant)?;
        let cap = Cap::new(target, grant, task);
        if self.broker.registry.resolve(cap.token_bytes()).is_some() {
            return Err(agent9_namespace::NamespaceError::DuplicateToken.into());
        }
        if let Some(store) = &self.broker.store
            && store
                .read(agent9_store::Namespace::Capabilities, cap.token_bytes())?
                .is_some()
        {
            return Err(agent9_namespace::NamespaceError::DuplicateToken.into());
        }
        let mut batch = WriteBatch::new();
        if self.broker.store.is_some() {
            persistence::put_capability(&mut batch, &cap.snapshot())?;
        }
        self.broker.events.append_with(
            Event::CapabilityIssued {
                target,
                grant: cap.grant_id(),
                task,
            },
            batch,
        )?;
        self.broker.registry.register(cap.clone())?;
        Ok(cap)
    }

    /// Issues a root grant, committing any persistent snapshot before registration.
    ///
    /// # Errors
    ///
    /// Returns ID allocation, event, or storage errors. A failed commit leaves
    /// a durable ID gap without registering the grant.
    pub fn issue_grant(
        &self,
        principal: PrincipalId,
        rights: agent9_types::Rights,
        limits: agent9_types::GrantLimits,
    ) -> Result<Arc<agent9_grant::Grant>, DeriveNamespaceError> {
        let _guard = self.broker.control.lock().expect("control poisoned");
        let id = self.broker.ids.grant()?;
        let grant = agent9_grant::Grant::issue(id, principal, rights, limits);
        let mut batch = WriteBatch::new();
        if self.broker.store.is_some() {
            persistence::put_grant(&mut batch, &grant.snapshot())?;
        }
        self.broker.events.append_with(
            Event::GrantIssued {
                grant: id,
                principal,
                parent: None,
            },
            batch,
        )?;
        self.broker
            .grants
            .lock()
            .expect("grants poisoned")
            .insert(id, grant.clone());
        Ok(grant)
    }

    /// Prepare and persist a child before linking and registering it.
    /// Successful persistence makes finalization infallible. Concurrent parent
    /// revocation produces a linked, revoked child, while parent expiry leaves
    /// the child linked with its attenuated expiry.
    ///
    /// # Errors
    ///
    /// Returns grant-identity, attenuation, ID, event, or storage errors. A
    /// failed commit leaves no linked or registered child and skips its ID.
    pub fn delegate(
        &self,
        parent: &Arc<agent9_grant::Grant>,
        req: agent9_grant::DelegationRequest,
    ) -> Result<Arc<agent9_grant::Grant>, DeriveNamespaceError> {
        let _guard = self.broker.control.lock().expect("control poisoned");
        self.broker.require_owned_grant(parent)?;
        let id = self.broker.ids.grant()?;
        let pending = parent.prepare_delegate(id, req)?;
        let mut batch = WriteBatch::new();
        if self.broker.store.is_some() {
            persistence::put_grant(&mut batch, &pending.snapshot())?;
        }
        self.broker.events.append_with(
            Event::GrantDelegated {
                grant: id,
                parent: parent.id(),
            },
            batch,
        )?;
        let child = pending.commit();
        self.broker
            .grants
            .lock()
            .expect("grants poisoned")
            .insert(id, child.clone());
        Ok(child)
    }

    /// Derives a child snapshot by delegating selected mounts from a parent.
    ///
    /// # Errors
    ///
    /// Returns mount, capability, attenuation, namespace, ID, event, or storage
    /// errors. One final batch commits every selected grant, capability, and
    /// success event before any child becomes live. Validation and commit
    /// failures record derivation history without publishing partial authority.
    /// If that history commit fails, `Rollback` preserves the original error as
    /// its source and includes the rollback diagnostics.
    pub fn derive_namespace(
        &self,
        parent: &agent9_namespace::NamespaceSnapshot,
        task: TaskId,
        mounts: &[ChildMount],
    ) -> Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> {
        let _guard = self.broker.control.lock().expect("control poisoned");
        let parent_task = parent.task();
        let parent_generation = parent.generation();
        let mut issued = Vec::new();
        let result: Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> =
            (|| {
                let mut builder = agent9_namespace::NamespaceBuilder::new(task, None);
                let mut prepared_grants = Vec::new();
                let mut grant_ids = Vec::new();
                let mut capabilities = Vec::new();
                let mut events = Vec::new();
                let mut batch = WriteBatch::new();
                // Mounting into a child namespace is an authority transfer:
                // the parent grant must hold MOUNT, not merely DELEGATE.
                // Resolution is checked first so a missing path still reports
                // MissingMount rather than the right check.
                for selected in mounts {
                    match parent.resolve(&selected.path) {
                        Some(agent9_namespace::Mount::Capability(cap))
                            if cap.grant().rights().contains(agent9_types::Rights::MOUNT) => {}
                        Some(agent9_namespace::Mount::Resource { grant, .. })
                            if grant.rights().contains(agent9_types::Rights::MOUNT) => {}
                        Some(_) => return Err(DeriveNamespaceError::MissingMountRight),
                        None => {
                            return Err(DeriveNamespaceError::MissingMount(selected.path.clone()));
                        }
                    }
                }
                for selected in mounts {
                    let mount = parent
                        .resolve(&selected.path)
                        .ok_or_else(|| DeriveNamespaceError::MissingMount(selected.path.clone()))?;
                    builder = match mount {
                        agent9_namespace::Mount::Capability(parent_cap) => {
                            validate_parent_capability_task(parent.task(), parent_cap)?;
                            let (registered_cap, target) = self
                                .broker
                                .registry
                                .resolve(parent_cap.token_bytes())
                                .ok_or_else(|| {
                                    DeriveNamespaceError::UnregisteredCapability(
                                        selected.path.clone(),
                                    )
                                })?;
                            if target != parent_cap.target()
                                || registered_cap.target() != parent_cap.target()
                                || !Arc::ptr_eq(registered_cap.grant(), parent_cap.grant())
                                || self.broker.provider(target).is_none()
                            {
                                return Err(DeriveNamespaceError::UnregisteredCapability(
                                    selected.path.clone(),
                                ));
                            }
                            self.broker.require_owned_grant(parent_cap.grant())?;
                            let id = self.broker.ids.grant()?;
                            let pending = parent_cap
                                .grant()
                                .prepare_delegate(id, selected.delegation.clone())?;
                            if self.broker.store.is_some() {
                                persistence::put_grant(&mut batch, &pending.snapshot())?;
                            }
                            events.push(Event::GrantDelegated {
                                grant: id,
                                parent: parent_cap.grant_id(),
                            });
                            grant_ids.push(id);
                            #[cfg(feature = "test-util")]
                            let cap = {
                                let forced = self
                                    .broker
                                    .forced_child_token
                                    .lock()
                                    .expect("forced child token poisoned");
                                match *forced {
                                    Some(token) => Cap::with_token(
                                        token,
                                        target,
                                        pending.grant().clone(),
                                        task,
                                    ),
                                    None => Cap::new(target, pending.grant().clone(), task),
                                }
                            };
                            #[cfg(not(feature = "test-util"))]
                            let cap = Cap::new(target, pending.grant().clone(), task);
                            if self.broker.registry.resolve(cap.token_bytes()).is_some() {
                                return Err(agent9_namespace::NamespaceError::DuplicateToken.into());
                            }
                            if capabilities
                                .iter()
                                .any(|existing: &Cap| existing.token_bytes() == cap.token_bytes())
                            {
                                return Err(agent9_namespace::NamespaceError::DuplicateToken.into());
                            }
                            if let Some(store) = &self.broker.store
                                && store
                                    .read(agent9_store::Namespace::Capabilities, cap.token_bytes())?
                                    .is_some()
                            {
                                return Err(agent9_namespace::NamespaceError::DuplicateToken.into());
                            }
                            if self.broker.store.is_some() {
                                persistence::put_capability(&mut batch, &cap.snapshot())?;
                            }
                            events.push(Event::CapabilityIssued {
                                target,
                                grant: id,
                                task,
                            });
                            capabilities.push(cap.clone());
                            prepared_grants.push(pending);
                            builder.mount_capability(selected.path.as_str(), cap)?
                        }
                        agent9_namespace::Mount::Resource {
                            resource,
                            grant: parent_grant,
                        } => {
                            self.broker.require_owned_grant(parent_grant)?;
                            let id = self.broker.ids.grant()?;
                            let pending =
                                parent_grant.prepare_delegate(id, selected.delegation.clone())?;
                            if self.broker.store.is_some() {
                                persistence::put_grant(&mut batch, &pending.snapshot())?;
                            }
                            events.push(Event::GrantDelegated {
                                grant: id,
                                parent: parent_grant.id(),
                            });
                            grant_ids.push(id);
                            let grant = pending.grant().clone();
                            prepared_grants.push(pending);
                            builder.mount_resource(selected.path.as_str(), *resource, grant)?
                        }
                    };
                }
                let snapshot = builder.build();
                events.push(Event::NamespaceConstructed {
                    task,
                    generation: snapshot.generation(),
                });
                events.push(Event::NamespaceDerived {
                    task,
                    generation: snapshot.generation(),
                    parent_task,
                    parent_generation,
                    grants: grant_ids,
                });
                crash_after("derivation-before-commit");
                self.broker.events.append_many_with(events, batch)?;
                crash_after("derivation-after-commit");
                let mut grants = self.broker.grants.lock().expect("grants poisoned");
                for pending in prepared_grants {
                    let grant = pending.commit();
                    grants.insert(grant.id(), grant.clone());
                    issued.push(grant);
                }
                drop(grants);
                for capability in capabilities {
                    self.broker.registry.register(capability)?;
                }
                Ok(snapshot)
            })();
        match result {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => {
                let grants: Vec<_> = issued.iter().map(|grant| grant.id()).collect();
                let mut rollback_event_error = None;
                let rollback = agent9_grant::Grant::revoke_many_with(&issued, |snapshots| {
                    let mut batch = WriteBatch::new();
                    if self.broker.store.is_some() {
                        for snapshot in snapshots {
                            persistence::put_grant(&mut batch, snapshot)?;
                        }
                    }
                    let mut events: Vec<_> = snapshots
                        .iter()
                        .map(|snapshot| Event::GrantRevoked { grant: snapshot.id })
                        .collect();
                    events.push(Event::NamespaceDerivationFailed {
                        task,
                        parent_task,
                        parent_generation,
                        grants,
                        error: error.to_string(),
                    });
                    if let Err(event_error) = self.broker.events.append_many_with(events, batch) {
                        rollback_event_error = Some(event_error);
                        return Err(StoreError::InvalidRecord(
                            "derivation rollback event commit failed".into(),
                        ));
                    }
                    Ok(())
                });
                if let Err(rollback_error) = rollback {
                    let rollback = rollback_event_error.map_or_else(
                        || rollback_error.to_string(),
                        |event_error| event_error.to_string(),
                    );
                    return Err(DeriveNamespaceError::Rollback {
                        original: Box::new(error),
                        rollback,
                    });
                }
                Err(error)
            }
        }
    }

    /// Revokes a live grant tree using store-first shared budget locking.
    ///
    /// # Errors
    ///
    /// Returns grant-identity, event, or storage errors. A failed commit does
    /// not publish revocation or cancellation in memory.
    pub fn revoke(&self, grant: &Arc<agent9_grant::Grant>) -> Result<(), DeriveNamespaceError> {
        let _guard = self.broker.control.lock().expect("control poisoned");
        self.broker.require_owned_grant(grant)?;
        #[cfg(test)]
        if let Some(hook) = self.broker.revocation_hook.get() {
            hook();
        }
        let mut revocation_event_error = None;
        if let Err(error) = grant.revoke_with(|snapshots| {
            let mut batch = WriteBatch::new();
            if self.broker.store.is_some() {
                for snapshot in snapshots {
                    persistence::put_grant(&mut batch, snapshot)?;
                }
            }
            if let Err(error) = self.broker.events.append_many_with(
                snapshots
                    .iter()
                    .map(|snapshot| Event::GrantRevoked { grant: snapshot.id })
                    .collect(),
                batch,
            ) {
                revocation_event_error = Some(error);
                return Err(StoreError::InvalidRecord(
                    "revocation event commit failed".into(),
                ));
            }
            Ok(())
        }) {
            if let Some(event_error) = revocation_event_error {
                return Err(event_error.into());
            }
            return Err(error.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BlockingProvider {
        descriptor: Arc<agent9_types::Descriptor>,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl Capability for BlockingProvider {
        fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
            self.descriptor.clone()
        }

        async fn invoke(&self, _args: Value, _cx: CallContext) -> Result<Output, CallError> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(Output {
                value: serde_json::json!({"source": "blocking"}),
                artifacts: vec![],
                cost: Money::ZERO,
            })
        }
    }

    #[derive(Debug, Default)]
    struct FailSelectedCommit {
        failure_plan: Mutex<Option<(usize, usize)>>,
    }

    impl FailSelectedCommit {
        fn fail_after(&self, successful: usize) {
            self.fail_after_with_failures(successful, 1);
        }

        fn fail_after_with_failures(&self, successful: usize, failures: usize) {
            *self.failure_plan.lock().expect("failure injector poisoned") =
                Some((successful, failures));
        }
    }

    impl agent9_store::Store for FailSelectedCommit {
        fn read(
            &self,
            _namespace: agent9_store::Namespace,
            _key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent9_store::StoreError> {
            Ok(None)
        }

        fn entries(
            &self,
            _namespace: agent9_store::Namespace,
        ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, agent9_store::StoreError> {
            Ok(Vec::new())
        }

        fn commit(&self, _batch: agent9_store::WriteBatch) -> Result<(), agent9_store::StoreError> {
            let mut plan = self.failure_plan.lock().expect("failure injector poisoned");
            if let Some((successful, failures)) = *plan {
                if successful > 0 {
                    *plan = Some((successful - 1, failures));
                    return Ok(());
                }
                if failures > 0 {
                    *plan = (failures > 1).then_some((0, failures - 1));
                    return Err(agent9_store::StoreError::InvalidRecord("injected".into()));
                }
            }
            Ok(())
        }
    }

    impl agent9_types::IdAllocator for FailSelectedCommit {
        fn next_id(&self) -> Result<u64, IdGenError> {
            Err(IdGenError::Storage("ID allocation unsupported".into()))
        }

        fn reserve_next(&self, _expected: u64, _next: u64) -> Result<(), IdGenError> {
            Err(IdGenError::Storage("ID allocation unsupported".into()))
        }
    }

    struct AuditProvider {
        descriptor: Arc<agent9_types::Descriptor>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        progress: bool,
        provider_error: Option<CallError>,
    }

    #[async_trait::async_trait]
    impl Capability for AuditProvider {
        fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
            self.descriptor.clone()
        }

        async fn invoke(&self, _args: Value, cx: CallContext) -> Result<Output, CallError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.progress {
                cx.note("audit progress");
            }
            if let Some(error) = &self.provider_error {
                return Err(error.clone());
            }
            Ok(Output {
                value: serde_json::json!({"source": "audit"}),
                artifacts: vec![],
                cost: Money::from_dollars(1),
            })
        }
    }

    struct AuditFixture {
        broker: Arc<Broker>,
        store: Arc<FailSelectedCommit>,
        grant: Arc<agent9_grant::Grant>,
        token: [u8; 32],
        args: Value,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        capability: CapabilityId,
        key: String,
    }

    impl AuditFixture {
        fn new(progress: bool) -> Self {
            Self::with_outcome(progress, None)
        }

        fn with_unknown() -> Self {
            Self::with_outcome(
                false,
                Some(CallError::Unknown("provider commit uncertain".into())),
            )
        }

        fn with_provider_error() -> Self {
            Self::with_outcome(
                true,
                Some(CallError::Provider("provider diagnostic".into())),
            )
        }

        fn with_outcome(progress: bool, provider_error: Option<CallError>) -> Self {
            let store = Arc::new(FailSelectedCommit::default());
            let events = EventLog::recover(store.clone()).unwrap();
            let broker = Arc::new(Broker::new(events, ArtifactStore::new()));
            let capability = broker.ids().capability().unwrap();
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let provider = AuditProvider {
                descriptor: Arc::new(agent9_types::Descriptor {
                    id: capability,
                    version: "0.1.0".into(),
                    input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    effects: Default::default(),
                    approval: ApprovalRequirement::Never,
                    idempotency: agent9_types::IdempotencySemantics::KeyRequired,
                    declared_cost: Money::from_dollars(1),
                }),
                calls: calls.clone(),
                progress,
                provider_error,
            };
            let target = broker.register(Arc::new(provider)).unwrap();
            let grant = ControlPlane::new(&broker)
                .issue_grant(
                    PrincipalId::new(1),
                    agent9_types::Rights::INVOKE,
                    agent9_types::GrantLimits {
                        expires_at: SystemTime::now() + Duration::from_secs(60),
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
            let key = "audit-key".to_string();
            Self {
                broker,
                store,
                grant,
                token,
                args: serde_json::json!({"idempotency_key": key}),
                calls,
                capability,
                key,
            }
        }

        fn cache_key(&self) -> (GrantId, CapabilityId, String) {
            (self.grant.id(), self.capability, self.key.clone())
        }

        fn assert_no_in_flight_entry(&self) {
            assert!(self.broker.idempotency.lock().unwrap().is_empty());
            assert!(self.broker.in_flight.lock().unwrap().is_empty());
        }

        fn assert_unknown_finalized(&self) {
            let table = self.broker.idempotency.lock().unwrap();
            let record = table.get(&self.cache_key()).expect("finalized record");
            assert!(matches!(
                &record.outcome,
                IdempotencyOutcome::Completed {
                    result: Err(CallError::Unknown(_)),
                    terminal: TerminalState::Unknown,
                    ..
                }
            ));
        }

        fn assert_original_terminal_is_aligned_unknown(&self) {
            let finalized = {
                let table = self.broker.idempotency.lock().unwrap();
                let record = table.get(&self.cache_key()).expect("finalized record");
                match &record.outcome {
                    IdempotencyOutcome::Completed { terminal, .. } => *terminal,
                    IdempotencyOutcome::InFlight => panic!("invocation is still in flight"),
                }
            };
            let entries = self.broker.events.entries();
            let invocation = entries
                .iter()
                .find_map(|entry| match &entry.event {
                    Event::CapabilityRequested { invocation, .. } => Some(*invocation),
                    _ => None,
                })
                .expect("original invocation request");
            let logged = entries
                .iter()
                .rev()
                .find_map(|entry| match &entry.event {
                    Event::InvocationSucceeded {
                        invocation: logged,
                        terminal,
                    }
                    | Event::InvocationFailed {
                        invocation: logged,
                        terminal,
                        ..
                    } if *logged == invocation => Some(*terminal),
                    _ => None,
                })
                .expect("original invocation terminal event");
            assert_eq!(logged, finalized);
            assert_eq!(logged, TerminalState::Unknown);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authorized_append_failure_leaves_budget_unreserved_and_removes_key() {
        let fixture = AuditFixture::new(false);
        fixture.store.fail_after(1);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(matches!(error, BrokerError::Event(_)));
        fixture.assert_no_in_flight_entry();
        assert_eq!(fixture.grant.cost_spent(), Money::ZERO);
        assert_eq!(fixture.grant.calls_used(), 0);
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap();
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::from_dollars(1));
        assert_eq!(fixture.grant.calls_used(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authorization_and_denial_failures_do_not_poison_idempotency_key() {
        let fixture = AuditFixture::new(false);
        fixture.store.fail_after_with_failures(1, 2);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(matches!(error, BrokerError::Event(_)));
        fixture.assert_no_in_flight_entry();
        assert_eq!(fixture.grant.cost_spent(), Money::ZERO);
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap();
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::from_dollars(1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn started_append_failure_removes_in_flight_and_releases_reservation() {
        let fixture = AuditFixture::new(false);
        fixture.store.fail_after(2);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(matches!(error, BrokerError::Event(_)));
        assert!(fixture.broker.in_flight.lock().unwrap().is_empty());
        fixture.assert_no_in_flight_entry();
        assert_eq!(fixture.grant.cost_spent(), Money::ZERO);
        assert_eq!(fixture.grant.calls_used(), 1);
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap();
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::from_dollars(1));
        assert_eq!(fixture.grant.calls_used(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn progress_append_failure_settles_and_finalizes_unknown() {
        let fixture = AuditFixture::new(true);
        fixture.store.fail_after(3);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(
            matches!(&error, BrokerError::Provider(CallError::Unknown(message)) if message.contains("audit")),
            "unexpected error: {error:?}"
        );
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::from_dollars(1));
        assert_eq!(fixture.grant.calls_used(), 1);
        assert!(fixture.broker.in_flight.lock().unwrap().is_empty());
        fixture.assert_unknown_finalized();
        fixture.assert_original_terminal_is_aligned_unknown();
        let replay = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            BrokerError::Provider(CallError::Unknown(_))
        ));
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_error_and_audit_failure_preserves_diagnostic() {
        let fixture = AuditFixture::with_provider_error();
        fixture.store.fail_after(3);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(
            matches!(&error, BrokerError::Provider(CallError::Unknown(message)) if message.contains("provider diagnostic") && message.contains("audit")),
            "unexpected error: {error:?}"
        );
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::ZERO);
        assert_eq!(fixture.grant.calls_used(), 1);
        fixture.assert_unknown_finalized();
        fixture.assert_original_terminal_is_aligned_unknown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_append_failure_settles_and_finalizes_unknown() {
        let fixture = AuditFixture::new(false);
        fixture.store.fail_after(3);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(
            matches!(&error, BrokerError::Provider(CallError::Unknown(message)) if message.contains("audit")),
            "unexpected error: {error:?}"
        );
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::from_dollars(1));
        assert_eq!(fixture.grant.calls_used(), 1);
        assert!(fixture.broker.in_flight.lock().unwrap().is_empty());
        fixture.assert_unknown_finalized();
        let replay = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            BrokerError::Provider(CallError::Unknown(_))
        ));
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_failure_preserves_provider_unknown() {
        let fixture = AuditFixture::with_unknown();
        fixture.store.fail_after(3);

        let error = fixture
            .broker
            .invoke(&fixture.token, TaskId::new(1), fixture.args.clone())
            .await
            .unwrap_err();

        assert!(
            matches!(&error, BrokerError::Provider(CallError::Unknown(message)) if message.contains("provider commit uncertain") && message.contains("audit")),
            "unexpected error: {error:?}"
        );
        assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fixture.grant.cost_spent(), Money::from_dollars(1));
        fixture.assert_unknown_finalized();
    }

    #[tokio::test]
    async fn cancelled_provider_task_does_not_call_provider() {
        let capability = CapabilityId::new(1);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider: Arc<dyn Capability> = Arc::new(AuditProvider {
            descriptor: Arc::new(agent9_types::Descriptor {
                id: capability,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }),
            calls: calls.clone(),
            progress: false,
            provider_error: None,
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        cancellation.cancel();
        let (progress, _) = tokio::sync::mpsc::unbounded_channel();
        let cx = CallContext {
            task_id: TaskId::new(1),
            invocation_id: InvocationId::new(1),
            deadline: tokio::time::Instant::now() + Duration::from_secs(1),
            cancellation,
            artifacts: ScopedArtifactWriter::new(ArtifactStore::new(), InvocationId::new(1)),
            progress,
        };

        let result = invoke_provider(
            provider,
            Value::Null,
            cx,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .await;

        assert!(matches!(result, Err(CallError::Cancelled)));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn expired_provider_context_does_not_call_provider() {
        let capability = CapabilityId::new(1);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider: Arc<dyn Capability> = Arc::new(AuditProvider {
            descriptor: Arc::new(agent9_types::Descriptor {
                id: capability,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::None,
                declared_cost: Money::ZERO,
            }),
            calls: calls.clone(),
            progress: false,
            provider_error: None,
        });
        let (progress, _) = tokio::sync::mpsc::unbounded_channel();
        let cx = CallContext {
            task_id: TaskId::new(1),
            invocation_id: InvocationId::new(1),
            deadline: tokio::time::Instant::now(),
            cancellation: tokio_util::sync::CancellationToken::new(),
            artifacts: ScopedArtifactWriter::new(ArtifactStore::new(), InvocationId::new(1)),
            progress,
        };

        let result = invoke_provider(
            provider,
            Value::Null,
            cx,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .await;

        assert!(matches!(result, Err(CallError::Deadline)));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn approval_expiry_is_rechecked_under_budget_locks() {
        let b = Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()));
        let capability = b.ids().capability().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider = AuditProvider {
            descriptor: Arc::new(agent9_types::Descriptor {
                id: capability,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Always,
                idempotency: agent9_types::IdempotencySemantics::KeyRequired,
                declared_cost: Money::from_dollars(1),
            }),
            calls: calls.clone(),
            progress: false,
            provider_error: None,
        };
        let target = b.register(Arc::new(provider)).unwrap();
        let cp = ControlPlane::new(&b);
        let grant = cp
            .issue_grant(
                PrincipalId::new(1),
                agent9_types::Rights::INVOKE,
                agent9_types::GrantLimits {
                    expires_at: SystemTime::now() + Duration::from_secs(60),
                    max_calls: Some(10),
                    max_cost: Some(Money::from_dollars(10)),
                    max_delegation_depth: 0,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let token = *cp
            .issue_cap(target, grant.clone(), TaskId::new(1))
            .unwrap()
            .token_bytes();
        let key = "approval-expiry-key".to_string();
        let args = serde_json::json!({"idempotency_key": key});
        let digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();
        let cache_key = (grant.id(), capability, key.clone());
        let budget_before = (grant.calls_used(), grant.cost_spent());

        let (acquired_tx, acquired_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let holder_grant = grant.clone();
        let holder = std::thread::spawn(move || {
            holder_grant.reserve_with(Money::ZERO, |_| {
                acquired_tx.send(()).expect("test waits for budget locks");
                release_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("test releases budget locks");
                Err(StoreError::InvalidRecord("test reservation barrier".into()))
            })
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("holder acquires budget locks");
        b.grant_approval(
            PrincipalId::new(1),
            vec![grant.id()],
            capability,
            "0.1.0".into(),
            digest.clone(),
            Duration::from_millis(50),
            PrincipalId::new(2),
        )
        .unwrap();

        let caller = {
            let b = b.clone();
            let args = args.clone();
            tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
        };
        let invocation = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let invocation = {
                    let table = b.idempotency.lock().expect("idempotency poisoned");
                    table.get(&cache_key).and_then(|record| {
                        matches!(record.outcome, IdempotencyOutcome::InFlight)
                            .then_some(record.invocation)
                    })
                };
                if let Some(invocation) = invocation {
                    break invocation;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("initial approval and in-memory idempotency reservation complete");

        tokio::time::sleep(Duration::from_millis(100)).await;
        release_tx.send(()).expect("holder waits for release");
        let error = caller.await.unwrap().unwrap_err();
        let holder_result = holder.join().expect("reservation holder finishes");
        assert!(matches!(
            holder_result,
            Err(agent9_grant::GrantTransactionError::Store(
                StoreError::InvalidRecord(reason)
            )) if reason == "test reservation barrier"
        ));
        assert!(
            matches!(error, BrokerError::ApprovalRequired(_)),
            "expired approval authorized the invocation: {error:?}"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!((grant.calls_used(), grant.cost_spent()), budget_before);
        assert!(!b.events().entries().iter().any(|entry| matches!(
            &entry.event,
            Event::ApprovalGranted {
                invocation: granted,
                ..
            }
            | Event::InvocationAuthorized {
                invocation: granted,
            } if *granted == invocation
        )));
        assert!(
            !b.idempotency
                .lock()
                .expect("idempotency poisoned")
                .contains_key(&cache_key)
        );

        let retry_without_approval = b
            .invoke(&token, TaskId::new(1), args.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            retry_without_approval,
            BrokerError::ApprovalRequired(_)
        ));
        b.grant_approval(
            PrincipalId::new(1),
            vec![grant.id()],
            capability,
            "0.1.0".into(),
            digest,
            Duration::from_secs(60),
            PrincipalId::new(2),
        )
        .unwrap();
        b.invoke(&token, TaskId::new(1), args)
            .await
            .expect("a fresh approval can reuse the cleaned-up key");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn approval_recheck_preserves_selected_identity() {
        let b = Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()));
        let capability = b.ids().capability().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider = AuditProvider {
            descriptor: Arc::new(agent9_types::Descriptor {
                id: capability,
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Always,
                idempotency: agent9_types::IdempotencySemantics::KeyRequired,
                declared_cost: Money::from_dollars(1),
            }),
            calls: calls.clone(),
            progress: false,
            provider_error: None,
        };
        let descriptor = provider.descriptor();
        let target = b.register(Arc::new(provider)).unwrap();
        let cp = ControlPlane::new(&b);
        let grant = cp
            .issue_grant(
                PrincipalId::new(1),
                agent9_types::Rights::INVOKE,
                agent9_types::GrantLimits {
                    expires_at: SystemTime::now() + Duration::from_secs(60),
                    max_calls: Some(10),
                    max_cost: Some(Money::from_dollars(10)),
                    max_delegation_depth: 0,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let token = *cp
            .issue_cap(target, grant.clone(), TaskId::new(1))
            .unwrap()
            .token_bytes();
        let key = "approval-identity-key".to_string();
        let args = serde_json::json!({"idempotency_key": key});
        let digest = Broker::request_digest(capability, "0.1.0", &args).unwrap();
        let first = b
            .grant_approval(
                PrincipalId::new(1),
                vec![grant.id()],
                capability,
                "0.1.0".into(),
                digest.clone(),
                Duration::from_secs(60),
                PrincipalId::new(2),
            )
            .unwrap();
        let second = b
            .grant_approval(
                PrincipalId::new(1),
                vec![grant.id()],
                capability,
                "0.1.0".into(),
                digest.clone(),
                Duration::from_secs(60),
                PrincipalId::new(3),
            )
            .unwrap();
        let cache_key = (grant.id(), capability, key);

        let (acquired_tx, acquired_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let holder_grant = grant.clone();
        let holder = std::thread::spawn(move || {
            holder_grant.reserve_with(Money::ZERO, |_| {
                acquired_tx.send(()).expect("test waits for budget locks");
                release_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("test releases budget locks");
                Err(StoreError::InvalidRecord("test reservation barrier".into()))
            })
        });
        acquired_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("holder acquires budget locks");
        let caller = {
            let b = b.clone();
            let args = args.clone();
            tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if b.idempotency
                    .lock()
                    .expect("idempotency poisoned")
                    .contains_key(&cache_key)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("initial approval selects an approval");
        let selected = b
            .check_approval(&descriptor, grant.principal(), &grant, &digest)
            .unwrap()
            .expect("approval is required");
        assert!(selected == first || selected == second);
        b.approvals
            .lock()
            .expect("approvals poisoned")
            .get_mut(&selected)
            .expect("selected approval exists")
            .expires_at = SystemTime::UNIX_EPOCH;
        release_tx.send(()).expect("holder waits for release");

        let error = caller.await.unwrap().unwrap_err();
        let holder_result = holder.join().expect("reservation holder finishes");
        assert!(matches!(
            holder_result,
            Err(agent9_grant::GrantTransactionError::Store(
                StoreError::InvalidRecord(reason)
            )) if reason == "test reservation barrier"
        ));
        assert!(
            matches!(error, BrokerError::ApprovalRequired(_)),
            "recheck substituted another equivalent approval {first:?}/{second:?} for {selected:?}: {error:?}"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        b.approvals
            .lock()
            .expect("approvals poisoned")
            .get_mut(&selected)
            .expect("selected approval exists")
            .expires_at = SystemTime::now() + Duration::from_secs(60);
        let selected_again = b
            .check_approval(&descriptor, grant.principal(), &grant, &digest)
            .unwrap();
        let event_start = b.events().len();
        b.invoke(&token, TaskId::new(1), args).await.unwrap();
        assert!(
            b.events().entries()[event_start..]
                .iter()
                .any(|entry| matches!(
                    &entry.event,
                    Event::ApprovalGranted { approval, .. }
                        if Some(*approval) == selected_again
                ))
        );
    }

    #[test]
    fn event_errors_preserve_their_sources() {
        #[derive(Debug)]
        struct Root(std::io::Error);
        impl std::fmt::Display for Root {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("root")
            }
        }
        impl std::error::Error for Root {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let event_error = || {
            EventError::from(agent9_store::StoreError::Io(std::io::Error::other(Root(
                std::io::Error::other("leaf"),
            ))))
        };

        let direct_error = event_error();
        assert!(std::error::Error::source(&direct_error).is_some());
        let broker_error = BrokerError::from(event_error());
        let derive_error = DeriveNamespaceError::from(event_error());

        assert!(matches!(
            &broker_error,
            BrokerError::Event(EventError::Storage(agent9_store::StoreError::Io(_)))
        ));
        assert!(matches!(
            &derive_error,
            DeriveNamespaceError::Event(EventError::Storage(agent9_store::StoreError::Io(_)))
        ));
        assert!(std::error::Error::source(&broker_error).is_some());
        assert!(std::error::Error::source(&derive_error).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_visible_replay_is_finalized() {
        let b = Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()));
        let finalization_reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reached = finalization_reached.clone();
        assert!(
            b.finalization_hook
                .set(Arc::new(move |broker: &Broker| {
                    reached.store(true, std::sync::atomic::Ordering::SeqCst);
                    assert!(
                        !broker
                            .events()
                            .entries()
                            .iter()
                            .any(|entry| matches!(entry.event, Event::InvocationSucceeded { .. })),
                        "terminal event published before idempotency finalization"
                    );
                }))
                .is_ok(),
            "finalization hook is installed once"
        );
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let provider = BlockingProvider {
            descriptor: Arc::new(agent9_types::Descriptor {
                id: b.ids().capability().unwrap(),
                version: "0.1.0".into(),
                input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                effects: Default::default(),
                approval: ApprovalRequirement::Never,
                idempotency: agent9_types::IdempotencySemantics::KeyRequired,
                declared_cost: Money::ZERO,
            }),
            started: started.clone(),
            release: release.clone(),
        };
        let target = b.register(Arc::new(provider)).unwrap();
        let grant = ControlPlane::new(&b)
            .issue_grant(
                PrincipalId::new(1),
                agent9_types::Rights::INVOKE,
                agent9_types::GrantLimits {
                    expires_at: SystemTime::now() + Duration::from_secs(60),
                    max_calls: Some(10),
                    max_cost: Some(Money::from_dollars(1)),
                    max_delegation_depth: 0,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let token = *ControlPlane::new(&b)
            .issue_cap(target, grant, TaskId::new(1))
            .unwrap()
            .token_bytes();
        let args = serde_json::json!({"idempotency_key": "terminal-lock"});
        let original = {
            let b = b.clone();
            let args = args.clone();
            tokio::spawn(async move { b.invoke(&token, TaskId::new(1), args).await })
        };
        started.notified().await;
        release.notify_one();
        original.await.unwrap().unwrap();
        assert!(
            finalization_reached.load(std::sync::atomic::Ordering::SeqCst),
            "locked finalization hook did not run"
        );
        let replay = b.invoke(&token, TaskId::new(1), args).await.unwrap();
        assert_eq!(replay.value["source"], "blocking");
    }

    #[test]
    fn derivation_rejects_inconsistent_parent_capability() {
        let b = Broker::new(EventLog::new(), ArtifactStore::new());
        let grant = ControlPlane::new(&b)
            .issue_grant(
                PrincipalId::new(1),
                agent9_types::Rights::INVOKE,
                agent9_types::GrantLimits {
                    expires_at: SystemTime::now() + Duration::from_secs(60),
                    max_calls: None,
                    max_cost: None,
                    max_delegation_depth: 0,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let cap = Cap::new(agent9_types::TargetId::new(1), grant, TaskId::new(1));

        let error = validate_parent_capability_task(TaskId::new(2), &cap).unwrap_err();
        assert_eq!(
            error,
            DeriveNamespaceError::Namespace(agent9_namespace::NamespaceError::TaskMismatch {
                expected: TaskId::new(2),
                actual: TaskId::new(1),
            })
        );
        assert!(
            !b.events()
                .entries()
                .iter()
                .any(|entry| matches!(entry.event, Event::GrantDelegated { .. }))
        );
    }

    /// Regression for the Task 4 review finding: a duplicate capability token
    /// minted within one derivation batch must be rejected before the durable
    /// commit. Previously the batch committed first and only the post-commit
    /// `registry.register` failed, which revoked the grants but left the first
    /// capability registered and the success events intact.
    #[cfg(feature = "test-util")]
    #[test]
    fn derivation_rejects_in_batch_duplicate_token_before_commit() {
        let b = Broker::new(EventLog::new(), ArtifactStore::new());
        let control = ControlPlane::new(&b);
        let parent = control
            .issue_grant(
                PrincipalId::new(1),
                agent9_types::Rights::INVOKE
                    | agent9_types::Rights::DELEGATE
                    | agent9_types::Rights::MOUNT,
                agent9_types::GrantLimits {
                    expires_at: SystemTime::now() + Duration::from_secs(3600),
                    max_calls: Some(10),
                    max_cost: Some(Money::from_dollars(10)),
                    max_delegation_depth: 3,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        // Two distinct parent mounts of the same registered target, so the
        // derivation mints two child capabilities.
        let capability = b.ids().capability().unwrap();
        let target = b
            .register(Arc::new(AuditProvider {
                descriptor: Arc::new(agent9_types::Descriptor {
                    id: capability,
                    version: "0.1.0".into(),
                    input_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    output_schema: serde_json::from_value(serde_json::json!({})).unwrap(),
                    effects: Default::default(),
                    approval: ApprovalRequirement::Never,
                    idempotency: agent9_types::IdempotencySemantics::None,
                    declared_cost: Money::ZERO,
                }),
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                progress: false,
                provider_error: None,
            }))
            .unwrap();
        let first_path = AgentPath::parse("/task/tools/first").unwrap();
        let second_path = AgentPath::parse("/task/tools/second").unwrap();
        let first = control
            .issue_cap(target, parent.clone(), TaskId::new(1))
            .unwrap();
        let second = control.issue_cap(target, parent, TaskId::new(1)).unwrap();
        let parent_ns = agent9_namespace::NamespaceBuilder::new(TaskId::new(1), None)
            .mount_capability(first_path.as_str(), first)
            .unwrap()
            .mount_capability(second_path.as_str(), second)
            .unwrap()
            .build();
        // Force both child capabilities to the same token, so the second mint
        // collides with the first inside the same batch.
        let forced = [0xc3; 32];
        control.force_child_token(forced);
        let delegation = agent9_grant::DelegationRequest {
            principal: PrincipalId::new(2),
            rights: agent9_types::Rights::INVOKE,
            expires_at: SystemTime::now() + Duration::from_secs(60),
            max_calls: Some(1),
            max_cost: Some(Money::from_dollars(1)),
            argument_schema: None,
            scopes: vec![],
        };
        let err = control
            .derive_namespace(
                &parent_ns,
                TaskId::new(2),
                &[
                    ChildMount {
                        path: first_path,
                        delegation: delegation.clone(),
                    },
                    ChildMount {
                        path: second_path,
                        delegation,
                    },
                ],
            )
            .unwrap_err();
        assert_eq!(
            err,
            DeriveNamespaceError::Namespace(agent9_namespace::NamespaceError::DuplicateToken)
        );
        // The duplicate must be rejected before any authority is published:
        // no child capability is registered and no success event is recorded.
        assert_eq!(b.capability_count(), 2, "only the two parent caps exist");
        assert!(b.capability(&forced).is_none());
        let entries = b.events().entries();
        assert!(
            !entries.iter().any(|entry| matches!(
                entry.event,
                Event::NamespaceConstructed { task, .. } | Event::NamespaceDerived { task, .. }
                    if task == TaskId::new(2)
            )),
            "no success derivation event may be recorded"
        );
        assert!(
            !entries.iter().any(|entry| matches!(
                entry.event,
                Event::GrantDelegated { .. } | Event::GrantRevoked { .. }
            )),
            "no child grant may be delegated or rolled back"
        );
    }

    #[test]
    fn revocation_events_match_locked_snapshot_tree() {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "agent9-revocation-tree-{}-{nonce}.sqlite3",
            std::process::id()
        ));
        let store: Arc<dyn Store> = agent9_store::SqliteStore::open(&path).unwrap();
        let broker = Broker::recover(store.clone()).unwrap();
        let control = ControlPlane::new(&broker);
        let parent = control
            .issue_grant(
                PrincipalId::new(1),
                agent9_types::Rights::INVOKE | agent9_types::Rights::DELEGATE,
                agent9_types::GrantLimits {
                    expires_at: SystemTime::now() + Duration::from_secs(60),
                    max_calls: None,
                    max_cost: None,
                    max_delegation_depth: 1,
                    argument_schema: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let pending = parent
            .prepare_delegate(
                broker.ids().grant().unwrap(),
                agent9_grant::DelegationRequest {
                    principal: PrincipalId::new(2),
                    rights: agent9_types::Rights::INVOKE,
                    expires_at: parent.limits().expires_at,
                    ..Default::default()
                },
            )
            .unwrap();
        let injected = Arc::new(Mutex::new(None));
        let injected_by_hook = injected.clone();
        let pending = Arc::new(Mutex::new(Some(pending)));
        let pending_by_hook = pending.clone();
        assert!(
            broker
                .revocation_hook
                .set(Arc::new(move || {
                    let pending = pending_by_hook.lock().unwrap().take().unwrap();
                    *injected_by_hook.lock().unwrap() = Some(pending.commit());
                }))
                .is_ok(),
            "revocation hook is installed once"
        );

        control.revoke(&parent).unwrap();

        let revoked: Vec<GrantId> = store
            .entries(agent9_store::Namespace::Grants)
            .unwrap()
            .into_iter()
            .filter_map(|(_, value)| {
                let snapshot: agent9_grant::GrantSnapshot = serde_json::from_slice(&value).unwrap();
                snapshot.revoked.then_some(snapshot.id)
            })
            .collect();
        assert_eq!(revoked.len(), 2, "parent and injected child were persisted");
        for grant in revoked {
            let events = broker
                .events()
                .entries()
                .iter()
                .filter(|entry| {
                    matches!(&entry.event, Event::GrantRevoked { grant: revoked } if *revoked == grant)
                })
                .count();
            assert_eq!(events, 1, "revoked grant {grant:?} needs one event");
        }
        drop(injected);
        drop(parent);
        drop(broker);
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_os_string();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }

    #[test]
    fn digest_is_stable_across_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(
            Broker::request_digest(CapabilityId::new(1), "1.0", &a).unwrap(),
            Broker::request_digest(CapabilityId::new(1), "1.0", &b).unwrap()
        );
        let c: Value = serde_json::from_str(r#"{"a":3,"b":1}"#).unwrap();
        assert_ne!(
            Broker::request_digest(CapabilityId::new(1), "1.0", &a).unwrap(),
            Broker::request_digest(CapabilityId::new(1), "1.0", &c).unwrap()
        );
    }

    #[test]
    fn digest_binds_version() {
        let a: Value = serde_json::from_str(r#"{"x":1}"#).unwrap();
        assert_ne!(
            Broker::request_digest(CapabilityId::new(1), "1.0", &a).unwrap(),
            Broker::request_digest(CapabilityId::new(1), "2.0", &a).unwrap()
        );
    }
}
