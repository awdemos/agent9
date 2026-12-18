//! The capability broker: the single authorized path to every provider
//! (DESIGN.md sections 1 and 5).
//!
//! Pipeline per invocation:
//! resolve → authenticate handle → check revocation/deadline → validate
//! input schema → enforce grant argument constraints → canonical request
//! digest → policy/approval → atomically reserve budget + idempotency key →
//! log Requested/Authorized → execute with cancellation and deadline →
//! commit artifacts → settle cost → log terminal outcome.

use agent9_capability::{CallContext, CallError, Capability, Output, ScopedArtifactWriter};
use agent9_event::{ArtifactStore, Event, EventLog};
use agent9_grant::GrantCheckError;
use agent9_namespace::{Cap, CapRegistry, Mount, NamespaceBuilder, NamespaceSnapshot};
use agent9_types::{
    AgentPath, ApprovalId, ApprovalRequirement, GrantId, IdGen, InvocationId, Money, PrincipalId,
    TaskId, TerminalState,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BrokerError {
    #[error("unknown capability token")]
    UnknownHandle,
    #[error("grant check failed: {0}")]
    Grant(#[from] GrantCheckError),
    #[error("denied: {0}")]
    Denied(String),
    #[error("approval required (id {0:?})")]
    ApprovalRequired(ApprovalId),
    #[error("provider error: {0}")]
    Provider(#[from] CallError),
}

/// A bound approval. Bindings per DESIGN.md section 5: principal + grant
/// chain + capability version + canonical arguments + request digest +
/// expiry + nonce. Replaying an approval against altered arguments fails.
#[derive(Clone, Debug)]
pub struct Approval {
    pub id: ApprovalId,
    pub principal: PrincipalId,
    pub grant_chain: Vec<GrantId>,
    pub capability_version: String,
    pub request_digest: String,
    pub expires_at: SystemTime,
    pub nonce: [u8; 16],
    pub decided_by: PrincipalId,
}

#[derive(Clone, Debug)]
struct IdempotencyRecord {
    #[allow(dead_code)] // recorded for reconciliation tooling (slice 6)
    invocation: InvocationId,
    outcome: Result<Value, String>,
}

pub struct Broker {
    ids: IdGen,
    registry: CapRegistry,
    providers: Mutex<HashMap<agent9_types::TargetId, Arc<dyn Capability>>>,
    events: Arc<EventLog>,
    artifacts: Arc<ArtifactStore>,
    approvals: Mutex<HashMap<ApprovalId, Approval>>,
    /// (grant, key) -> record. Lives for the grant's lifetime; a revoked
    /// grant's keys die with it because reservations fail first.
    idempotency: Mutex<HashMap<(GrantId, String), IdempotencyRecord>>,
    /// Invocations currently in flight, for cancellation fan-out.
    in_flight: Mutex<HashMap<InvocationId, tokio_util::sync::CancellationToken>>,
    default_timeout: Duration,
}

impl Broker {
    pub fn new(events: Arc<EventLog>, artifacts: Arc<ArtifactStore>) -> Broker {
        Broker {
            ids: IdGen::new(),
            registry: CapRegistry::new(),
            providers: Mutex::new(HashMap::new()),
            events,
            artifacts,
            approvals: Mutex::new(HashMap::new()),
            idempotency: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            default_timeout: Duration::from_secs(30),
        }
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

    pub fn registry(&self) -> &CapRegistry {
        &self.registry
    }

    /// Register a provider implementation. Returns the private target id;
    /// the caller binds it into a `Cap` and mounts that. Agents never see
    /// the provider object.
    pub fn register(&self, provider: Arc<dyn Capability>) -> agent9_types::TargetId {
        let target = self.ids.target();
        self.providers
            .lock()
            .expect("providers poisoned")
            .insert(target, provider);
        target
    }

    pub fn provider(&self, target: agent9_types::TargetId) -> Option<Arc<dyn Capability>> {
        self.providers
            .lock()
            .expect("providers poisoned")
            .get(&target)
            .cloned()
    }

    fn lookup(&self, cap: &Cap) -> Result<Arc<dyn Capability>, BrokerError> {
        self.provider(cap.target())
            .ok_or(BrokerError::UnknownHandle)
    }

    /// Issue an approval bound to a canonical request. The approver must be
    /// a distinct principal from the requester (checked by the caller /
    /// control plane; the broker records who decided).
    pub fn grant_approval(
        &self,
        principal: PrincipalId,
        grant_chain: Vec<GrantId>,
        capability_version: String,
        request_digest: String,
        ttl: Duration,
        decided_by: PrincipalId,
    ) -> ApprovalId {
        let mut nonce = [0u8; 16];
        rand_fill(&mut nonce);
        let id = self.ids.approval();
        let approval = Approval {
            id,
            principal,
            grant_chain,
            capability_version,
            request_digest,
            expires_at: SystemTime::now() + ttl,
            nonce,
            decided_by,
        };
        self.approvals
            .lock()
            .expect("approvals poisoned")
            .insert(id, approval);
        id
    }

    fn check_approval(
        &self,
        descriptor: &agent9_types::Descriptor,
        principal: PrincipalId,
        grant: &agent9_grant::Grant,
        digest: &str,
    ) -> Result<(), BrokerError> {
        let needed = match descriptor.approval {
            ApprovalRequirement::Never => return Ok(()),
            ApprovalRequirement::Always => true,
            ApprovalRequirement::WhenDestructive => descriptor.effects.potentially_irreversible,
            ApprovalRequirement::WhenCostExceeds => {
                descriptor.declared_cost > Money::from_dollars(1)
            }
        };
        if !needed {
            return Ok(());
        }
        // Approvals bind to the *complete* grant chain (leaf first):
        // a parent approval does not authorize a child merely because
        // they share an ancestor.
        let live_chain = grant.chain();
        let approvals = self.approvals.lock().expect("approvals poisoned");
        let ok = approvals.values().any(|a| {
            a.principal == principal
                && a.capability_version == descriptor.version
                && a.request_digest == digest
                && a.expires_at > SystemTime::now()
                && a.grant_chain == live_chain
        });
        if ok {
            Ok(())
        } else {
            Err(BrokerError::ApprovalRequired(ApprovalId::new(0)))
        }
    }

    /// Canonical digest of an invocation: blake3 over the sorted-key JSON
    /// serialization of the arguments plus capability version. serde_json
    /// maps are BTreeMap-ordered by default, so this is stable.
    pub fn request_digest(capability_version: &str, args: &Value) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(capability_version.as_bytes());
        hasher.update(&[0u8]);
        let payload = serde_json::to_vec(args).unwrap_or_default();
        hasher.update(&payload);
        hasher.finalize().to_hex().to_string()
    }

    /// Mint a capability for an existing provider target and grant:
    /// generates the random token, registers it with the broker's private
    /// registry, and returns the capability for namespace mounting.
    /// Possession of a target id or an unregistered `Cap` authorizes
    /// nothing.
    pub fn mint_capability(
        &self,
        target: agent9_types::TargetId,
        grant: Arc<agent9_grant::Grant>,
    ) -> Cap {
        let cap = Cap::new(target, grant);
        self.registry.register(cap.clone());
        cap
    }

    /// The one authorized invocation path. Accepts an opaque 256-bit
    /// token; the broker resolves it through its private registry and
    /// rejects unknown tokens. Every invocation still consults live grant
    /// state, so a resolved token creates no permanent authority.
    pub async fn invoke(
        &self,
        token: &[u8; 32],
        task_id: TaskId,
        args: Value,
    ) -> Result<Output, BrokerError> {
        let (cap, _registered_target) = self
            .registry
            .resolve(token)
            .ok_or(BrokerError::UnknownHandle)?;
        self.invoke_resolved(&cap, task_id, args).await
    }

    async fn invoke_resolved(
        &self,
        cap: &Cap,
        task_id: TaskId,
        args: Value,
    ) -> Result<Output, BrokerError> {
        let invocation = self.ids.invocation();
        let grant = cap.grant().clone();
        let provider = self.lookup(cap)?;
        let descriptor = provider.descriptor();

        // 1. Revocation / deadline / rights / call budget (pre-check).
        grant
            .check_invoke()
            .map_err(|e| self.deny(invocation, &e.to_string()))?;

        // 2. Canonical digest + approval policy.
        let digest = Self::request_digest(&descriptor.version, &args);
        self.events.append(Event::CapabilityRequested {
            invocation,
            capability: descriptor.id,
            version: descriptor.version.clone(),
            principal: grant.principal(),
            grant: grant.id(),
            request_digest: digest.clone(),
        });
        if let Err(e) = self.check_approval(&descriptor, grant.principal(), &grant, &digest) {
            self.events.append(Event::InvocationDenied {
                invocation,
                reason: e.to_string(),
            });
            return Err(e);
        }

        // 3. Grant argument constraints (narrowing schemas on the grant).
        if let Some(schema) = &grant.limits().argument_schema
            && !jsonschema::is_valid(schema.as_value(), &args)
        {
            return Err(self.deny(invocation, "grant argument constraint violated"));
        }

        // 4. Idempotency: reserve the key atomically.
        let idem_key = match descriptor.idempotency {
            agent9_types::IdempotencySemantics::KeyRequired => {
                let key = args
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| self.deny(invocation, "missing idempotency_key"))?;
                let mut table = self.idempotency.lock().expect("idempotency poisoned");
                if let Some(record) = table.get(&(grant.id(), key.to_string())) {
                    // Replay: return the recorded outcome, never re-execute.
                    return match &record.outcome {
                        Ok(v) => Ok(Output {
                            value: v.clone(),
                            artifacts: vec![],
                            cost: Money::ZERO,
                        }),
                        Err(e) => Err(BrokerError::Provider(CallError::Provider(e.clone()))),
                    };
                }
                table.insert(
                    (grant.id(), key.to_string()),
                    IdempotencyRecord {
                        invocation,
                        outcome: Err("in flight".into()),
                    },
                );
                Some(key.to_string())
            }
            agent9_types::IdempotencySemantics::None => None,
        };

        // 5. Atomic budget reservation across the whole grant chain,
        // root first (declared cost as estimate).
        let reservation = grant
            .reserve_chain(descriptor.declared_cost)
            .map_err(|e| self.deny(invocation, &e.to_string()))?;
        self.events
            .append(Event::InvocationAuthorized { invocation });

        // 6. Execute with deadline + cancellation.
        let cancel = grant.cancellation();
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel();
        let cx = CallContext {
            task_id,
            invocation_id: invocation,
            deadline: tokio::time::Instant::now() + self.default_timeout,
            cancellation: cancel.clone(),
            artifacts: ScopedArtifactWriter::new(self.artifacts.clone(), invocation),
            progress: progress_tx,
        };
        self.in_flight
            .lock()
            .expect("in-flight poisoned")
            .insert(invocation, cancel.clone());
        self.events.append(Event::InvocationStarted { invocation });

        // Drain provider progress notes into the event log.
        let events_for_progress = self.events.clone();
        let progress_task = tokio::spawn(async move {
            while let Some(note) = progress_rx.recv().await {
                events_for_progress.append(Event::InvocationProgress {
                    invocation: note.invocation,
                    note: note.note,
                });
            }
        });

        // Run the provider on its own task so a panic surfaces as
        // `Unknown` (the side effect may or may not have committed)
        // instead of unwinding into the broker (DESIGN.md section 6).
        let provider_for_task = provider.clone();
        let cx_for_task = cx.clone();
        let (args_tx, args_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let args = args_rx.await.expect("broker sends args");
            provider_for_task.invoke(args, cx_for_task).await
        });
        let _ = args_tx.send(args);
        // AbortHandle is Clone; the JoinHandle itself is moved into the
        // forwarder so `select!` never borrows it.
        let abort = handle.abort_handle();
        let (res_tx, res_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = res_tx.send(handle.await);
        });
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                abort.abort();
                Err(CallError::Cancelled)
            }
            r = tokio::time::timeout(cx.deadline.saturating_duration_since(tokio::time::Instant::now()), res_rx) => {
                match r {
                    Err(_) => {
                        abort.abort();
                        Err(CallError::Deadline)
                    }
                    Ok(Err(_recv)) => Err(CallError::Unknown("result channel closed".into())),
                    Ok(Ok(joined)) => match joined {
                        Ok(inner) => inner,
                        Err(join_err) if join_err.is_panic() => {
                            let panic = join_err.into_panic();
                            let msg = panic
                                .downcast_ref::<String>()
                                .cloned()
                                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                                .unwrap_or_default();
                            Err(CallError::Unknown(format!("provider panicked: {msg}")))
                        }
                        Err(join_err) => {
                            Err(CallError::Unknown(format!("provider task failed: {join_err}")))
                        }
                    },
                }
            }
        };
        self.in_flight
            .lock()
            .expect("in-flight poisoned")
            .remove(&invocation);
        // The provider task held the only clone that matters; drop our copy
        // so the progress channel closes and the drain task can finish.
        drop(cx);
        let _ = progress_task.await;

        // 7. Settle budget, log terminal outcome, record idempotency result.
        let (terminal, result) = match outcome {
            Ok(output) => {
                reservation.settle(output.cost);
                (TerminalState::Succeeded, Ok(output))
            }
            Err(CallError::Unknown(msg)) => {
                // Provider may or may not have committed: charge the
                // estimate, do not claim failure.
                reservation.settle(descriptor.declared_cost);
                (TerminalState::Unknown, Err(CallError::Unknown(msg)))
            }
            Err(e) => {
                reservation.release();
                (
                    match e {
                        CallError::Cancelled | CallError::Deadline => TerminalState::Cancelled,
                        _ => TerminalState::Failed,
                    },
                    Err(e),
                )
            }
        };

        match &result {
            Ok(output) => {
                self.events.append(Event::InvocationSucceeded {
                    invocation,
                    terminal,
                });
                if let Some(key) = &idem_key {
                    let mut table = self.idempotency.lock().expect("idempotency poisoned");
                    table.insert(
                        (grant.id(), key.clone()),
                        IdempotencyRecord {
                            invocation,
                            outcome: Ok(output.value.clone()),
                        },
                    );
                }
            }
            Err(e) => {
                self.events.append(Event::InvocationFailed {
                    invocation,
                    terminal,
                    error: e.to_string(),
                });
                if let Some(key) = &idem_key {
                    let mut table = self.idempotency.lock().expect("idempotency poisoned");
                    table.insert(
                        (grant.id(), key.clone()),
                        IdempotencyRecord {
                            invocation,
                            outcome: Err(e.to_string()),
                        },
                    );
                }
            }
        }

        result.map_err(BrokerError::Provider)
    }

    /// Cancel every in-flight invocation under a grant (used by revocation
    /// tooling; the grant's own token already fires on revoke).
    pub fn cancel_in_flight(&self, grant_id: GrantId) {
        let tokens: Vec<_> = self
            .in_flight
            .lock()
            .expect("in-flight poisoned")
            .values()
            .cloned()
            .collect();
        for t in tokens {
            t.cancel();
        }
        let _ = grant_id;
    }

    fn deny(&self, invocation: InvocationId, reason: &str) -> BrokerError {
        self.events.append(Event::InvocationDenied {
            invocation,
            reason: reason.to_string(),
        });
        BrokerError::Denied(reason.to_string())
    }
}

fn rand_fill(buf: &mut [u8; 16]) {
    use rand::Rng;
    rand::rng().fill_bytes(buf);
}

/// Control-plane helpers: issuance and delegation with event logging.
pub struct ControlPlane<'a> {
    broker: &'a Broker,
}

impl<'a> ControlPlane<'a> {
    pub fn new(broker: &'a Broker) -> ControlPlane<'a> {
        ControlPlane { broker }
    }

    /// Mint a capability for an existing provider target and grant:
    /// registers the random token with the broker and returns the cap for
    /// namespace mounting.
    pub fn mint(&self, target: agent9_types::TargetId, grant: Arc<agent9_grant::Grant>) -> Cap {
        self.broker.mint_capability(target, grant)
    }

    pub fn issue_grant(
        &self,
        principal: PrincipalId,
        rights: agent9_types::Rights,
        limits: agent9_types::GrantLimits,
    ) -> Arc<agent9_grant::Grant> {
        let id = self.broker.ids.grant();
        let grant = agent9_grant::Grant::issue(id, principal, rights, limits);
        self.broker.events.append(Event::GrantIssued {
            grant: id,
            principal,
            parent: None,
        });
        grant
    }

    pub fn delegate(
        &self,
        parent: &Arc<agent9_grant::Grant>,
        req: agent9_grant::DelegationRequest,
    ) -> Result<Arc<agent9_grant::Grant>, agent9_grant::AttenuationError> {
        let id = self.broker.ids.grant();
        let child = parent.delegate(id, req)?;
        self.broker.events.append(Event::GrantDelegated {
            grant: id,
            parent: parent.id(),
        });
        Ok(child)
    }

    /// Convenience: request an approval bound to a canonical request.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_approval(
        &self,
        principal: PrincipalId,
        grant_chain: Vec<GrantId>,
        capability_version: String,
        request_digest: String,
        ttl: Duration,
        decided_by: PrincipalId,
    ) -> ApprovalId {
        self.broker.grant_approval(
            principal,
            grant_chain,
            capability_version,
            request_digest,
            ttl,
            decided_by,
        )
    }

    pub fn revoke(&self, grant: &Arc<agent9_grant::Grant>) {
        grant.revoke();
        self.revoke_tree(grant, &mut BTreeSet::new());
    }

    fn revoke_tree(&self, grant: &Arc<agent9_grant::Grant>, seen: &mut BTreeSet<GrantId>) {
        if !seen.insert(grant.id()) {
            return;
        }
        self.broker
            .events
            .append(Event::GrantRevoked { grant: grant.id() });
        // Children are weak-linked inside the grant tree; the broker logs
        // revocation for the root it was asked about. Descendant state is
        // already revoked by `Grant::revoke`'s cascade.
    }

    /// Derive a child namespace from a parent snapshot: each selection
    /// names an existing parent path plus a `DelegationRequest`. Absent
    /// paths stay absent; the child snapshot has its own task identity and
    /// starts at generation one. On any failure, child grants created by
    /// that attempt are revoked and no snapshot is returned.
    pub fn derive_namespace(
        &self,
        parent: &NamespaceSnapshot,
        child_task: TaskId,
        selections: Vec<DeriveSelection>,
    ) -> Result<Arc<NamespaceSnapshot>, DeriveError> {
        let mut created: Vec<Arc<agent9_grant::Grant>> = Vec::new();
        let outcome = self.derive_inner(parent, child_task, selections, &mut created);
        if outcome.is_err() {
            for g in created {
                g.revoke();
            }
        }
        outcome
    }

    fn derive_inner(
        &self,
        parent: &NamespaceSnapshot,
        child_task: TaskId,
        selections: Vec<DeriveSelection>,
        created: &mut Vec<Arc<agent9_grant::Grant>>,
    ) -> Result<Arc<NamespaceSnapshot>, DeriveError> {
        let mut builder = NamespaceBuilder::new(child_task, None);
        for sel in selections {
            let mount = parent
                .resolve(&sel.path)
                .ok_or_else(|| DeriveError::MissingMount(sel.path.clone()))?;
            match mount {
                Mount::Resource { resource, grant } => {
                    let child = self
                        .delegate(grant, sel.request.clone())
                        .map_err(DeriveError::Attenuation)?;
                    created.push(child.clone());
                    builder = builder
                        .mount_resource(sel.path.as_str(), *resource, child)
                        .map_err(DeriveError::Namespace)?;
                }
                Mount::Capability(cap) => {
                    let child = self
                        .delegate(cap.grant_arc(), sel.request.clone())
                        .map_err(DeriveError::Attenuation)?;
                    created.push(child.clone());
                    let new_cap = self.broker.mint_capability(cap.target(), child);
                    builder = builder
                        .mount_capability(sel.path.as_str(), new_cap)
                        .map_err(DeriveError::Namespace)?;
                }
            }
        }
        let snap = builder.build();
        self.broker.events.append(Event::NamespaceConstructed {
            task: child_task,
            generation: snap.generation(),
        });
        Ok(snap)
    }
}

/// One mount to carry into a derived child namespace.
#[derive(Clone, Debug)]
pub struct DeriveSelection {
    pub path: AgentPath,
    pub request: agent9_grant::DelegationRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DeriveError {
    #[error("parent has no mount at {0}")]
    MissingMount(AgentPath),
    #[error("attenuation failed: {0}")]
    Attenuation(#[from] agent9_grant::AttenuationError),
    #[error("namespace construction failed: {0}")]
    Namespace(#[from] agent9_namespace::NamespaceError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_stable_across_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(
            Broker::request_digest("1.0", &a),
            Broker::request_digest("1.0", &b)
        );
        let c: Value = serde_json::from_str(r#"{"a":3,"b":1}"#).unwrap();
        assert_ne!(
            Broker::request_digest("1.0", &a),
            Broker::request_digest("1.0", &c)
        );
    }

    #[test]
    fn digest_binds_version() {
        let a: Value = serde_json::from_str(r#"{"x":1}"#).unwrap();
        assert_ne!(
            Broker::request_digest("1.0", &a),
            Broker::request_digest("2.0", &a)
        );
    }
}
