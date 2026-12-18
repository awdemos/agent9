//! The capability broker: the single authorized path to every provider
//! (DESIGN.md sections 1 and 5).
//!
//! Pipeline per invocation:
//! resolve -> authenticate handle -> digest and log request -> task and grant
//! pre-checks -> policy/approval -> grant argument constraints -> idempotency
//! and budget reservation -> log Authorized -> execute with cancellation and
//! deadline -> commit artifacts -> settle cost -> log terminal outcome.

use agent9_capability::{CallContext, CallError, Capability, Output, ScopedArtifactWriter};
use agent9_event::{ArtifactStore, Event, EventLog};
use agent9_grant::GrantCheckError;
use agent9_namespace::{Cap, CapRegistry};
use agent9_types::{
    ApprovalId, ApprovalRequirement, CapabilityId, GrantId, IdGen, InvocationId, Money,
    PrincipalId, TaskId, TerminalState,
};
use serde_json::Value;
use std::collections::HashMap;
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
    #[error("invalid grant schema: {0}")]
    InvalidGrantSchema(String),
    #[error("approval required (id {0:?})")]
    ApprovalRequired(ApprovalId),
    #[error("idempotency key conflicts with a different request")]
    IdempotencyConflict,
    #[error("idempotency request is in flight")]
    IdempotencyInFlight,
    #[error("provider error: {0}")]
    Provider(#[from] CallError),
}

/// A bound approval. Bindings per DESIGN.md section 5: principal + grant
/// chain + capability identity and version + canonical arguments + request
/// digest + expiry + nonce. Replaying an approval against altered arguments
/// fails.
#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
enum IdempotencyOutcome {
    InFlight,
    Completed(Result<Value, CallError>),
}

#[derive(Clone, Debug)]
struct IdempotencyRecord {
    invocation: InvocationId,
    request_digest: String,
    outcome: IdempotencyOutcome,
}

struct InFlight {
    cancellation: tokio_util::sync::CancellationToken,
    grant_chain: Vec<GrantId>,
}

pub struct Broker {
    ids: IdGen,
    registry: CapRegistry,
    providers: Mutex<HashMap<agent9_types::TargetId, Arc<dyn Capability>>>,
    events: Arc<EventLog>,
    artifacts: Arc<ArtifactStore>,
    approvals: Mutex<HashMap<ApprovalId, Approval>>,
    control: Mutex<()>,
    /// (grant, capability, key) -> record. Lives for the grant's lifetime; a
    /// revoked grant's keys die with it because reservations fail first.
    idempotency: Mutex<HashMap<(GrantId, CapabilityId, String), IdempotencyRecord>>,
    /// Invocations currently in flight, for cancellation fan-out.
    in_flight: Mutex<HashMap<InvocationId, InFlight>>,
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
            control: Mutex::new(()),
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

    fn provider(&self, target: agent9_types::TargetId) -> Option<Arc<dyn Capability>> {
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
    ) -> ApprovalId {
        let mut nonce = [0u8; 16];
        rand_fill(&mut nonce);
        let id = self.ids.approval();
        let approval = Approval {
            id,
            principal,
            grant_chain,
            capability,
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
        let grant_chain = grant.grant_chain();
        let approvals = self.approvals.lock().expect("approvals poisoned");
        let ok = approvals.values().any(|a| {
            a.principal == principal
                && a.capability == descriptor.id
                && a.capability_version == descriptor.version
                && a.request_digest == digest
                && a.expires_at > SystemTime::now()
                && a.grant_chain == grant_chain
        });
        if ok {
            Ok(())
        } else {
            Err(BrokerError::ApprovalRequired(ApprovalId::new(0)))
        }
    }

    /// Canonical digest of an invocation: blake3 over the capability identity,
    /// version, and sorted-key JSON serialization of the arguments. serde_json
    /// maps are BTreeMap-ordered by default, so this is stable.
    pub fn request_digest(
        capability: CapabilityId,
        capability_version: &str,
        args: &Value,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&capability.get().to_le_bytes());
        hasher.update(&[0u8]);
        hasher.update(capability_version.as_bytes());
        hasher.update(&[0u8]);
        let payload = serde_json::to_vec(args).unwrap_or_default();
        hasher.update(&payload);
        hasher.finalize().to_hex().to_string()
    }

    /// Resolve an opaque token and invoke through the live registered grant.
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
        let invocation = self.ids.invocation();
        let grant = cap.grant().clone();
        let provider = self.lookup(&cap)?;
        let descriptor = provider.descriptor();

        // 1. Canonical digest + request lineage.
        let digest = Self::request_digest(descriptor.id, &descriptor.version, &args);
        self.events.append(Event::CapabilityRequested {
            invocation,
            task: task_id,
            capability: descriptor.id,
            version: descriptor.version.clone(),
            principal: grant.principal(),
            grant: grant.id(),
            request_digest: digest.clone(),
        });

        // 2. Revocation / deadline / rights / call budget + approval policy.
        grant
            .check_invoke()
            .map_err(|e| self.deny(invocation, &e.to_string()))?;
        if cap.task() != task_id {
            return Err(self.deny(
                invocation,
                &format!(
                    "capability task mismatch: expected {}, actual {}",
                    cap.task(),
                    task_id
                ),
            ));
        }
        if let Err(e) = self.check_approval(&descriptor, grant.principal(), &grant, &digest) {
            self.events.append(Event::InvocationDenied {
                invocation,
                reason: e.to_string(),
            });
            return Err(e);
        }

        // 3. Grant argument constraints (narrowing schemas on the grant).
        if let Some(schema) = &grant.limits().argument_schema {
            let validator = match jsonschema::validator_for(schema.as_value()) {
                Ok(validator) => validator,
                Err(error) => {
                    let error = BrokerError::InvalidGrantSchema(error.to_string());
                    self.events.append(Event::InvocationDenied {
                        invocation,
                        reason: error.to_string(),
                    });
                    return Err(error);
                }
            };
            if !validator.is_valid(&args) {
                return Err(self.deny(invocation, "grant argument constraint violated"));
            }
        }

        // 4. Idempotency: reserve the key atomically.
        let idem_key = match descriptor.idempotency {
            agent9_types::IdempotencySemantics::KeyRequired => {
                let key = args
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| self.deny(invocation, "missing idempotency_key"))?;
                let mut table = self.idempotency.lock().expect("idempotency poisoned");
                let cache_key = (grant.id(), descriptor.id, key.to_string());
                let replay = if let Some(record) = table.get(&cache_key) {
                    if record.request_digest != digest {
                        Some(Err(BrokerError::IdempotencyConflict))
                    } else {
                        // Replay: return the recorded outcome, never re-execute.
                        Some(match &record.outcome {
                            IdempotencyOutcome::InFlight => Err(BrokerError::IdempotencyInFlight),
                            IdempotencyOutcome::Completed(Ok(v)) => Ok(Output {
                                value: v.clone(),
                                artifacts: vec![],
                                cost: Money::ZERO,
                            }),
                            IdempotencyOutcome::Completed(Err(e)) => {
                                Err(BrokerError::Provider(e.clone()))
                            }
                        })
                    }
                } else {
                    None
                };
                if let Some(result) = replay {
                    drop(table);
                    if let Err(error) = &result
                        && matches!(
                            error,
                            BrokerError::IdempotencyConflict | BrokerError::IdempotencyInFlight
                        )
                    {
                        self.events.append(Event::InvocationDenied {
                            invocation,
                            reason: error.to_string(),
                        });
                    }
                    return result;
                }
                table.insert(
                    cache_key,
                    IdempotencyRecord {
                        invocation,
                        request_digest: digest.clone(),
                        outcome: IdempotencyOutcome::InFlight,
                    },
                );
                Some(key.to_string())
            }
            agent9_types::IdempotencySemantics::None => None,
        };

        // 5. Atomic budget reservation (declared cost as estimate).
        let reservation = match grant.reserve(descriptor.declared_cost) {
            Ok(reservation) => reservation,
            Err(error) => {
                if let Some(key) = &idem_key {
                    let cache_key = (grant.id(), descriptor.id, key.clone());
                    let mut table = self.idempotency.lock().expect("idempotency poisoned");
                    let remove = table.get(&cache_key).is_some_and(|record| {
                        record.invocation == invocation
                            && matches!(record.outcome, IdempotencyOutcome::InFlight)
                    });
                    if remove {
                        table.remove(&cache_key);
                    }
                }
                return Err(self.deny(invocation, &error.to_string()));
            }
        };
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
        self.in_flight.lock().expect("in-flight poisoned").insert(
            invocation,
            InFlight {
                cancellation: cancel.clone(),
                grant_chain: grant.grant_chain(),
            },
        );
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
                        (grant.id(), descriptor.id, key.clone()),
                        IdempotencyRecord {
                            invocation,
                            request_digest: digest.clone(),
                            outcome: IdempotencyOutcome::Completed(Ok(output.value.clone())),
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
                        (grant.id(), descriptor.id, key.clone()),
                        IdempotencyRecord {
                            invocation,
                            request_digest: digest.clone(),
                            outcome: IdempotencyOutcome::Completed(Err(e.clone())),
                        },
                    );
                }
            }
        }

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

#[derive(Clone, Debug)]
pub struct ChildMount {
    pub path: agent9_types::AgentPath,
    pub delegation: agent9_grant::DelegationRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DeriveNamespaceError {
    #[error("parent mount not found: {0}")]
    MissingMount(agent9_types::AgentPath),
    #[error("parent capability is not registered with this broker: {0}")]
    UnregisteredCapability(agent9_types::AgentPath),
    #[error(transparent)]
    Attenuation(#[from] agent9_grant::AttenuationError),
    #[error(transparent)]
    Namespace(#[from] agent9_namespace::NamespaceError),
}

/// Control-plane helpers: issuance and delegation with event logging.
pub struct ControlPlane<'a> {
    broker: &'a Broker,
}

impl<'a> ControlPlane<'a> {
    pub fn new(broker: &'a Broker) -> ControlPlane<'a> {
        ControlPlane { broker }
    }

    /// Mint and register a capability for a provider target and grant.
    pub fn issue_cap(
        &self,
        target: agent9_types::TargetId,
        grant: Arc<agent9_grant::Grant>,
        task: TaskId,
    ) -> Cap {
        let cap = Cap::new(target, grant, task);
        self.broker.registry.register(cap.clone());
        cap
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
        let _guard = self.broker.control.lock().expect("control poisoned");
        let id = self.broker.ids.grant();
        let child = parent.delegate(id, req)?;
        self.broker.events.append(Event::GrantDelegated {
            grant: id,
            parent: parent.id(),
        });
        Ok(child)
    }

    /// Derive a child snapshot by delegating selected mounts from a parent.
    pub fn derive_namespace(
        &self,
        parent: &agent9_namespace::NamespaceSnapshot,
        task: TaskId,
        mounts: &[ChildMount],
    ) -> Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> {
        let parent_task = parent.task();
        let parent_generation = parent.generation();
        let mut issued = Vec::new();
        let result: Result<Arc<agent9_namespace::NamespaceSnapshot>, DeriveNamespaceError> =
            (|| {
                let mut builder = agent9_namespace::NamespaceBuilder::new(task, None);
                for selected in mounts {
                    let mount = parent
                        .resolve(&selected.path)
                        .ok_or_else(|| DeriveNamespaceError::MissingMount(selected.path.clone()))?;
                    builder = match mount {
                        agent9_namespace::Mount::Capability(parent_cap) => {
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
                            let grant =
                                self.delegate(parent_cap.grant(), selected.delegation.clone())?;
                            issued.push(grant.clone());
                            let cap = self.issue_cap(parent_cap.target(), grant, task);
                            builder.mount_capability(selected.path.as_str(), cap)?
                        }
                        agent9_namespace::Mount::Resource {
                            resource,
                            grant: parent_grant,
                        } => {
                            let grant = self.delegate(parent_grant, selected.delegation.clone())?;
                            issued.push(grant.clone());
                            builder.mount_resource(selected.path.as_str(), *resource, grant)?
                        }
                    };
                }
                Ok(builder.build())
            })();
        match result {
            Ok(snapshot) => {
                self.broker.events.append(Event::NamespaceConstructed {
                    task,
                    generation: snapshot.generation(),
                });
                self.broker.events.append(Event::NamespaceDerived {
                    task,
                    generation: snapshot.generation(),
                    parent_task,
                    parent_generation,
                    grants: issued.iter().map(|grant| grant.id()).collect(),
                });
                Ok(snapshot)
            }
            Err(error) => {
                let grants: Vec<_> = issued.iter().map(|grant| grant.id()).collect();
                for grant in &issued {
                    self.revoke(grant);
                }
                self.broker.events.append(Event::NamespaceDerivationFailed {
                    task,
                    parent_task,
                    parent_generation,
                    grants,
                    error: error.to_string(),
                });
                Err(error)
            }
        }
    }

    pub fn revoke(&self, grant: &Arc<agent9_grant::Grant>) {
        let _guard = self.broker.control.lock().expect("control poisoned");
        let tree = grant.revocation_tree();
        grant.revoke();
        for grant in tree {
            self.broker.events.append(Event::GrantRevoked { grant });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_stable_across_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(
            Broker::request_digest(CapabilityId::new(1), "1.0", &a),
            Broker::request_digest(CapabilityId::new(1), "1.0", &b)
        );
        let c: Value = serde_json::from_str(r#"{"a":3,"b":1}"#).unwrap();
        assert_ne!(
            Broker::request_digest(CapabilityId::new(1), "1.0", &a),
            Broker::request_digest(CapabilityId::new(1), "1.0", &c)
        );
    }

    #[test]
    fn digest_binds_version() {
        let a: Value = serde_json::from_str(r#"{"x":1}"#).unwrap();
        assert_ne!(
            Broker::request_digest(CapabilityId::new(1), "1.0", &a),
            Broker::request_digest(CapabilityId::new(1), "2.0", &a)
        );
    }
}
