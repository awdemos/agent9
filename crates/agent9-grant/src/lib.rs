//! Grants, attenuation, cascading revocation, and store-first atomic budgets.
//!
//! A grant is the unit of authority. Children may only narrow rights, expiry,
//! argument constraints, scopes, budget, and delegation depth. Reservation and
//! settlement commit exact ancestor snapshots before publishing counters.
//! Revocation shares their budget locks and commits before publishing
//! revocation and cancellation. Revocation cascades independently of
//! namespaces: unmounting removes a name, revocation removes authority.

mod snapshot;

pub use snapshot::{GrantRestoreError, GrantSnapshot};

use agent9_types::{GrantId, GrantLimits, Money, PrincipalId, ResourcePattern, Rights};
use schemars::Schema;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AttenuationError {
    #[error("child rights exceed parent rights")]
    RightsEscalation,
    #[error("child outlives parent grant")]
    ExpiryEscalation,
    #[error("child argument schema is not a narrowing of the parent's")]
    ArgumentSchemaEscalation,
    #[error("child scope is not covered by a parent scope")]
    ScopeEscalation,
    #[error("child budget exceeds parent remaining budget")]
    BudgetEscalation,
    #[error("delegation depth limit reached")]
    DepthExhausted,
    #[error("parent grant is revoked")]
    ParentRevoked,
    #[error("parent grant has expired")]
    ParentExpired,
    #[error("parent lacks DELEGATE right")]
    NoDelegateRight,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GrantCheckError {
    #[error("grant is revoked")]
    Revoked,
    #[error("grant has expired")]
    Expired,
    #[error("call budget exhausted")]
    CallsExhausted,
    #[error("cost budget exhausted")]
    CostExhausted,
    #[error("missing right")]
    MissingRight,
}

#[derive(Debug, thiserror::Error)]
pub enum GrantTransactionError {
    #[error(transparent)]
    Check(#[from] GrantCheckError),
    #[error(transparent)]
    Store(#[from] agent9_store::StoreError),
}

struct GrantState {
    revoked: AtomicBool,
    calls_used: AtomicU64,
    cost_spent_micros: AtomicU64,
    cost_overflowed: AtomicBool,
    /// Serializes budget reservation so two concurrent calls cannot both
    /// pass a remaining-budget check and overspend (DESIGN.md section 5).
    budget_lock: Mutex<()>,
    cancel: CancellationToken,
}

#[derive(Default)]
struct VisitedGrants {
    states: std::collections::HashMap<*const GrantState, Arc<GrantState>>,
}

impl VisitedGrants {
    fn insert(&mut self, state: &Arc<GrantState>) -> bool {
        match self.states.entry(Arc::as_ptr(state)) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Arc::clone(state));
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => false,
        }
    }
}

/// An issued grant. Clone the `Arc`, never duplicate the authority: all
/// clones share one `GrantState`.
#[derive(Clone)]
pub struct Grant {
    id: GrantId,
    parent: Option<Arc<Grant>>,
    principal: PrincipalId,
    rights: Rights,
    limits: GrantLimits,
    depth: u8,
    state: Arc<GrantState>,
    /// Strong-enough links for cascading revocation. Weak so the tree does
    /// not leak children that were dropped. Arc so `Grant` stays Clone.
    children: Arc<Mutex<Vec<Weak<Grant>>>>,
    tree_lock: Arc<Mutex<()>>,
}

#[derive(Debug)]
pub struct PendingGrant {
    parent: Arc<Grant>,
    grant: Arc<Grant>,
}

impl PendingGrant {
    pub fn snapshot(&self) -> GrantSnapshot {
        self.grant.snapshot()
    }

    pub fn grant(&self) -> &Arc<Grant> {
        &self.grant
    }

    /// Link the prepared child without introducing another fallible step.
    /// A concurrently revoked parent produces a linked, revoked, and cancelled
    /// child. An expired parent still links the child, whose attenuated expiry
    /// rejects later invocation.
    pub fn commit(self) -> Arc<Grant> {
        let revoked = {
            let _guard = self
                .parent
                .tree_lock
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.parent
                .children
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(Arc::downgrade(&self.grant));
            self.parent.is_revoked()
        };
        if revoked {
            self.grant.revoke();
        }
        self.grant
    }
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("id", &self.id)
            .field("parent", &self.parent())
            .field("principal", &self.principal)
            .field("rights", &self.rights)
            .field("depth", &self.depth)
            .field("revoked", &self.state.revoked.load(Ordering::Acquire))
            .finish()
    }
}

/// Request to create a strictly-narrower child grant.
#[derive(Clone, Debug)]
pub struct DelegationRequest {
    pub principal: PrincipalId,
    pub rights: Rights,
    pub expires_at: SystemTime,
    pub max_calls: Option<u64>,
    pub max_cost: Option<Money>,
    pub argument_schema: Option<Schema>,
    pub scopes: Vec<ResourcePattern>,
}

impl Default for DelegationRequest {
    fn default() -> Self {
        DelegationRequest {
            principal: PrincipalId::new(0),
            rights: Rights::empty(),
            expires_at: std::time::UNIX_EPOCH,
            max_calls: None,
            max_cost: None,
            argument_schema: None,
            scopes: vec![],
        }
    }
}

impl Grant {
    /// Issue a root grant at depth 0.
    pub fn issue(
        id: GrantId,
        principal: PrincipalId,
        rights: Rights,
        limits: GrantLimits,
    ) -> Arc<Grant> {
        Arc::new(Grant {
            id,
            parent: None,
            principal,
            rights,
            limits,
            depth: 0,
            state: Arc::new(GrantState {
                revoked: AtomicBool::new(false),
                calls_used: AtomicU64::new(0),
                cost_spent_micros: AtomicU64::new(0),
                cost_overflowed: AtomicBool::new(false),
                budget_lock: Mutex::new(()),
                cancel: CancellationToken::new(),
            }),
            children: Arc::new(Mutex::new(Vec::new())),
            tree_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn id(&self) -> GrantId {
        self.id
    }
    pub fn parent(&self) -> Option<GrantId> {
        self.parent.as_ref().map(|parent| parent.id())
    }
    pub fn grant_chain(&self) -> Vec<GrantId> {
        let mut chain = vec![self.id];
        let mut current = self;
        while let Some(parent) = &current.parent {
            chain.push(parent.id);
            current = parent;
        }
        chain
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn rights(&self) -> Rights {
        self.rights
    }
    pub fn limits(&self) -> &GrantLimits {
        &self.limits
    }
    pub fn depth(&self) -> u8 {
        self.depth
    }
    pub fn is_revoked(&self) -> bool {
        self.state.revoked.load(Ordering::Acquire)
    }
    pub fn cancellation(&self) -> CancellationToken {
        self.state.cancel.clone()
    }
    pub fn calls_used(&self) -> u64 {
        self.state.calls_used.load(Ordering::Acquire)
    }
    pub fn cost_spent(&self) -> Money {
        Money {
            micros: self.state.cost_spent_micros.load(Ordering::Acquire),
        }
    }

    pub fn remaining_calls(&self) -> Option<u64> {
        self.limits
            .max_calls
            .and_then(|m| m.checked_sub(self.calls_used()))
    }

    pub fn remaining_cost(&self) -> Option<Money> {
        self.limits.max_cost.map(|maximum| Money {
            micros: maximum.micros.saturating_sub(self.cost_spent().micros),
        })
    }

    pub fn is_expired(&self) -> bool {
        self.limits.expires_at <= SystemTime::now()
    }

    pub fn check_authority(&self) -> Result<(), GrantCheckError> {
        if self.is_revoked() {
            return Err(GrantCheckError::Revoked);
        }
        if self.is_expired() {
            return Err(GrantCheckError::Expired);
        }
        if !self.rights.contains(Rights::INVOKE) {
            return Err(GrantCheckError::MissingRight);
        }
        Ok(())
    }

    /// Check invoke-time conditions without consuming budget.
    pub fn check_invoke(&self) -> Result<(), GrantCheckError> {
        self.check_authority()?;
        if self.remaining_calls() == Some(0) {
            return Err(GrantCheckError::CallsExhausted);
        }
        if self.remaining_cost() == Some(Money::ZERO) {
            return Err(GrantCheckError::CostExhausted);
        }
        Ok(())
    }

    /// Reserve a call and estimated cost at this grant and every ancestor.
    /// Dropping the reservation leaves estimates charged.
    pub fn reserve(&self, estimated_cost: Money) -> Result<Reservation, GrantCheckError> {
        match self.reserve_with(estimated_cost, |_| Ok(())) {
            Ok(reservation) => Ok(reservation),
            Err(GrantTransactionError::Check(error)) => Err(error),
            Err(GrantTransactionError::Store(error)) => {
                panic!("in-memory reservation failed: {error}")
            }
        }
    }

    /// Reserves exact ancestor snapshots and commits before publishing them.
    ///
    /// # Errors
    ///
    /// Returns an authority, budget, arithmetic, or commit error without
    /// changing any in-memory counter in the chain.
    pub fn reserve_with(
        &self,
        estimated_cost: Money,
        commit: impl FnOnce(&[GrantSnapshot]) -> Result<(), agent9_store::StoreError>,
    ) -> Result<Reservation, GrantTransactionError> {
        let chain = self.chain_root_to_leaf();
        let mut guards = Vec::with_capacity(chain.len());
        for grant in &chain {
            guards.push(
                grant
                    .state
                    .budget_lock
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            );
        }

        let mut planned = Vec::with_capacity(chain.len());
        for grant in &chain {
            grant.check_invoke()?;
            if let Some(remaining) = grant.remaining_cost()
                && estimated_cost.micros > remaining.micros
            {
                return Err(GrantCheckError::CostExhausted.into());
            }
            let mut snapshot = grant.snapshot();
            snapshot.calls_used = snapshot
                .calls_used
                .checked_add(1)
                .ok_or(GrantCheckError::CallsExhausted)?;
            snapshot.cost_spent.micros = snapshot
                .cost_spent
                .micros
                .checked_add(estimated_cost.micros)
                .ok_or(GrantCheckError::CostExhausted)?;
            planned.push(snapshot);
        }

        commit(&planned)?;
        for (grant, snapshot) in chain.iter().zip(&planned) {
            grant
                .state
                .calls_used
                .store(snapshot.calls_used, Ordering::Release);
            grant
                .state
                .cost_spent_micros
                .store(snapshot.cost_spent.micros, Ordering::Release);
        }
        drop(guards);

        Ok(Reservation {
            grants: chain,
            estimated: estimated_cost,
        })
    }

    fn chain_root_to_leaf(&self) -> Vec<Grant> {
        let mut chain = vec![self.clone()];
        let mut current = self;
        while let Some(parent) = &current.parent {
            chain.push((**parent).clone());
            current = parent;
        }
        chain.reverse();
        chain
    }

    /// Derive a strictly-narrower child grant. Enforces every attenuation
    /// rule in DESIGN.md section 4.
    pub fn delegate(
        self: &Arc<Self>,
        id: GrantId,
        req: DelegationRequest,
    ) -> Result<Arc<Grant>, AttenuationError> {
        Ok(self.prepare_delegate(id, req)?.commit())
    }

    /// Validate and construct a child without linking it to the parent.
    /// Finalization links every prepared child and propagates concurrent
    /// revocation instead of returning a new attenuation error.
    pub fn prepare_delegate(
        self: &Arc<Self>,
        id: GrantId,
        req: DelegationRequest,
    ) -> Result<PendingGrant, AttenuationError> {
        if !self.rights.contains(Rights::DELEGATE) {
            return Err(AttenuationError::NoDelegateRight);
        }
        if self.is_revoked() {
            return Err(AttenuationError::ParentRevoked);
        }
        if self.is_expired() {
            return Err(AttenuationError::ParentExpired);
        }
        if req.rights | self.rights != self.rights {
            return Err(AttenuationError::RightsEscalation);
        }
        if req.expires_at > self.limits.expires_at {
            return Err(AttenuationError::ExpiryEscalation);
        }
        if !argument_schema_narrows(
            self.limits.argument_schema.as_ref(),
            req.argument_schema.as_ref(),
        ) {
            return Err(AttenuationError::ArgumentSchemaEscalation);
        }
        // Budget attenuation is decided under the parent's budget lock, the
        // same lock `reserve_with` serializes on. Without it, N concurrent
        // delegations could each hand out the parent's full remaining
        // budget: the check below reads a snapshot that another delegation
        // can change before this one commits.
        let _budget_guard = self
            .state
            .budget_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let max_calls = match (self.remaining_calls(), req.max_calls) {
            (Some(remaining), Some(child)) if child > remaining => {
                return Err(AttenuationError::BudgetEscalation);
            }
            (Some(remaining), None) => Some(remaining),
            (_, requested) => requested,
        };
        let max_cost = match (self.remaining_cost(), req.max_cost) {
            (Some(remaining), Some(child)) if child > remaining => {
                return Err(AttenuationError::BudgetEscalation);
            }
            (Some(remaining), None) => Some(remaining),
            (_, requested) => requested,
        };
        let scopes = if req.scopes.is_empty() {
            self.limits.scopes.clone()
        } else {
            for scope in &req.scopes {
                if !self.limits.scopes.iter().any(|p| p.covers(scope)) {
                    return Err(AttenuationError::ScopeEscalation);
                }
            }
            req.scopes.clone()
        };
        let depth = self
            .depth
            .checked_add(1)
            .filter(|depth| *depth <= self.limits.max_delegation_depth)
            .ok_or(AttenuationError::DepthExhausted)?;

        let child = Arc::new(Grant {
            id,
            parent: Some(self.clone()),
            principal: req.principal,
            rights: req.rights,
            limits: GrantLimits {
                expires_at: req.expires_at,
                max_calls,
                max_cost,
                max_delegation_depth: self.limits.max_delegation_depth,
                argument_schema: req.argument_schema,
                scopes,
            },
            depth,
            state: Arc::new(GrantState {
                revoked: AtomicBool::new(false),
                calls_used: AtomicU64::new(0),
                cost_spent_micros: AtomicU64::new(0),
                cost_overflowed: AtomicBool::new(false),
                budget_lock: Mutex::new(()),
                cancel: CancellationToken::new(),
            }),
            children: Arc::new(Mutex::new(Vec::new())),
            tree_lock: self.tree_lock.clone(),
        });
        Ok(PendingGrant {
            parent: self.clone(),
            grant: child,
        })
    }

    pub fn child_link_count(&self) -> usize {
        self.children
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }

    /// Return this grant's ID and the IDs of its live descendants.
    pub fn revocation_tree(&self) -> Vec<GrantId> {
        self.live_tree().iter().map(|grant| grant.id()).collect()
    }

    fn live_tree(&self) -> Vec<Grant> {
        let mut tree = Vec::new();
        self.collect_live_tree(&mut VisitedGrants::default(), &mut tree);
        tree
    }

    fn collect_live_tree(&self, visited: &mut VisitedGrants, tree: &mut Vec<Grant>) {
        if !visited.insert(&self.state) {
            return;
        }
        tree.push(self.clone());
        let children = self
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for weak in children {
            if let Some(child) = weak.upgrade()
                && !child.is_revoked()
            {
                child.collect_live_tree(visited, tree);
            }
        }
    }

    /// Revoke this grant and, recursively, every live descendant. Cancels
    /// in-flight work through each grant's cancellation token.
    pub fn revoke(&self) {
        if let Err(error) = self.revoke_with(|_| Ok(())) {
            panic!("in-memory revocation failed: {error}");
        }
    }

    /// Commits exact tree snapshots before publishing revocation and cancellation.
    ///
    /// # Errors
    ///
    /// Returns the commit error without changing in-memory revocation, counters,
    /// or cancellation.
    pub fn revoke_with(
        &self,
        commit: impl FnOnce(&[GrantSnapshot]) -> Result<(), agent9_store::StoreError>,
    ) -> Result<(), agent9_store::StoreError> {
        let _tree_guard = self
            .tree_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let tree = self.live_tree();
        let mut guards = Vec::with_capacity(tree.len());
        for grant in &tree {
            guards.push(
                grant
                    .state
                    .budget_lock
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            );
        }
        let planned: Vec<_> = tree
            .iter()
            .map(|grant| {
                let mut snapshot = grant.snapshot();
                snapshot.revoked = true;
                snapshot
            })
            .collect();

        commit(&planned)?;
        for (grant, snapshot) in tree.iter().zip(&planned) {
            grant.state.revoked.store(true, Ordering::Release);
            grant
                .state
                .calls_used
                .store(snapshot.calls_used, Ordering::Release);
            grant
                .state
                .cost_spent_micros
                .store(snapshot.cost_spent.micros, Ordering::Release);
            grant
                .state
                .cost_overflowed
                .store(snapshot.cost_overflowed, Ordering::Release);
            grant.state.cancel.cancel();
        }
        drop(guards);
        Ok(())
    }

    /// Commits deterministic snapshots for multiple live grant trees before
    /// publishing revocation and cancellation across every tree.
    ///
    /// Tree locks are deduplicated and acquired in tree-identity order, while
    /// snapshots and budget locks follow depth and grant ID order. A failed
    /// commit leaves every grant unchanged.
    ///
    /// # Errors
    ///
    /// Returns the commit error without changing in-memory revocation, counters,
    /// or cancellation.
    pub fn revoke_many_with(
        grants: &[Arc<Grant>],
        commit: impl FnOnce(&[GrantSnapshot]) -> Result<(), agent9_store::StoreError>,
    ) -> Result<(), agent9_store::StoreError> {
        let mut roots = grants.to_vec();
        roots.sort_by_key(|grant| (grant.depth, grant.id));
        let mut tree_locks: Vec<_> = roots.iter().map(|grant| grant.tree_lock.clone()).collect();
        tree_locks.sort_by_key(Arc::as_ptr);
        tree_locks.dedup_by(|left, right| Arc::ptr_eq(left, right));
        let tree_guards: Vec<_> = tree_locks
            .iter()
            .map(|tree_lock| tree_lock.lock().unwrap_or_else(|error| error.into_inner()))
            .collect();

        let mut tree = Vec::new();
        let mut visited = VisitedGrants::default();
        for grant in &roots {
            grant.collect_live_tree(&mut visited, &mut tree);
        }
        tree.sort_by_key(|grant| (grant.depth, grant.id));
        let mut guards = Vec::with_capacity(tree.len());
        for grant in &tree {
            guards.push(
                grant
                    .state
                    .budget_lock
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            );
        }
        let planned: Vec<_> = tree
            .iter()
            .map(|grant| {
                let mut snapshot = grant.snapshot();
                snapshot.revoked = true;
                snapshot
            })
            .collect();

        commit(&planned)?;
        for (grant, snapshot) in tree.iter().zip(&planned) {
            grant.state.revoked.store(true, Ordering::Release);
            grant
                .state
                .calls_used
                .store(snapshot.calls_used, Ordering::Release);
            grant
                .state
                .cost_spent_micros
                .store(snapshot.cost_spent.micros, Ordering::Release);
            grant
                .state
                .cost_overflowed
                .store(snapshot.cost_overflowed, Ordering::Release);
            grant.state.cancel.cancel();
        }
        drop(guards);
        drop(tree_guards);
        Ok(())
    }
}

/// A budget reservation spanning a grant and its ancestors. `settle` applies
/// actual cost at every level; `release` refunds every estimate. Consumed
/// call attempts are never refunded.
pub struct Reservation {
    grants: Vec<Grant>,
    estimated: Money,
}

impl Reservation {
    pub fn grant(&self) -> &Grant {
        self.grants.last().expect("reservation has a leaf grant")
    }

    pub fn settle(self, actual: Money) {
        match self.settle_with(actual, |_| Ok(())) {
            Ok(()) => {}
            Err(GrantTransactionError::Check(error)) => {
                panic!("in-memory settlement failed: {error}")
            }
            Err(GrantTransactionError::Store(error)) => {
                panic!("in-memory settlement failed: {error}")
            }
        }
    }

    /// Commits the estimate-to-actual adjustment before publishing counters.
    ///
    /// # Errors
    ///
    /// Returns a commit error and preserves the previously published estimates
    /// and overflow state.
    pub fn settle_with(
        self,
        actual: Money,
        commit: impl FnOnce(&[GrantSnapshot]) -> Result<(), agent9_store::StoreError>,
    ) -> Result<(), GrantTransactionError> {
        let mut guards = Vec::with_capacity(self.grants.len());
        for grant in &self.grants {
            guards.push(
                grant
                    .state
                    .budget_lock
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            );
        }
        let planned: Vec<_> = self
            .grants
            .iter()
            .map(|grant| adjusted_snapshot(grant, self.estimated, actual))
            .collect();

        commit(&planned)?;
        for (grant, snapshot) in self.grants.iter().zip(&planned) {
            grant
                .state
                .cost_spent_micros
                .store(snapshot.cost_spent.micros, Ordering::Release);
            grant
                .state
                .cost_overflowed
                .store(snapshot.cost_overflowed, Ordering::Release);
        }
        drop(guards);
        Ok(())
    }

    pub fn release(self) {
        self.settle(Money::ZERO);
    }

    /// Releases estimated cost without refunding the consumed call attempt.
    ///
    /// # Errors
    ///
    /// Returns a commit error and preserves the published estimates.
    pub fn release_with(
        self,
        commit: impl FnOnce(&[GrantSnapshot]) -> Result<(), agent9_store::StoreError>,
    ) -> Result<(), GrantTransactionError> {
        self.settle_with(Money::ZERO, commit)
    }
}

fn adjusted_snapshot(grant: &Grant, estimated: Money, actual: Money) -> GrantSnapshot {
    let mut snapshot = grant.snapshot();
    if snapshot.cost_overflowed {
        return snapshot;
    }
    let unreserved = snapshot.cost_spent.micros.saturating_sub(estimated.micros);
    if let Some(total) = unreserved.checked_add(actual.micros) {
        snapshot.cost_spent.micros = total;
    } else {
        snapshot.cost_spent.micros = u64::MAX;
        snapshot.cost_overflowed = true;
    }
    snapshot
}

/// Conservative argument-schema narrowing check:
/// - parent None => anything allowed (child may narrow or not)
/// - parent Some, child None => escalation (removes a constraint)
/// - both Some => child must refine the parent. Supported constraints are
///   checked recursively, and other parent constraint keywords must remain
///   unchanged in the child schema.
fn argument_schema_narrows(parent: Option<&Schema>, child: Option<&Schema>) -> bool {
    match (parent, child) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(p), Some(c)) => {
            let (Ok(pv), Ok(cv)) = (
                serde_json::to_value(p.as_value()),
                serde_json::to_value(c.as_value()),
            ) else {
                return false;
            };
            narrowing_ok(&pv, &cv)
        }
    }
}

fn narrowing_ok(parent: &serde_json::Value, child: &serde_json::Value) -> bool {
    if parent == child
        || parent == &serde_json::Value::Bool(true)
        || child == &serde_json::Value::Bool(false)
    {
        return true;
    }
    if parent == &serde_json::Value::Bool(false) || child == &serde_json::Value::Bool(true) {
        return false;
    }
    const REQUIRES_EQUALITY: &[&str] = &[
        "$ref",
        "unevaluatedProperties",
        "unevaluatedItems",
        "$dynamicRef",
        "$recursiveRef",
    ];
    if schema_tree_contains(parent, REQUIRES_EQUALITY) {
        return false;
    }
    const CONTAINS_KEYWORDS: &[&str] = &["contains", "minContains", "maxContains"];
    if schema_tree_contains(parent, CONTAINS_KEYWORDS)
        && !schema_tree_preserves_keywords(parent, child, CONTAINS_KEYWORDS)
    {
        return false;
    }
    const CONTENT_KEYWORDS: &[&str] = &["contentEncoding", "contentMediaType"];
    let draft_07 = parent
        .get("$schema")
        .and_then(|value| value.as_str())
        .is_some_and(|uri| {
            let uri = uri.trim_end_matches('#');
            uri == "http://json-schema.org/draft-07/schema"
                || uri == "https://json-schema.org/draft-07/schema"
        });
    if draft_07
        && schema_tree_contains(parent, CONTENT_KEYWORDS)
        && !schema_tree_preserves_keywords(parent, child, CONTENT_KEYWORDS)
    {
        return false;
    }
    subschema_narrows(parent, child)
}

fn schema_tree_preserves_keywords(
    parent: &serde_json::Value,
    child: &serde_json::Value,
    keywords: &[&str],
) -> bool {
    if parent == child || child == &serde_json::Value::Bool(false) {
        return true;
    }
    let Some(parent) = parent.as_object() else {
        return true;
    };
    let Some(child) = child.as_object() else {
        return false;
    };
    if keywords
        .iter()
        .any(|key| parent.get(*key) != child.get(*key))
    {
        return false;
    }
    parent.iter().all(|(key, parent_value)| {
        let child_value = child.get(key);
        match key.as_str() {
            "$defs" | "definitions" | "properties" | "patternProperties" | "dependentSchemas" => {
                let Some(parent_schemas) = parent_value.as_object() else {
                    return true;
                };
                child_value
                    .and_then(|value| value.as_object())
                    .is_some_and(|child_schemas| {
                        parent_schemas.iter().all(|(name, parent_schema)| {
                            child_schemas.get(name).is_some_and(|child_schema| {
                                schema_tree_preserves_keywords(
                                    parent_schema,
                                    child_schema,
                                    keywords,
                                )
                            })
                        })
                    })
            }
            "dependencies" => {
                let Some(parent_dependencies) = parent_value.as_object() else {
                    return true;
                };
                child_value
                    .and_then(|value| value.as_object())
                    .is_some_and(|child_dependencies| {
                        parent_dependencies.iter().all(|(name, parent_dependency)| {
                            if !parent_dependency.is_object() && !parent_dependency.is_boolean() {
                                return true;
                            }
                            child_dependencies
                                .get(name)
                                .is_some_and(|child_dependency| {
                                    schema_tree_preserves_keywords(
                                        parent_dependency,
                                        child_dependency,
                                        keywords,
                                    )
                                })
                        })
                    })
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                let Some(parent_schemas) = parent_value.as_array() else {
                    return true;
                };
                child_value
                    .and_then(|value| value.as_array())
                    .is_some_and(|child_schemas| {
                        parent_schemas.len() == child_schemas.len()
                            && parent_schemas
                                .iter()
                                .zip(child_schemas)
                                .all(|(parent, child)| {
                                    schema_tree_preserves_keywords(parent, child, keywords)
                                })
                    })
            }
            "items" => match parent_value {
                serde_json::Value::Array(parent_schemas) => child_value
                    .and_then(|value| value.as_array())
                    .is_some_and(|child_schemas| {
                        parent_schemas.len() == child_schemas.len()
                            && parent_schemas
                                .iter()
                                .zip(child_schemas)
                                .all(|(parent, child)| {
                                    schema_tree_preserves_keywords(parent, child, keywords)
                                })
                    }),
                serde_json::Value::Object(_) | serde_json::Value::Bool(_) => child_value
                    .is_some_and(|child| {
                        schema_tree_preserves_keywords(parent_value, child, keywords)
                    }),
                _ => true,
            },
            "additionalItems"
            | "additionalProperties"
            | "contains"
            | "contentSchema"
            | "else"
            | "if"
            | "not"
            | "propertyNames"
            | "then"
            | "unevaluatedItems"
            | "unevaluatedProperties" => child_value
                .is_some_and(|child| schema_tree_preserves_keywords(parent_value, child, keywords)),
            _ => true,
        }
    })
}

fn schema_tree_contains(schema: &serde_json::Value, keywords: &[&str]) -> bool {
    let Some(object) = schema.as_object() else {
        return false;
    };
    if object.keys().any(|key| keywords.contains(&key.as_str())) {
        return true;
    }
    object.iter().any(|(key, value)| match key.as_str() {
        "$defs" | "definitions" | "properties" | "patternProperties" | "dependentSchemas" => {
            value.as_object().is_some_and(|schemas| {
                schemas
                    .values()
                    .any(|schema| schema_tree_contains(schema, keywords))
            })
        }
        "dependencies" => value.as_object().is_some_and(|dependencies| {
            dependencies.values().any(|dependency| {
                (dependency.is_object() || dependency.is_boolean())
                    && schema_tree_contains(dependency, keywords)
            })
        }),
        "allOf" | "anyOf" | "oneOf" | "prefixItems" => value.as_array().is_some_and(|schemas| {
            schemas
                .iter()
                .any(|schema| schema_tree_contains(schema, keywords))
        }),
        "items" => match value {
            serde_json::Value::Array(schemas) => schemas
                .iter()
                .any(|schema| schema_tree_contains(schema, keywords)),
            serde_json::Value::Object(_) | serde_json::Value::Bool(_) => {
                schema_tree_contains(value, keywords)
            }
            _ => false,
        },
        "additionalItems"
        | "additionalProperties"
        | "contains"
        | "contentSchema"
        | "else"
        | "if"
        | "not"
        | "propertyNames"
        | "then"
        | "unevaluatedItems"
        | "unevaluatedProperties" => schema_tree_contains(value, keywords),
        _ => false,
    })
}

fn subschema_narrows(parent: &serde_json::Value, child: &serde_json::Value) -> bool {
    if parent == child {
        return true;
    }
    match (parent, child) {
        (serde_json::Value::Bool(true), _) => return true,
        (serde_json::Value::Bool(false), serde_json::Value::Bool(false)) => return true,
        (serde_json::Value::Bool(false), _) => return false,
        (_, serde_json::Value::Bool(false)) => return true,
        (_, serde_json::Value::Bool(true)) => return false,
        (serde_json::Value::Object(_), serde_json::Value::Object(_)) => {}
        _ => return false,
    }
    for key in ["$schema", "$id", "$ref"] {
        if parent.get(key) != child.get(key) {
            return false;
        }
    }
    if parent.get("additionalProperties").is_some()
        && parent.get("patternProperties") != child.get("patternProperties")
    {
        return false;
    }
    if parent.get("items").is_some() && parent.get("prefixItems") != child.get("prefixItems") {
        return false;
    }
    if let Some(parent_const) = parent.get("const") {
        let narrowed = child.get("const") == Some(parent_const)
            || child
                .get("enum")
                .and_then(|value| value.as_array())
                .is_some_and(|values| {
                    !values.is_empty() && values.iter().all(|value| value == parent_const)
                });
        if !narrowed {
            return false;
        }
    }
    if let Some(parent_enum) = parent.get("enum").and_then(|value| value.as_array()) {
        let narrowed = if let Some(child_const) = child.get("const") {
            parent_enum.contains(child_const)
        } else if let Some(child_enum) = child.get("enum").and_then(|value| value.as_array()) {
            child_enum.iter().all(|value| parent_enum.contains(value))
        } else {
            false
        };
        if !narrowed {
            return false;
        }
    }
    if let Some(parent_type) = parent.get("type")
        && child.get("type") != Some(parent_type)
    {
        return false;
    }
    if let Some(parent_properties) = parent.get("properties").and_then(|value| value.as_object()) {
        if let Some(child_properties) = child.get("properties").and_then(|value| value.as_object())
        {
            for (name, parent_schema) in parent_properties {
                let Some(child_schema) = child_properties.get(name) else {
                    return false;
                };
                if !subschema_narrows(parent_schema, child_schema) {
                    return false;
                }
            }
        } else if !parent_properties.is_empty() {
            return false;
        }
    }
    if let Some(child_properties) = child.get("properties").and_then(|value| value.as_object()) {
        let parent_properties = parent.get("properties").and_then(|value| value.as_object());
        for (name, child_schema) in child_properties {
            if parent_properties.is_some_and(|properties| properties.contains_key(name)) {
                continue;
            }
            match parent.get("additionalProperties") {
                None | Some(serde_json::Value::Bool(true)) => {}
                Some(serde_json::Value::Bool(false)) => return false,
                Some(parent_additional) if parent_additional.is_object() => {
                    if !subschema_narrows(parent_additional, child_schema) {
                        return false;
                    }
                }
                Some(_) => return false,
            }
        }
    }
    if let Some(parent_required) = parent.get("required").and_then(|value| value.as_array()) {
        if let Some(child_required) = child.get("required").and_then(|value| value.as_array()) {
            if parent_required
                .iter()
                .any(|name| !child_required.contains(name))
            {
                return false;
            }
        } else if !parent_required.is_empty() {
            return false;
        }
    }
    match parent.get("additionalProperties") {
        None | Some(serde_json::Value::Bool(true)) => {}
        Some(serde_json::Value::Bool(false)) => {
            if child.get("additionalProperties") != Some(&serde_json::Value::Bool(false)) {
                return false;
            }
        }
        Some(parent_additional) => match child.get("additionalProperties") {
            Some(serde_json::Value::Bool(false)) => {}
            Some(child_additional) if child_additional == parent_additional => {}
            _ => return false,
        },
    }
    const STRUCTURAL: &[&str] = &[
        "const",
        "enum",
        "type",
        "properties",
        "required",
        "additionalProperties",
    ];
    const ANNOTATIONS: &[&str] = &["title", "description", "examples", "default"];
    parent.as_object().is_none_or(|object| {
        object.iter().all(|(key, value)| {
            STRUCTURAL.contains(&key.as_str())
                || ANNOTATIONS.contains(&key.as_str())
                || child.get(key) == Some(value)
        })
    })
}

/// Convenience: expiry `secs` from now.
pub fn in_seconds(secs: u64) -> SystemTime {
    SystemTime::now() + Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    fn limits(calls: Option<u64>, cost: Option<Money>, depth: u8) -> GrantLimits {
        GrantLimits {
            expires_at: in_seconds(3600),
            max_calls: calls,
            max_cost: cost,
            max_delegation_depth: depth,
            argument_schema: None,
            scopes: vec![ResourcePattern::parse("/repo/*").unwrap()],
        }
    }

    fn root(rights: Rights) -> Arc<Grant> {
        Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            rights,
            limits(Some(10), Some(Money::from_dollars(5)), 3),
        )
    }

    fn req(rights: Rights) -> DelegationRequest {
        DelegationRequest {
            principal: PrincipalId::new(2),
            rights,
            expires_at: in_seconds(60),
            ..Default::default()
        }
    }

    #[derive(Clone, Debug)]
    struct SchemaPair {
        parent: schemars::Schema,
        child: schemars::Schema,
        should_delegate: bool,
    }

    fn schema_pair(parent: Value, child: Value, should_delegate: bool) -> SchemaPair {
        SchemaPair {
            parent: serde_json::from_value(parent).unwrap(),
            child: serde_json::from_value(child).unwrap(),
            should_delegate,
        }
    }

    fn supported_schema_pairs() -> impl Strategy<Value = SchemaPair> {
        let exact_object = json!({
            "type": "object",
            "additionalProperties": false
        });
        let exact_array = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "array",
            "items": false
        });
        let exact_local_reference = json!({
            "$defs": {"text": {"type": "string"}},
            "$ref": "#/$defs/text"
        });
        prop::sample::select(vec![
            schema_pair(json!(true), json!(false), true),
            schema_pair(json!(false), json!(true), false),
            schema_pair(
                json!({
                    "type": "object",
                    "properties": {
                        "environment": {
                            "type": "string",
                            "enum": ["staging", "production"]
                        }
                    },
                    "required": ["environment"]
                }),
                json!({
                    "type": "object",
                    "properties": {
                        "environment": {"type": "string", "const": "staging"}
                    },
                    "required": ["environment"]
                }),
                true,
            ),
            schema_pair(
                json!({
                    "type": "object",
                    "properties": {
                        "environment": {"type": "string", "enum": ["staging"]}
                    },
                    "required": ["environment"]
                }),
                json!({
                    "type": "object",
                    "properties": {
                        "environment": {"type": "string", "const": "production"}
                    },
                    "required": ["environment"]
                }),
                false,
            ),
            schema_pair(
                exact_object.clone(),
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "patternProperties": {".*": true}
                }),
                false,
            ),
            schema_pair(exact_object.clone(), exact_object, true),
            schema_pair(
                exact_array.clone(),
                json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "items": false,
                    "prefixItems": [true]
                }),
                false,
            ),
            schema_pair(exact_array.clone(), exact_array, true),
            schema_pair(exact_local_reference.clone(), exact_local_reference, true),
        ])
    }

    fn supported_json_instances() -> impl Strategy<Value = Value> {
        prop::sample::select(vec![
            json!(null),
            json!({}),
            json!([]),
            json!(true),
            json!(42),
            json!("staging"),
            json!(["safe", "unexpected"]),
            json!([42]),
            json!({"environment": "staging"}),
            json!({"environment": "production"}),
            json!({"environment": "staging", "privileged": true}),
        ])
    }

    proptest! {
        #[test]
        fn accepted_schema_narrowing_never_broadens_instances(
            pair in supported_schema_pairs(),
            instance in supported_json_instances(),
        ) {
            let parent = Grant::issue(
                GrantId::new(1), PrincipalId::new(1), Rights::INVOKE | Rights::DELEGATE,
                GrantLimits {
                    expires_at: in_seconds(3600),
                    max_calls: None,
                    max_cost: None,
                    max_delegation_depth: 3,
                    argument_schema: Some(pair.parent.clone()),
                    scopes: vec![],
                },
            );
            let child_request = DelegationRequest {
                principal: PrincipalId::new(2),
                rights: Rights::INVOKE,
                expires_at: parent.limits().expires_at,
                argument_schema: Some(pair.child.clone()),
                ..Default::default()
            };
            let delegation = parent.delegate(GrantId::new(2), child_request);
            if pair.should_delegate {
                prop_assert!(
                    delegation.is_ok(),
                    "expected schema delegation to succeed: {:?}",
                    delegation.as_ref().err()
                );
            } else {
                prop_assert!(
                    matches!(&delegation, Err(AttenuationError::ArgumentSchemaEscalation)),
                    "expected ArgumentSchemaEscalation, got {:?}",
                    delegation
                );
            }
            if delegation.is_ok() {
                let parent_validator = jsonschema::validator_for(pair.parent.as_value()).unwrap();
                let child_validator = jsonschema::validator_for(pair.child.as_value()).unwrap();
                prop_assert!(!child_validator.is_valid(&instance) || parent_validator.is_valid(&instance));
            }
        }

        #[test]
        fn reservation_boundaries_are_conservative(first: u64, second: u64) {
            let grant = Grant::issue(
                GrantId::new(1),
                PrincipalId::new(1),
                Rights::INVOKE,
                limits(None, None, 0),
            );
            let first_reservation = grant.reserve(Money { micros: first }).unwrap();
            let prior_calls = grant.calls_used();
            let prior_cost = grant.cost_spent();
            prop_assert_eq!(prior_calls, 1);
            prop_assert_eq!(prior_cost, Money { micros: first });

            if let Some(total) = first.checked_add(second) {
                let second_reservation = grant.reserve(Money { micros: second });
                prop_assert!(second_reservation.is_ok());
                prop_assert_eq!(grant.calls_used(), prior_calls + 1);
                prop_assert_eq!(grant.cost_spent(), Money { micros: total });
                second_reservation.unwrap().release();
                prop_assert_eq!(grant.calls_used(), prior_calls + 1);
                prop_assert_eq!(grant.cost_spent(), prior_cost);
            } else {
                let second_reservation = grant.reserve(Money { micros: second });
                prop_assert!(matches!(
                    second_reservation,
                    Err(GrantCheckError::CostExhausted)
                ));
                prop_assert_eq!(grant.calls_used(), prior_calls);
                prop_assert_eq!(grant.cost_spent(), prior_cost);
            }
            first_reservation.release();
            prop_assert_eq!(grant.cost_spent(), Money::ZERO);
        }
    }

    #[test]
    fn snapshots_roundtrip_and_restore_revoked_cancellation() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        child
            .reserve(Money::from_dollars(1))
            .unwrap()
            .settle(Money { micros: 250_000 });
        let revoked = Grant::issue(
            GrantId::new(3),
            PrincipalId::new(3),
            Rights::INVOKE,
            limits(None, None, 0),
        );
        revoked.revoke();

        let mut snapshots = child.snapshot_chain();
        snapshots.push(revoked.snapshot());
        snapshots.reverse();
        let encoded = serde_json::to_vec(&snapshots).unwrap();
        let decoded = serde_json::from_slice(&encoded).unwrap();
        let restored = Grant::restore_snapshots(decoded).unwrap();
        let restored_parent = restored.get(&parent.id()).unwrap();
        let restored_child = restored.get(&child.id()).unwrap();
        let restored_revoked = restored.get(&revoked.id()).unwrap();

        assert_eq!(restored_parent.rights(), parent.rights());
        assert_eq!(
            restored_parent.limits().max_calls,
            parent.limits().max_calls
        );
        assert_eq!(restored_child.parent(), Some(parent.id()));
        assert_eq!(restored_child.depth(), 1);
        assert_eq!(restored_child.calls_used(), 1);
        assert_eq!(restored_child.cost_spent(), Money { micros: 250_000 });
        assert!(restored_revoked.is_revoked());
        assert!(restored_revoked.cancellation().is_cancelled());
        restored_parent.revoke();
        assert!(restored_child.is_revoked());
        assert!(restored_child.cancellation().is_cancelled());
    }

    #[test]
    fn snapshots_reject_duplicate_ids() {
        let grant = root(Rights::INVOKE);
        let error = Grant::restore_snapshots(vec![grant.snapshot(), grant.snapshot()]).unwrap_err();
        assert_eq!(error, GrantRestoreError::DuplicateId(grant.id()));
    }

    #[test]
    fn snapshots_reject_missing_parents() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        let error = Grant::restore_snapshots(vec![child.snapshot()]).unwrap_err();
        assert_eq!(
            error,
            GrantRestoreError::MissingParent {
                grant: child.id(),
                parent: parent.id(),
            }
        );
    }

    #[test]
    fn snapshots_reject_invalid_depth() {
        let grant = root(Rights::INVOKE);
        let mut snapshot = grant.snapshot();
        snapshot.depth = 1;
        let error = Grant::restore_snapshots(vec![snapshot]).unwrap_err();
        assert_eq!(
            error,
            GrantRestoreError::InvalidDepth {
                grant: grant.id(),
                expected: 0,
                actual: 1,
            }
        );
    }

    #[test]
    fn snapshots_reject_unrepresentable_parent_depth() {
        let grant = root(Rights::INVOKE);
        let mut snapshots = vec![grant.snapshot()];
        for depth in 1..=u8::MAX {
            let mut snapshot = grant.snapshot();
            snapshot.id = GrantId::new(u64::from(depth) + 1);
            snapshot.parent = Some(GrantId::new(u64::from(depth)));
            snapshot.depth = depth;
            snapshots.push(snapshot);
        }
        let mut child = grant.snapshot();
        child.id = GrantId::new(257);
        child.parent = Some(GrantId::new(256));
        child.depth = u8::MAX;
        snapshots.push(child);

        let error = Grant::restore_snapshots(snapshots).unwrap_err();
        assert!(matches!(
            error,
            GrantRestoreError::InvalidDepth {
                grant,
                expected,
                actual,
            } if grant == GrantId::new(257) && expected == 256 && actual == 255
        ));
    }

    #[test]
    fn child_cannot_escalate_rights() {
        let parent = root(Rights::INVOKE | Rights::READ | Rights::DELEGATE);
        assert!(
            matches!(
                parent.delegate(GrantId::new(2), req(Rights::INVOKE | Rights::WRITE)),
                Err(AttenuationError::RightsEscalation)
            ),
            "AttenuationError::RightsEscalation"
        );
    }

    #[test]
    fn child_cannot_outlive_parent() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let mut r = req(Rights::INVOKE);
        r.expires_at = in_seconds(7200);
        assert!(
            matches!(
                parent.delegate(GrantId::new(2), r),
                Err(AttenuationError::ExpiryEscalation)
            ),
            "AttenuationError::ExpiryEscalation"
        );
    }

    #[test]
    fn child_scope_must_be_covered() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let mut bad = req(Rights::INVOKE);
        bad.scopes = vec![ResourcePattern::parse("/secrets/*").unwrap()];
        assert!(
            matches!(
                parent.delegate(GrantId::new(2), bad),
                Err(AttenuationError::ScopeEscalation)
            ),
            "AttenuationError::ScopeEscalation"
        );
        let mut good = req(Rights::INVOKE);
        good.scopes = vec![ResourcePattern::parse("/repo/agent9").unwrap()];
        assert!(parent.delegate(GrantId::new(2), good).is_ok());
    }

    #[test]
    fn nonterminal_recursive_scope_escalation_is_rejected() {
        let cases = [
            ("/repo/**/admin/**", "/repo/**/settings/**"),
            ("/repo/**", "/repo/**/settings/**"),
        ];
        for (index, (parent_scope, child_scope)) in cases.into_iter().enumerate() {
            let parent = Grant::issue(
                GrantId::new(1),
                PrincipalId::new(1),
                Rights::INVOKE | Rights::DELEGATE,
                GrantLimits {
                    scopes: vec![ResourcePattern::parse(parent_scope).unwrap()],
                    ..limits(Some(10), None, 3)
                },
            );
            let mut request = req(Rights::INVOKE);
            request.scopes = vec![ResourcePattern::parse(child_scope).unwrap()];
            assert!(
                matches!(
                    parent.delegate(GrantId::new(index as u64 + 2), request),
                    Err(AttenuationError::ScopeEscalation)
                ),
                "{parent_scope} delegated {child_scope}"
            );
        }
    }

    #[test]
    fn child_budget_cannot_exceed_remaining() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let mut r = req(Rights::INVOKE);
        r.max_cost = Some(Money::from_dollars(99));
        assert!(
            matches!(
                parent.delegate(GrantId::new(2), r),
                Err(AttenuationError::BudgetEscalation)
            ),
            "AttenuationError::BudgetEscalation"
        );
    }

    #[test]
    fn delegate_requires_right() {
        let parent = root(Rights::INVOKE);
        assert!(
            matches!(
                parent.delegate(GrantId::new(2), req(Rights::INVOKE)),
                Err(AttenuationError::NoDelegateRight)
            ),
            "AttenuationError::NoDelegateRight"
        );
    }

    #[test]
    fn depth_limit_enforced() {
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::all(),
            limits(Some(100), None, 0),
        );
        assert!(
            matches!(
                parent.delegate(GrantId::new(2), req(Rights::INVOKE)),
                Err(AttenuationError::DepthExhausted)
            ),
            "AttenuationError::DepthExhausted"
        );
    }

    #[test]
    fn delegation_depth_never_overflows() {
        let root = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(None, None, u8::MAX),
        );
        let mut request = req(Rights::INVOKE | Rights::DELEGATE);
        request.expires_at = root.limits().expires_at;
        let mut grant = root;
        for id in 2..=256 {
            grant = grant.delegate(GrantId::new(id), request.clone()).unwrap();
        }
        assert_eq!(grant.depth(), u8::MAX);
        assert!(matches!(
            grant.delegate(GrantId::new(257), request),
            Err(AttenuationError::DepthExhausted)
        ));
    }

    #[test]
    fn pending_delegation_links_revoked_child_without_new_error() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let pending = parent
            .prepare_delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        assert_eq!(parent.child_link_count(), 0);

        parent.revoke();
        let child = pending.commit();
        assert!(child.is_revoked());
        assert!(child.cancellation().is_cancelled());
        assert_eq!(parent.child_link_count(), 1);
    }

    #[test]
    fn pending_delegation_links_child_after_parent_expiry() {
        let mut parent_limits = limits(None, None, 1);
        parent_limits.expires_at = SystemTime::now() + Duration::from_millis(50);
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            parent_limits,
        );
        let mut request = req(Rights::INVOKE);
        request.expires_at = parent.limits().expires_at;
        let pending = parent.prepare_delegate(GrantId::new(2), request).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert!(parent.is_expired());

        let child = pending.commit();
        assert_eq!(child.limits().expires_at, parent.limits().expires_at);
        assert!(matches!(
            child.check_invoke(),
            Err(GrantCheckError::Expired)
        ));
        assert_eq!(parent.child_link_count(), 1);
    }

    #[test]
    fn delegation_racing_revocation_never_returns_live_child() {
        for iteration in 0..1000 {
            let parent = root(Rights::INVOKE | Rights::DELEGATE);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let delegate_parent = parent.clone();
            let delegate_barrier = barrier.clone();
            let delegate = std::thread::spawn(move || {
                delegate_barrier.wait();
                delegate_parent.delegate(GrantId::new(2), req(Rights::INVOKE))
            });

            barrier.wait();
            parent.revoke();
            let child = delegate.join().unwrap();
            if let Ok(child) = child {
                assert!(child.is_revoked(), "live child at iteration {iteration}");
                assert!(child.cancellation().is_cancelled());
            }
        }
    }

    /// A committed child must never enable spending beyond the parent's
    /// budget, even when a concurrent invocation exhausts the parent at the
    /// same moment as the delegation. The chain check in `reserve_with` is
    /// the enforcement point; the delegation-time budget lock keeps the
    /// attenuation check consistent with the counter snapshots.
    #[test]
    fn delegated_child_cannot_overspend_exhausted_parent() {
        for iteration in 0..200 {
            let parent = root(Rights::INVOKE | Rights::DELEGATE);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let spender_parent = parent.clone();
            let spender_barrier = barrier.clone();
            // Spend the whole budget at the same moment as the delegation.
            let spender = std::thread::spawn(move || {
                spender_barrier.wait();
                match spender_parent.reserve(Money::from_dollars(5)) {
                    Ok(reservation) => {
                        reservation.settle(Money::from_dollars(5));
                        true
                    }
                    Err(_) => false,
                }
            });

            barrier.wait();
            let delegated = parent.prepare_delegate(GrantId::new(2), req(Rights::INVOKE));
            let spent = spender.join().unwrap();
            assert!(
                spent,
                "iteration {iteration}: test setup must spend the budget"
            );
            let child = match delegated {
                // Exhausted parent: a child ceiling above the remaining
                // budget must be refused outright.
                Err(AttenuationError::BudgetEscalation) => continue,
                Ok(pending) => pending.commit(),
                other => panic!("unexpected delegation outcome: {other:?}"),
            };
            // Whichever order the two took, the exhausted ancestor chain
            // must reject any spend through the child.
            assert!(
                matches!(
                    child.reserve(Money::from_dollars(1)),
                    Err(GrantCheckError::CostExhausted)
                ),
                "iteration {iteration}: child spent through an exhausted parent"
            );
        }
    }

    #[test]
    fn revoke_many_with_orders_trees_and_preserves_state_on_failure() {
        let first = Grant::issue(
            GrantId::new(10),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(None, None, 2),
        );
        let child = first
            .delegate(GrantId::new(11), req(Rights::INVOKE))
            .unwrap();
        let second = Grant::issue(
            GrantId::new(2),
            PrincipalId::new(2),
            Rights::INVOKE,
            limits(None, None, 0),
        );
        let grants = vec![first.clone(), second.clone()];

        let error = Grant::revoke_many_with(&grants, |_| {
            Err(agent9_store::StoreError::InvalidRecord("injected".into()))
        })
        .unwrap_err();
        assert!(matches!(error, agent9_store::StoreError::InvalidRecord(_)));
        for grant in [&first, &child, &second] {
            assert!(!grant.is_revoked());
            assert!(!grant.cancellation().is_cancelled());
        }

        let planned = std::sync::Mutex::new(Vec::new());
        Grant::revoke_many_with(&grants, |snapshots| {
            *planned.lock().unwrap() = snapshots.to_vec();
            Ok(())
        })
        .unwrap();
        let planned = planned.into_inner().unwrap();
        let ids: Vec<_> = planned.iter().map(|snapshot| snapshot.id).collect();
        assert_eq!(
            ids,
            vec![GrantId::new(2), GrantId::new(10), GrantId::new(11)]
        );
        assert!(planned.iter().all(|snapshot| snapshot.revoked));
        for grant in [&first, &child, &second] {
            assert!(grant.is_revoked());
            assert!(grant.cancellation().is_cancelled());
        }
    }

    #[test]
    fn opposing_tree_representatives_complete_without_deadlock() {
        for iteration in 0..500 {
            let a_root = root(Rights::INVOKE | Rights::DELEGATE);
            let a_child = a_root
                .delegate(GrantId::new(2), req(Rights::INVOKE))
                .unwrap();
            let b_root = Grant::issue(
                GrantId::new(10),
                PrincipalId::new(2),
                Rights::INVOKE | Rights::DELEGATE,
                limits(None, None, 2),
            );
            let b_child = b_root
                .delegate(GrantId::new(11), req(Rights::INVOKE))
                .unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let (result_tx, result_rx) = std::sync::mpsc::channel();
            let first = {
                let grants = vec![a_root.clone(), b_child.clone()];
                let barrier = barrier.clone();
                let result_tx = result_tx.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let result = Grant::revoke_many_with(&grants, |_| Ok(()));
                    result_tx.send(result).unwrap();
                })
            };
            let second = {
                let grants = vec![b_root.clone(), a_child.clone()];
                let barrier = barrier.clone();
                let result_tx = result_tx.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let result = Grant::revoke_many_with(&grants, |_| Ok(()));
                    result_tx.send(result).unwrap();
                })
            };
            barrier.wait();
            for _ in 0..2 {
                result_rx
                    .recv_timeout(Duration::from_millis(100))
                    .unwrap_or_else(|_| {
                        panic!("opposing tree representatives deadlocked at iteration {iteration}")
                    })
                    .unwrap();
            }
            first.join().unwrap();
            second.join().unwrap();
        }
    }

    #[test]
    fn revocation_blocks_invoke_and_cancels() {
        let g = root(Rights::INVOKE);
        assert!(g.check_invoke().is_ok());
        g.revoke();
        assert!(g.is_revoked());
        assert!(
            matches!(g.check_invoke(), Err(GrantCheckError::Revoked)),
            "GrantCheckError::Revoked"
        );
        assert!(g.cancellation().is_cancelled());
    }

    #[test]
    fn revocation_cascades_to_descendants() {
        let parent = root(Rights::all());
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE | Rights::DELEGATE))
            .unwrap();
        let grandchild = child
            .delegate(
                GrantId::new(3),
                DelegationRequest {
                    principal: PrincipalId::new(3),
                    rights: Rights::INVOKE,
                    expires_at: in_seconds(30),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!grandchild.is_revoked());
        parent.revoke();
        assert!(child.is_revoked());
        assert!(grandchild.is_revoked());
        assert!(grandchild.cancellation().is_cancelled());
    }

    #[test]
    fn revocation_uses_grant_identity_not_caller_supplied_ids() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(1), req(Rights::INVOKE))
            .unwrap();
        parent.revoke();
        assert!(child.is_revoked());
        assert!(child.cancellation().is_cancelled());
    }

    #[test]
    fn revocation_tree_returns_self_and_live_descendants() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let mut child_request = req(Rights::INVOKE | Rights::DELEGATE);
        child_request.expires_at = parent.limits().expires_at;
        let child = parent.delegate(GrantId::new(1), child_request).unwrap();
        let mut grandchild_request = req(Rights::INVOKE);
        grandchild_request.expires_at = child.limits().expires_at;
        let grandchild = child.delegate(GrantId::new(2), grandchild_request).unwrap();
        assert_eq!(
            parent.revocation_tree(),
            vec![GrantId::new(1), GrantId::new(1), GrantId::new(2)]
        );

        child.revoke();
        assert!(grandchild.is_revoked());
        assert_eq!(parent.revocation_tree(), vec![GrantId::new(1)]);
    }

    #[test]
    fn revocation_visitation_retains_state_ownership() {
        let grant = root(Rights::INVOKE);
        let weak = Arc::downgrade(&grant.state);
        let mut visited = VisitedGrants::default();
        assert!(visited.insert(&grant.state));
        assert!(!visited.insert(&grant.state));

        drop(grant);
        assert!(weak.upgrade().is_some());
        drop(visited);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn argument_schema_must_narrow_not_expand() {
        let parent_schema: Schema = serde_json::from_value(serde_json::json!({
            "type": "object",
            "properties": {
                "environment": {"type": "string", "enum": ["staging", "production"]}
            }
        }))
        .unwrap();
        let narrowing: Schema = serde_json::from_value(serde_json::json!({
            "type": "object",
            "properties": {
                "environment": {"type": "string", "const": "staging"}
            }
        }))
        .unwrap();
        let expanding: Schema = serde_json::from_value(serde_json::json!({
            "type": "object",
            "properties": {
                "environment": {"type": "string", "enum": ["staging", "production", "dev"]}
            }
        }))
        .unwrap();

        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            GrantLimits {
                argument_schema: Some(parent_schema),
                ..limits(Some(10), None, 3)
            },
        );
        let mut ok = req(Rights::INVOKE);
        ok.argument_schema = Some(narrowing);
        assert!(parent.delegate(GrantId::new(2), ok).is_ok());

        let mut bad = req(Rights::INVOKE);
        bad.argument_schema = Some(expanding);
        assert!(
            matches!(
                parent.delegate(GrantId::new(3), bad),
                Err(AttenuationError::ArgumentSchemaEscalation)
            ),
            "AttenuationError::ArgumentSchemaEscalation"
        );

        let mut dropped = req(Rights::INVOKE);
        dropped.argument_schema = None;
        assert!(
            matches!(
                parent.delegate(GrantId::new(4), dropped),
                Err(AttenuationError::ArgumentSchemaEscalation)
            ),
            "AttenuationError::ArgumentSchemaEscalation"
        );
    }

    #[test]
    fn reservation_commit_before_revocation_preserves_counters_and_revocation() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        let (planned_tx, planned_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let reservation_child = child.clone();
        let reservation = std::thread::spawn(move || {
            reservation_child.reserve_with(Money::from_dollars(1), move |_| {
                planned_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
        });
        planned_rx.recv().unwrap();

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let revoked_snapshots = Arc::new(Mutex::new(Vec::new()));
        let revoked_by_commit = revoked_snapshots.clone();
        let revoked_parent = parent.clone();
        let revocation = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            revoked_parent.revoke_with(|snapshots| {
                *revoked_by_commit.lock().unwrap() = snapshots.to_vec();
                Ok(())
            })
        });
        started_rx.recv().unwrap();
        release_tx.send(()).unwrap();
        reservation.join().unwrap().unwrap();
        revocation.join().unwrap().unwrap();

        for grant in [&parent, &child] {
            assert!(grant.is_revoked());
            assert_eq!(grant.calls_used(), 1);
            assert_eq!(grant.cost_spent(), Money::from_dollars(1));
        }
        let snapshots = revoked_snapshots.lock().unwrap();
        assert_eq!(snapshots.len(), 2);
        for snapshot in snapshots.iter() {
            assert!(snapshot.revoked);
            assert_eq!(snapshot.calls_used, 1);
            assert_eq!(snapshot.cost_spent, Money::from_dollars(1));
        }
    }

    #[test]
    fn settlement_commit_after_revocation_preserves_counters_and_revocation() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        let reservation = child.reserve(Money::from_dollars(1)).unwrap();
        let (planned_tx, planned_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let revoked_parent = parent.clone();
        let revocation = std::thread::spawn(move || {
            revoked_parent.revoke_with(move |_| {
                planned_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
        });
        planned_rx.recv().unwrap();

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let settled_snapshots = Arc::new(Mutex::new(Vec::new()));
        let settled_by_commit = settled_snapshots.clone();
        let settlement = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            reservation.settle_with(Money { micros: 250_000 }, move |snapshots| {
                *settled_by_commit.lock().unwrap() = snapshots.to_vec();
                Ok(())
            })
        });
        started_rx.recv().unwrap();
        release_tx.send(()).unwrap();
        revocation.join().unwrap().unwrap();
        settlement.join().unwrap().unwrap();

        for grant in [&parent, &child] {
            assert!(grant.is_revoked());
            assert_eq!(grant.calls_used(), 1);
            assert_eq!(grant.cost_spent(), Money { micros: 250_000 });
        }
        let snapshots = settled_snapshots.lock().unwrap();
        assert_eq!(snapshots.len(), 2);
        for snapshot in snapshots.iter() {
            assert!(snapshot.revoked);
            assert_eq!(snapshot.calls_used, 1);
            assert_eq!(snapshot.cost_spent, Money { micros: 250_000 });
        }
    }

    #[test]
    fn failed_reservation_commit_leaves_chain_untouched() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();

        let Err(error) = child.reserve_with(Money::from_dollars(1), |_| {
            Err(agent9_store::StoreError::InvalidRecord("injected".into()))
        }) else {
            panic!("failed persistence must reject the reservation");
        };

        assert!(matches!(
            error,
            GrantTransactionError::Store(agent9_store::StoreError::InvalidRecord(_))
        ));
        for grant in [parent, child] {
            assert_eq!(grant.calls_used(), 0);
            assert_eq!(grant.cost_spent(), Money::ZERO);
        }
    }

    #[test]
    fn failed_settlement_commit_preserves_estimates() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        let reservation = child.reserve(Money::from_dollars(1)).unwrap();

        let error = reservation
            .settle_with(Money { micros: 250_000 }, |_| {
                Err(agent9_store::StoreError::InvalidRecord("injected".into()))
            })
            .unwrap_err();

        assert!(matches!(
            error,
            GrantTransactionError::Store(agent9_store::StoreError::InvalidRecord(_))
        ));
        for grant in [parent, child] {
            assert_eq!(grant.calls_used(), 1);
            assert_eq!(grant.cost_spent(), Money::from_dollars(1));
        }
    }

    #[test]
    fn failed_release_commit_preserves_estimates() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        let reservation = child.reserve(Money::from_dollars(1)).unwrap();

        let error = reservation
            .release_with(|_| Err(agent9_store::StoreError::InvalidRecord("injected".into())))
            .unwrap_err();

        assert!(matches!(
            error,
            GrantTransactionError::Store(agent9_store::StoreError::InvalidRecord(_))
        ));
        for grant in [parent, child] {
            assert_eq!(grant.calls_used(), 1);
            assert_eq!(grant.cost_spent(), Money::from_dollars(1));
        }
    }

    #[test]
    fn successful_transactions_persist_exact_ancestor_snapshots() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        let mut reserved = None;
        let reservation = child
            .reserve_with(Money::from_dollars(1), |snapshots| {
                reserved = Some(snapshots.to_vec());
                Ok(())
            })
            .unwrap();
        let reserved = reserved.expect("reservation snapshots were committed");
        assert_eq!(
            reserved
                .iter()
                .map(|snapshot| snapshot.id)
                .collect::<Vec<_>>(),
            vec![parent.id(), child.id()]
        );
        for snapshot in &reserved {
            assert_eq!(snapshot.calls_used, 1);
            assert_eq!(snapshot.cost_spent, Money::from_dollars(1));
        }

        let mut settled = None;
        reservation
            .settle_with(Money { micros: 250_000 }, |snapshots| {
                settled = Some(snapshots.to_vec());
                Ok(())
            })
            .unwrap();
        for snapshot in settled.expect("settlement snapshots were committed") {
            assert_eq!(snapshot.calls_used, 1);
            assert_eq!(snapshot.cost_spent, Money { micros: 250_000 });
        }
        for grant in [&parent, &child] {
            assert_eq!(grant.calls_used(), 1);
            assert_eq!(grant.cost_spent(), Money { micros: 250_000 });
        }

        let reservation = child.reserve(Money::from_dollars(1)).unwrap();
        let mut released = None;
        reservation
            .release_with(|snapshots| {
                released = Some(snapshots.to_vec());
                Ok(())
            })
            .unwrap();
        for snapshot in released.expect("release snapshots were committed") {
            assert_eq!(snapshot.calls_used, 2);
            assert_eq!(snapshot.cost_spent, Money { micros: 250_000 });
        }
        for grant in [parent, child] {
            assert_eq!(grant.calls_used(), 2);
            assert_eq!(grant.cost_spent(), Money { micros: 250_000 });
        }
    }

    #[test]
    fn reservation_enforces_cost_budget() {
        let g = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(10), Some(Money::from_dollars(1)), 0),
        );
        let r1 = g.reserve(Money::from_dollars(1)).unwrap();
        assert!(
            matches!(
                g.reserve(Money::from_dollars(1)),
                Err(GrantCheckError::CostExhausted)
            ),
            "GrantCheckError::CostExhausted"
        );
        r1.settle(Money::from_dollars(1));
        assert_eq!(g.cost_spent(), Money::from_dollars(1));
    }

    #[test]
    fn reservation_rejects_representational_overflow() {
        let grant = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(None, None, 0),
        );
        let first = grant.reserve(Money { micros: u64::MAX }).unwrap();
        assert!(matches!(
            grant.reserve(Money { micros: 1 }),
            Err(GrantCheckError::CostExhausted)
        ));
        first.settle(Money { micros: 1 });
        assert_eq!(grant.cost_spent().micros, 1);
    }

    #[test]
    fn settle_refunds_unused_estimate() {
        let g = root(Rights::INVOKE);
        let r = g.reserve(Money::from_dollars(1)).unwrap();
        assert_eq!(g.cost_spent(), Money::from_dollars(1));
        r.settle(Money::from_dollars(0));
        assert_eq!(g.cost_spent(), Money::ZERO);
    }

    #[test]
    fn release_refunds_on_failure() {
        let g = root(Rights::INVOKE);
        let r = g.reserve(Money::from_dollars(1)).unwrap();
        r.release();
        assert_eq!(g.cost_spent(), Money::ZERO);
        assert_eq!(g.calls_used(), 1); // the attempt still counts
    }

    #[test]
    fn concurrent_reserve_cannot_overspend() {
        let g = Arc::new(Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(100), Some(Money::from_dollars(5)), 0),
        ));
        let results = Arc::new(Mutex::new(Vec::new()));
        let handles: Vec<_> = (0..10)
            .map(|_| {
                let g = g.clone();
                let results = results.clone();
                std::thread::spawn(move || {
                    let ok = g.reserve(Money::from_dollars(1)).is_ok();
                    results.lock().unwrap().push(ok);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let ok = results.lock().unwrap().iter().filter(|ok| **ok).count();
        assert_eq!(ok, 5, "exactly 5 of 10 concurrent $1 reservations succeed");
    }

    #[test]
    fn over_settlement_exhausts_finite_budget() {
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(Some(10), Some(Money::from_dollars(1)), 3),
        );
        let mut request = req(Rights::INVOKE);
        request.max_cost = Some(Money::from_dollars(1));
        let child = parent.delegate(GrantId::new(2), request).unwrap();

        let reservation = child.reserve(Money::from_dollars(1)).unwrap();
        reservation.settle(Money::from_dollars(2));
        assert_eq!(parent.cost_spent(), Money::from_dollars(2));
        assert_eq!(parent.remaining_cost(), Some(Money::ZERO));
        assert_eq!(child.remaining_cost(), Some(Money::ZERO));
        assert!(matches!(
            child.reserve(Money::from_dollars(1)),
            Err(GrantCheckError::CostExhausted)
        ));
    }

    #[test]
    fn zero_estimate_cannot_continue_after_budget_exhaustion() {
        let grant = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(10), Some(Money::from_dollars(1)), 0),
        );
        let reservation = grant.reserve(Money::ZERO).unwrap();
        reservation.settle(Money::from_dollars(1));
        assert_eq!(grant.remaining_cost(), Some(Money::ZERO));
        assert!(matches!(
            grant.reserve(Money::ZERO),
            Err(GrantCheckError::CostExhausted)
        ));
    }

    #[test]
    fn cost_accounting_saturates_instead_of_wrapping() {
        let grant = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(10), None, 0),
        );
        let reservation = grant
            .reserve(Money {
                micros: u64::MAX - 1,
            })
            .unwrap();
        reservation.settle(Money {
            micros: u64::MAX - 1,
        });
        let reservation = grant.reserve(Money { micros: 1 }).unwrap();
        reservation.settle(Money { micros: u64::MAX });
        assert_eq!(grant.cost_spent().micros, u64::MAX);
    }

    #[test]
    fn release_after_saturation_cannot_reopen_budget() {
        let grant = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE,
            limits(Some(10), Some(Money { micros: u64::MAX }), 0),
        );
        let first = grant.reserve(Money { micros: 1 }).unwrap();
        let second = grant.reserve(Money { micros: 1 }).unwrap();
        first.settle(Money { micros: u64::MAX });
        second.release();

        assert_eq!(grant.cost_spent().micros, u64::MAX);
        assert_eq!(grant.remaining_cost(), Some(Money::ZERO));
        assert!(matches!(
            grant.reserve(Money { micros: 1 }),
            Err(GrantCheckError::CostExhausted)
        ));
    }

    #[test]
    fn child_reservation_settles_at_every_ancestor() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let mut request = req(Rights::INVOKE);
        request.max_cost = Some(Money::from_dollars(2));
        let child = parent.delegate(GrantId::new(2), request).unwrap();

        let reservation = child.reserve(Money::from_dollars(1)).unwrap();
        assert_eq!(parent.cost_spent(), Money::from_dollars(1));
        assert_eq!(child.cost_spent(), Money::from_dollars(1));
        reservation.settle(Money { micros: 500_000 });
        assert_eq!(parent.cost_spent(), Money { micros: 500_000 });
        assert_eq!(child.cost_spent(), Money { micros: 500_000 });
    }

    #[test]
    fn concurrent_siblings_cannot_overspend_parent() {
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(Some(100), Some(Money::from_dollars(3)), 3),
        );
        let mut first_request = req(Rights::INVOKE);
        first_request.max_cost = Some(Money::from_dollars(3));
        let first = parent.delegate(GrantId::new(2), first_request).unwrap();
        let mut second_request = req(Rights::INVOKE);
        second_request.max_cost = Some(Money::from_dollars(3));
        let second = parent.delegate(GrantId::new(3), second_request).unwrap();

        let reservations = Arc::new(Mutex::new(Vec::new()));
        let handles: Vec<_> = (0..10)
            .map(|index| {
                let child = if index % 2 == 0 {
                    first.clone()
                } else {
                    second.clone()
                };
                let reservations = reservations.clone();
                std::thread::spawn(move || {
                    if let Ok(reservation) = child.reserve(Money::from_dollars(1)) {
                        reservations.lock().unwrap().push(reservation);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(reservations.lock().unwrap().len(), 3);
        assert_eq!(parent.cost_spent(), Money::from_dollars(3));
    }

    #[test]
    fn omitted_limits_inherit_parent_remaining_budget_and_scopes() {
        let parent = root(Rights::INVOKE | Rights::DELEGATE);
        let reservation = parent.reserve(Money::from_dollars(2)).unwrap();
        reservation.settle(Money::from_dollars(2));

        let child = parent
            .delegate(GrantId::new(2), req(Rights::INVOKE))
            .unwrap();
        assert_eq!(child.limits().max_calls, Some(9));
        assert_eq!(child.limits().max_cost, Some(Money::from_dollars(3)));
        assert_eq!(child.limits().scopes, parent.limits().scopes);
    }

    #[test]
    fn unlimited_parent_allows_limited_child() {
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            limits(None, None, 3),
        );
        let mut request = req(Rights::INVOKE);
        request.max_calls = Some(2);
        request.max_cost = Some(Money::from_dollars(1));
        let child = parent.delegate(GrantId::new(2), request).unwrap();
        assert_eq!(child.limits().max_calls, Some(2));
        assert_eq!(child.limits().max_cost, Some(Money::from_dollars(1)));
    }

    #[test]
    fn property_constraint_cannot_be_dropped() {
        let parent_schema: Schema = serde_json::from_value(serde_json::json!({
            "type": "object",
            "properties": {
                "environment": {"type": "string", "enum": ["staging", "production"]}
            },
            "required": ["environment"]
        }))
        .unwrap();
        let dropped: Schema = serde_json::from_value(serde_json::json!({
            "type": "object",
            "properties": {"environment": {"type": "string"}}
        }))
        .unwrap();
        let parent = Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            GrantLimits {
                argument_schema: Some(parent_schema),
                ..limits(Some(10), None, 3)
            },
        );
        let mut request = req(Rights::INVOKE);
        request.argument_schema = Some(dropped);
        assert!(matches!(
            parent.delegate(GrantId::new(2), request),
            Err(AttenuationError::ArgumentSchemaEscalation)
        ));
    }

    fn schema_parent(schema: Schema) -> Arc<Grant> {
        Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            Rights::INVOKE | Rights::DELEGATE,
            GrantLimits {
                argument_schema: Some(schema),
                ..limits(Some(10), None, 3)
            },
        )
    }

    #[test]
    fn schema_escalation_witnesses_are_rejected() {
        let cases = [
            (
                "Draft-07 $ref overrides retained constraints",
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "type": "object",
                    "properties": {"environment": {"const": "staging"}},
                    "required": ["environment"]
                }),
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "$ref": "#/definitions/anything",
                    "definitions": {"anything": true},
                    "type": "object",
                    "properties": {"environment": {"const": "staging"}},
                    "required": ["environment"]
                }),
                serde_json::json!({"environment": "production"}),
            ),
            (
                "patternProperties bypass additionalProperties",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": false
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": false,
                    "patternProperties": {".*": true}
                }),
                serde_json::json!({"privileged": true}),
            ),
            (
                "prefixItems bypass items",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "items": false
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "items": false,
                    "prefixItems": [true]
                }),
                serde_json::json!(["safe"]),
            ),
            (
                "properties bypass unevaluatedProperties",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "unevaluatedProperties": false
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {"privileged": true},
                    "unevaluatedProperties": false
                }),
                serde_json::json!({"privileged": true}),
            ),
            (
                "items bypass unevaluatedItems",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "prefixItems": [{"const": "safe"}],
                    "unevaluatedItems": false
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "prefixItems": [{"const": "safe"}],
                    "items": true,
                    "unevaluatedItems": false
                }),
                serde_json::json!(["safe", "privileged"]),
            ),
            (
                "minContains bypasses contains",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "contains": {"const": "staging"}
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "contains": {"const": "staging"},
                    "minContains": 0
                }),
                serde_json::json!(["production"]),
            ),
            (
                "contentEncoding changes contentMediaType validation",
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "contentMediaType": "application/json"
                }),
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "contentMediaType": "application/json",
                    "contentEncoding": "base64"
                }),
                serde_json::json!("bnVsbA=="),
            ),
            (
                "nested property minContains bypasses contains",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "environments": {
                            "type": "array",
                            "contains": {"const": "staging"}
                        }
                    }
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "environments": {
                            "type": "array",
                            "contains": {"const": "staging"},
                            "minContains": 0
                        }
                    }
                }),
                serde_json::json!({"environments": ["production"]}),
            ),
            (
                "nested items minContains bypasses contains",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "items": {
                        "type": "array",
                        "contains": {"const": "staging"}
                    }
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "array",
                    "items": {
                        "type": "array",
                        "contains": {"const": "staging"},
                        "minContains": 0
                    }
                }),
                serde_json::json!([["production"]]),
            ),
            (
                "nested property contentEncoding changes contentMediaType validation",
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "type": "object",
                    "properties": {
                        "payload": {"contentMediaType": "application/json"}
                    }
                }),
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "type": "object",
                    "properties": {
                        "payload": {
                            "contentMediaType": "application/json",
                            "contentEncoding": "base64"
                        }
                    }
                }),
                serde_json::json!({"payload": "bnVsbA=="}),
            ),
            (
                "composed contentEncoding changes contentMediaType validation",
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "allOf": [{"contentMediaType": "application/json"}]
                }),
                serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "allOf": [{
                        "contentMediaType": "application/json",
                        "contentEncoding": "base64"
                    }]
                }),
                serde_json::json!("bnVsbA=="),
            ),
            (
                "dynamic scope overrides retained tree",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$id": "https://example.com/tree",
                    "$ref": "list",
                    "$defs": {
                        "list": {
                            "$id": "list",
                            "$dynamicRef": "#T",
                            "$defs": {
                                "default": {"$dynamicAnchor": "T", "type": "object"}
                            }
                        }
                    }
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$id": "https://example.com/tree",
                    "$dynamicAnchor": "T",
                    "$ref": "list",
                    "$defs": {
                        "list": {
                            "$id": "list",
                            "$dynamicRef": "#T",
                            "$defs": {
                                "default": {"$dynamicAnchor": "T", "type": "object"}
                            }
                        }
                    },
                    "type": "number"
                }),
                serde_json::json!(42),
            ),
        ];

        let mut unexpected_delegation_results = Vec::new();
        for (index, (name, parent, child, witness)) in cases.into_iter().enumerate() {
            let parent_validator = jsonschema::validator_for(&parent).unwrap();
            let child_validator = jsonschema::validator_for(&child).unwrap();
            assert!(
                !parent_validator.is_valid(&witness),
                "parent unexpectedly accepted witness for {name}"
            );
            assert!(
                child_validator.is_valid(&witness),
                "child unexpectedly rejected witness for {name}: {:?}",
                child_validator.iter_errors(&witness).collect::<Vec<_>>()
            );

            let parent = schema_parent(serde_json::from_value(parent).unwrap());
            let mut request = req(Rights::INVOKE);
            request.argument_schema = Some(serde_json::from_value(child).unwrap());
            let result = parent.delegate(GrantId::new(index as u64 + 2), request);
            if !matches!(result, Err(AttenuationError::ArgumentSchemaEscalation)) {
                unexpected_delegation_results.push(format!("{name}: {result:?}"));
            }
        }
        assert!(
            unexpected_delegation_results.is_empty(),
            "unexpected delegation results: {unexpected_delegation_results:#?}"
        );
    }

    #[test]
    fn interacting_keywords_allow_safe_narrowing_when_retained() {
        let cases = [
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "environment": {"type": "string", "enum": ["staging", "production"]},
                    "environments": {
                        "type": "array",
                        "contains": {"const": "staging"},
                        "minContains": 1
                    }
                }
            }),
            serde_json::json!({
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object",
                "properties": {
                    "environment": {"type": "string", "enum": ["staging", "production"]},
                    "payload": {
                        "contentMediaType": "application/json",
                        "contentEncoding": "base64"
                    }
                }
            }),
        ];

        for (index, parent_schema) in cases.into_iter().enumerate() {
            let mut child_schema = parent_schema.clone();
            child_schema["properties"]["environment"] = serde_json::json!({
                "type": "string",
                "const": "staging"
            });
            let parent = schema_parent(serde_json::from_value(parent_schema).unwrap());
            let mut request = req(Rights::INVOKE);
            request.argument_schema = Some(serde_json::from_value(child_schema).unwrap());
            assert!(
                parent
                    .delegate(GrantId::new(index as u64 + 2), request)
                    .is_ok(),
                "safe narrowing retained interacting keywords"
            );
        }
    }

    #[test]
    fn duplicate_reference_targets_are_rejected() {
        let cases = [
            (
                "duplicate anchor",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$defs": {
                        "strict": {"$anchor": "A", "type": "string"}
                    },
                    "$ref": "#A"
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$defs": {
                        "strict": {"$anchor": "A", "type": "string"}
                    },
                    "$ref": "#A",
                    "properties": {
                        "shadow": {"$anchor": "A", "type": "number"}
                    }
                }),
            ),
            (
                "duplicate ID",
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$defs": {
                        "strict": {"$id": "https://example.com/strict", "type": "string"}
                    },
                    "$ref": "https://example.com/strict"
                }),
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$defs": {
                        "strict": {"$id": "https://example.com/strict", "type": "string"}
                    },
                    "$ref": "https://example.com/strict",
                    "properties": {
                        "shadow": {"$id": "https://example.com/strict", "type": "number"}
                    }
                }),
            ),
        ];

        let mut unexpected_delegation_results = Vec::new();
        for (index, (name, parent, child)) in cases.into_iter().enumerate() {
            let witness = serde_json::json!(42);
            let parent_validator = jsonschema::validator_for(&parent).unwrap();
            let child_validator = jsonschema::validator_for(&child).unwrap();
            assert!(
                !parent_validator.is_valid(&witness),
                "parent unexpectedly accepted witness for {name}"
            );
            assert!(
                child_validator.is_valid(&witness),
                "child unexpectedly rejected witness for {name}: {:?}",
                child_validator.iter_errors(&witness).collect::<Vec<_>>()
            );

            let parent = schema_parent(serde_json::from_value(parent).unwrap());
            let mut request = req(Rights::INVOKE);
            request.argument_schema = Some(serde_json::from_value(child).unwrap());
            let result = parent.delegate(GrantId::new(index as u64 + 2), request);
            if !matches!(result, Err(AttenuationError::ArgumentSchemaEscalation)) {
                unexpected_delegation_results.push(format!("{name}: {result:?}"));
            }
        }
        assert!(
            unexpected_delegation_results.is_empty(),
            "unexpected delegation results: {unexpected_delegation_results:#?}"
        );
    }

    #[test]
    fn schema_keyword_lookalikes_do_not_block_safe_narrowing() {
        let cases = [
            (
                "property name",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "unevaluatedProperties": {
                            "type": "string",
                            "enum": ["staging", "production"]
                        }
                    }
                }),
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "unevaluatedProperties": {
                            "type": "string",
                            "const": "staging"
                        }
                    }
                }),
            ),
            (
                "definition name",
                serde_json::json!({
                    "$defs": {"unevaluatedItems": {"type": "string"}},
                    "type": "object",
                    "properties": {
                        "environment": {"type": "string", "enum": ["staging", "production"]}
                    }
                }),
                serde_json::json!({
                    "$defs": {"unevaluatedItems": {"type": "string"}},
                    "type": "object",
                    "properties": {
                        "environment": {"type": "string", "const": "staging"}
                    }
                }),
            ),
            (
                "const instance data",
                serde_json::json!({"const": {"$dynamicRef": "staging"}}),
                serde_json::json!({"enum": [{"$dynamicRef": "staging"}]}),
            ),
            (
                "enum instance data",
                serde_json::json!({
                    "enum": [
                        {"$recursiveRef": "staging"},
                        {"$recursiveRef": "production"}
                    ]
                }),
                serde_json::json!({"const": {"$recursiveRef": "staging"}}),
            ),
        ];

        let mut rejections = Vec::new();
        for (index, (name, parent, child)) in cases.into_iter().enumerate() {
            let parent = schema_parent(serde_json::from_value(parent).unwrap());
            let mut request = req(Rights::INVOKE);
            request.argument_schema = Some(serde_json::from_value(child).unwrap());
            if let Err(error) = parent.delegate(GrantId::new(index as u64 + 2), request) {
                rejections.push(format!("{name}: {error:?}"));
            }
        }
        assert!(
            rejections.is_empty(),
            "safe narrowing rejected: {rejections:#?}"
        );
    }

    #[test]
    fn false_schema_narrows_parent_with_unevaluated_keywords() {
        let parent = schema_parent(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "properties": {"environment": {"const": "staging"}},
                "unevaluatedProperties": false
            }))
            .unwrap(),
        );
        let mut request = req(Rights::INVOKE);
        request.argument_schema =
            Some(serde_json::from_value(serde_json::Value::Bool(false)).unwrap());
        assert!(parent.delegate(GrantId::new(2), request).is_ok());
    }

    #[test]
    fn empty_required_does_not_hide_other_constraints() {
        let parent = schema_parent(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "required": [],
                "minProperties": 1
            }))
            .unwrap(),
        );
        let mut request = req(Rights::INVOKE);
        request.argument_schema =
            Some(serde_json::from_value(serde_json::json!({"type": "object"})).unwrap());
        assert!(matches!(
            parent.delegate(GrantId::new(2), request),
            Err(AttenuationError::ArgumentSchemaEscalation)
        ));
    }

    #[test]
    fn empty_properties_does_not_hide_additional_property_constraints() {
        let parent = schema_parent(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }))
            .unwrap(),
        );
        let mut request = req(Rights::INVOKE);
        request.argument_schema =
            Some(serde_json::from_value(serde_json::json!({"type": "object"})).unwrap());
        assert!(matches!(
            parent.delegate(GrantId::new(2), request),
            Err(AttenuationError::ArgumentSchemaEscalation)
        ));
    }

    #[test]
    fn schema_valued_additional_properties_cannot_be_dropped_or_widened() {
        let parent_schema: Schema = serde_json::from_value(serde_json::json!({
            "type": "object",
            "additionalProperties": {"type": "string"}
        }))
        .unwrap();
        let parent = schema_parent(parent_schema.clone());
        let invalid_children = [
            serde_json::json!({"type": "object"}),
            serde_json::json!({"type": "object", "additionalProperties": true}),
            serde_json::json!({
                "type": "object",
                "additionalProperties": {"type": ["string", "number"]}
            }),
            serde_json::json!({
                "type": "object",
                "properties": {"count": {"type": "number"}},
                "additionalProperties": {"type": "string"}
            }),
        ];
        for (index, child) in invalid_children.into_iter().enumerate() {
            let mut request = req(Rights::INVOKE);
            request.argument_schema = Some(serde_json::from_value(child).unwrap());
            assert!(matches!(
                parent.delegate(GrantId::new(index as u64 + 2), request),
                Err(AttenuationError::ArgumentSchemaEscalation)
            ));
        }

        let mut exact = req(Rights::INVOKE);
        exact.argument_schema = Some(parent_schema);
        assert!(parent.delegate(GrantId::new(20), exact).is_ok());
        let mut no_additional = req(Rights::INVOKE);
        no_additional.argument_schema = Some(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "additionalProperties": false
            }))
            .unwrap(),
        );
        assert!(parent.delegate(GrantId::new(21), no_additional).is_ok());
    }

    #[test]
    fn false_parent_schema_cannot_become_true() {
        let parent = schema_parent(serde_json::from_value(serde_json::Value::Bool(false)).unwrap());
        let mut request = req(Rights::INVOKE);
        request.argument_schema =
            Some(serde_json::from_value(serde_json::Value::Bool(true)).unwrap());
        assert!(matches!(
            parent.delegate(GrantId::new(2), request),
            Err(AttenuationError::ArgumentSchemaEscalation)
        ));

        let parent = schema_parent(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "properties": {"payload": false}
            }))
            .unwrap(),
        );
        let mut request = req(Rights::INVOKE);
        request.argument_schema = Some(
            serde_json::from_value(serde_json::json!({
                "type": "object",
                "properties": {"payload": true}
            }))
            .unwrap(),
        );
        assert!(matches!(
            parent.delegate(GrantId::new(2), request),
            Err(AttenuationError::ArgumentSchemaEscalation)
        ));
    }

    #[test]
    fn schema_dialect_and_identity_cannot_change() {
        let parent_schema: Schema = serde_json::from_value(serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.com/request",
            "type": "array",
            "prefixItems": [{"type": "string"}]
        }))
        .unwrap();
        let parent = schema_parent(parent_schema.clone());
        let changed_dialect = serde_json::json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "$id": "https://example.com/request",
            "type": "array",
            "prefixItems": [{"type": "string"}]
        });
        let changed_identity = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.com/other",
            "type": "array",
            "prefixItems": [{"type": "string"}]
        });
        for (index, child) in [changed_dialect, changed_identity].into_iter().enumerate() {
            let mut request = req(Rights::INVOKE);
            request.argument_schema = Some(serde_json::from_value(child).unwrap());
            assert!(matches!(
                parent.delegate(GrantId::new(index as u64 + 2), request),
                Err(AttenuationError::ArgumentSchemaEscalation)
            ));
        }

        let mut exact = req(Rights::INVOKE);
        exact.argument_schema = Some(parent_schema);
        assert!(parent.delegate(GrantId::new(10), exact).is_ok());
    }
}
