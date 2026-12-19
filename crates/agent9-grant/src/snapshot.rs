use super::{Grant, GrantState};
use agent9_types::{GrantId, GrantLimits, Money, PrincipalId, Rights};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantSnapshot {
    pub id: GrantId,
    pub parent: Option<GrantId>,
    pub principal: PrincipalId,
    pub rights: Rights,
    pub limits: GrantLimits,
    pub depth: u8,
    pub revoked: bool,
    pub calls_used: u64,
    pub cost_spent: Money,
    pub cost_overflowed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GrantRestoreError {
    #[error("duplicate grant ID: {0}")]
    DuplicateId(GrantId),
    #[error("grant {grant} references missing parent {parent}")]
    MissingParent { grant: GrantId, parent: GrantId },
    #[error("grant {grant} has depth {actual}, expected {expected}")]
    InvalidDepth {
        grant: GrantId,
        expected: u16,
        actual: u16,
    },
}

impl Grant {
    pub fn snapshot(&self) -> GrantSnapshot {
        GrantSnapshot {
            id: self.id,
            parent: self.parent(),
            principal: self.principal,
            rights: self.rights,
            limits: self.limits.clone(),
            depth: self.depth,
            revoked: self.state.revoked.load(Ordering::Acquire),
            calls_used: self.state.calls_used.load(Ordering::Acquire),
            cost_spent: Money {
                micros: self.state.cost_spent_micros.load(Ordering::Acquire),
            },
            cost_overflowed: self.state.cost_overflowed.load(Ordering::Acquire),
        }
    }

    pub fn snapshot_chain(&self) -> Vec<GrantSnapshot> {
        let mut snapshots = vec![self.snapshot()];
        let mut current = self;
        while let Some(parent) = &current.parent {
            snapshots.push(parent.snapshot());
            current = parent;
        }
        snapshots
    }

    /// Restore ancestry in increasing depth order. Revoked parents propagate
    /// revocation and cancellation to every restored descendant, including a
    /// descendant whose own snapshot was committed before the revocation.
    pub fn restore_snapshots(
        mut snapshots: Vec<GrantSnapshot>,
    ) -> Result<HashMap<GrantId, Arc<Grant>>, GrantRestoreError> {
        let mut ids = HashMap::with_capacity(snapshots.len());
        for snapshot in &snapshots {
            if ids.insert(snapshot.id, ()).is_some() {
                return Err(GrantRestoreError::DuplicateId(snapshot.id));
            }
        }
        snapshots.sort_by_key(|snapshot| snapshot.depth);
        let mut grants: HashMap<GrantId, Arc<Grant>> = HashMap::with_capacity(snapshots.len());
        for snapshot in snapshots {
            let parent = match snapshot.parent {
                Some(parent_id) => {
                    let parent = grants.get(&parent_id).cloned().ok_or(
                        GrantRestoreError::MissingParent {
                            grant: snapshot.id,
                            parent: parent_id,
                        },
                    )?;
                    Some(parent)
                }
                None => None,
            };
            let expected = match &parent {
                Some(parent) => u16::from(parent.depth) + 1,
                None => 0,
            };
            if u16::from(snapshot.depth) != expected {
                return Err(GrantRestoreError::InvalidDepth {
                    grant: snapshot.id,
                    expected,
                    actual: u16::from(snapshot.depth),
                });
            }
            let revoked =
                snapshot.revoked || parent.as_ref().is_some_and(|parent| parent.is_revoked());
            let state = Arc::new(GrantState {
                revoked: AtomicBool::new(revoked),
                calls_used: AtomicU64::new(snapshot.calls_used),
                cost_spent_micros: AtomicU64::new(snapshot.cost_spent.micros),
                cost_overflowed: AtomicBool::new(snapshot.cost_overflowed),
                budget_lock: Mutex::new(()),
                cancel: CancellationToken::new(),
            });
            if revoked {
                state.cancel.cancel();
            }
            let grant = Arc::new(Grant {
                id: snapshot.id,
                parent: parent.clone(),
                principal: snapshot.principal,
                rights: snapshot.rights,
                limits: snapshot.limits,
                depth: snapshot.depth,
                state,
                children: Arc::new(Mutex::new(Vec::new())),
                tree_lock: parent.as_ref().map_or_else(
                    || Arc::new(Mutex::new(())),
                    |parent| parent.tree_lock.clone(),
                ),
            });
            if let Some(parent) = parent {
                parent
                    .children
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(Arc::downgrade(&grant));
            }
            grants.insert(snapshot.id, grant);
        }
        Ok(grants)
    }
}
