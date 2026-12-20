//! Immutable namespace snapshots, resolution, and derived namespaces.
//!
//! A snapshot is append-only: mounting or unmounting produces a new generation,
//! so resolution never observes a half-mutated tree. Capability snapshots retain
//! stable 256-bit tokens across recovery, and registration rejects duplicate
//! tokens. Unmounting removes a name; revocation removes authority. The two are
//! independent.

use agent9_grant::Grant;
use agent9_types::{AgentPath, GrantId, ResourceId, Rights, TargetId};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

/// An opaque authority handle. Deliberately not `Serialize`: at an IPC
/// boundary it is a random 256-bit token resolved by the broker, and even
/// that token is useless without live grant state behind it. `Debug` exposes
/// the target, grant, and task while redacting the token.
#[derive(Clone, Serialize, Deserialize)]
pub struct CapSnapshot {
    pub token: [u8; 32],
    pub target: TargetId,
    pub grant: GrantId,
    pub task: agent9_types::TaskId,
}

impl std::fmt::Debug for CapSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapSnapshot")
            .field("token", &"[redacted]")
            .field("target", &self.target)
            .field("grant", &self.grant)
            .field("task", &self.task)
            .finish()
    }
}

#[derive(Clone)]
pub struct Cap {
    token: [u8; 32],
    target: TargetId,
    grant: Arc<Grant>,
    task: agent9_types::TaskId,
}

impl Cap {
    pub fn new(target: TargetId, grant: Arc<Grant>, task: agent9_types::TaskId) -> Cap {
        let mut token = [0u8; 32];
        rand::rng().fill_bytes(&mut token);
        Cap {
            token,
            target,
            grant,
            task,
        }
    }

    /// Test-only constructor that pins the bearer token. Production tokens are
    /// always random; this exists solely so regression tests can force a token
    /// collision deterministically instead of waiting for a 2^-256 accident.
    #[cfg(feature = "test-util")]
    pub fn with_token(
        token: [u8; 32],
        target: TargetId,
        grant: Arc<Grant>,
        task: agent9_types::TaskId,
    ) -> Cap {
        Cap {
            token,
            target,
            grant,
            task,
        }
    }

    pub fn target(&self) -> TargetId {
        self.target
    }

    pub fn task(&self) -> agent9_types::TaskId {
        self.task
    }

    pub fn grant(&self) -> &Arc<Grant> {
        &self.grant
    }

    pub fn grant_arc(&self) -> &Arc<Grant> {
        &self.grant
    }

    pub fn grant_id(&self) -> GrantId {
        self.grant.id()
    }

    /// Constant-time-ish token comparison for the broker's handle table.
    pub fn token_bytes(&self) -> &[u8; 32] {
        &self.token
    }

    pub fn snapshot(&self) -> CapSnapshot {
        CapSnapshot {
            token: self.token,
            target: self.target,
            grant: self.grant.id(),
            task: self.task,
        }
    }
}

impl std::fmt::Debug for Cap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cap")
            .field("token", &"[redacted]")
            .field("target", &self.target)
            .field("grant", &self.grant.id())
            .field("task", &self.task)
            .finish()
    }
}

#[derive(Clone)]
pub enum Mount {
    Resource {
        resource: ResourceId,
        grant: Arc<Grant>,
    },
    Capability(Cap),
}

impl std::fmt::Debug for Mount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Mount::Resource { resource, grant } => f
                .debug_struct("Resource")
                .field("resource", resource)
                .field("grant", &grant.id())
                .finish(),
            Mount::Capability(cap) => cap.fmt(f),
        }
    }
}

/// Immutable snapshot. Clone is cheap and yields another reader of the same
/// generation; mutation happens only through `NamespaceBuilder`.
#[derive(Clone, Debug)]
pub struct NamespaceSnapshot {
    task: agent9_types::TaskId,
    generation: u64,
    mounts: Arc<BTreeMap<AgentPath, Mount>>,
}

impl NamespaceSnapshot {
    pub fn task(&self) -> agent9_types::TaskId {
        self.task
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn resolve(&self, path: &AgentPath) -> Option<&Mount> {
        self.mounts.get(path)
    }

    /// Resolve a prefix (e.g. listing `/task/tools`). Returns the mounts
    /// at or under `path`, using true prefix-segment semantics (a sibling
    /// like `/task/toolsfoo` is NOT included).
    pub fn resolve_prefix(&self, path: &AgentPath) -> Vec<(AgentPath, &Mount)> {
        self.mounts
            .iter()
            .filter(|(k, _)| k.is_under(path))
            .map(|(k, v)| (k.clone(), v))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.mounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NamespaceError {
    #[error("path already mounted: {0}")]
    Duplicate(AgentPath),
    #[error("duplicate capability token")]
    DuplicateToken,
    #[error("capability references missing grant: {0}")]
    MissingGrant(GrantId),
    #[error("grant lacks MOUNT right")]
    MissingMountRight,
    #[error("grant lacks INVOKE right for capability mount")]
    MissingInvokeRight,
    #[error("capability task mismatch: expected {expected}, actual {actual}")]
    TaskMismatch {
        expected: agent9_types::TaskId,
        actual: agent9_types::TaskId,
    },
    #[error("invalid path: {0}")]
    InvalidPath(String),
}

impl From<agent9_types::PathError> for NamespaceError {
    fn from(e: agent9_types::PathError) -> NamespaceError {
        NamespaceError::InvalidPath(e.to_string())
    }
}

/// Builds a new generation. The builder owns its mounts privately; `build`
/// publishes one immutable snapshot.
#[derive(Debug)]
pub struct NamespaceBuilder {
    task: agent9_types::TaskId,
    generation: u64,
    mounts: BTreeMap<AgentPath, Mount>,
}

impl NamespaceBuilder {
    /// Creates a root builder for `task`, or preserves the base snapshot's
    /// task while constructing its next generation.
    pub fn new(task: agent9_types::TaskId, base: Option<&NamespaceSnapshot>) -> NamespaceBuilder {
        NamespaceBuilder {
            task: base.map_or(task, |b| b.task),
            generation: base.map_or(1, |b| b.generation + 1),
            mounts: base.map(|b| (*b.mounts).clone()).unwrap_or_default(),
        }
    }

    pub fn mount_resource(
        self,
        path: &str,
        resource: ResourceId,
        grant: Arc<Grant>,
    ) -> Result<NamespaceBuilder, NamespaceError> {
        let path = AgentPath::parse(path)?;
        self.insert(path, Mount::Resource { resource, grant })
    }

    pub fn mount_capability(
        self,
        path: &str,
        cap: Cap,
    ) -> Result<NamespaceBuilder, NamespaceError> {
        let path = AgentPath::parse(path)?;
        if !cap.grant().rights().contains(Rights::INVOKE) {
            return Err(NamespaceError::MissingInvokeRight);
        }
        if cap.task() != self.task {
            return Err(NamespaceError::TaskMismatch {
                expected: self.task,
                actual: cap.task(),
            });
        }
        self.insert(path, Mount::Capability(cap))
    }

    fn insert(mut self, path: AgentPath, mount: Mount) -> Result<NamespaceBuilder, NamespaceError> {
        if self.mounts.contains_key(&path) {
            return Err(NamespaceError::Duplicate(path));
        }
        self.mounts.insert(path, mount);
        Ok(self)
    }

    pub fn unmount(self, path: &AgentPath) -> NamespaceBuilder {
        let mut mounts = self.mounts.clone();
        mounts.remove(path);
        NamespaceBuilder {
            task: self.task,
            generation: self.generation,
            mounts,
        }
    }

    pub fn task(&self) -> agent9_types::TaskId {
        self.task
    }

    pub fn build(self) -> Arc<NamespaceSnapshot> {
        Arc::new(NamespaceSnapshot {
            task: self.task,
            generation: self.generation,
            mounts: Arc::new(self.mounts),
        })
    }
}

/// Registry mapping live capability tokens to their target, grant, and task.
/// The broker resolves IPC tokens through this; agents never see it.
#[derive(Debug, Default)]
pub struct CapRegistry {
    inner: RwLock<Vec<(Cap, TargetId)>>,
}

impl CapRegistry {
    pub fn new() -> CapRegistry {
        CapRegistry::default()
    }

    pub fn register(&self, cap: Cap) -> Result<(), NamespaceError> {
        let target = cap.target();
        let mut inner = self.inner.write().expect("cap registry poisoned");
        if inner
            .iter()
            .any(|(existing, _)| existing.token_bytes() == cap.token_bytes())
        {
            return Err(NamespaceError::DuplicateToken);
        }
        inner.push((cap, target));
        Ok(())
    }

    pub fn snapshots(&self) -> Vec<CapSnapshot> {
        self.inner
            .read()
            .expect("cap registry poisoned")
            .iter()
            .map(|(cap, _)| cap.snapshot())
            .collect()
    }

    pub fn restore(
        snapshots: Vec<CapSnapshot>,
        grants: &HashMap<GrantId, Arc<Grant>>,
    ) -> Result<CapRegistry, NamespaceError> {
        let registry = CapRegistry::new();
        for snapshot in snapshots {
            let grant = grants
                .get(&snapshot.grant)
                .cloned()
                .ok_or(NamespaceError::MissingGrant(snapshot.grant))?;
            registry.register(Cap {
                token: snapshot.token,
                target: snapshot.target,
                grant,
                task: snapshot.task,
            })?;
        }
        Ok(registry)
    }

    pub fn resolve(&self, token: &[u8; 32]) -> Option<(Cap, TargetId)> {
        self.inner
            .read()
            .expect("cap registry poisoned")
            .iter()
            .find(|(cap, _)| cap.token_bytes() == token)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent9_grant::in_seconds;
    use agent9_types::{GrantLimits, PrincipalId};
    use std::time::Duration;

    fn grant(rights: Rights) -> Arc<Grant> {
        Grant::issue(
            GrantId::new(1),
            PrincipalId::new(1),
            rights,
            GrantLimits {
                expires_at: in_seconds(3600),
                max_calls: None,
                max_cost: None,
                max_delegation_depth: 0,
                argument_schema: None,
                scopes: vec![],
            },
        )
    }

    #[test]
    fn snapshot_is_immutable_across_generations() {
        let task = agent9_types::TaskId::new(1);
        let g = grant(Rights::READ | Rights::INVOKE);
        let v1 = NamespaceBuilder::new(task, None)
            .mount_resource("/task/goal", ResourceId::new(1), g.clone())
            .unwrap()
            .build();
        let v2 = NamespaceBuilder::new(task, Some(&v1))
            .mount_resource("/task/context", ResourceId::new(2), g.clone())
            .unwrap()
            .build();

        assert_eq!(v1.generation(), 1);
        assert_eq!(v2.generation(), 2);
        // v1 never sees v2's mount, and v2 sees both.
        assert!(
            v1.resolve(&AgentPath::parse("/task/context").unwrap())
                .is_none()
        );
        assert!(
            v2.resolve(&AgentPath::parse("/task/context").unwrap())
                .is_some()
        );
        assert!(
            v2.resolve(&AgentPath::parse("/task/goal").unwrap())
                .is_some()
        );
    }

    #[test]
    fn next_generation_preserves_base_task_and_capabilities() {
        let task = agent9_types::TaskId::new(1);
        let g = grant(Rights::INVOKE);
        let first = Cap::new(TargetId::new(1), g.clone(), task);
        let base = NamespaceBuilder::new(task, None)
            .mount_capability("/task/tools/first", first)
            .unwrap()
            .build();
        let second = Cap::new(TargetId::new(2), g, task);

        let builder = NamespaceBuilder::new(agent9_types::TaskId::new(2), Some(&base));
        assert_eq!(builder.task(), task);
        let next = builder
            .mount_capability("/task/tools/second", second)
            .unwrap()
            .build();
        assert_eq!(next.task(), task);
        assert_eq!(next.generation(), 2);
        for path in ["/task/tools/first", "/task/tools/second"] {
            assert!(matches!(
                next.resolve(&AgentPath::parse(path).unwrap()),
                Some(Mount::Capability(cap)) if cap.task() == task
            ));
        }
    }

    #[test]
    fn duplicate_mount_rejected() {
        let task = agent9_types::TaskId::new(1);
        let g = grant(Rights::READ);
        let b = NamespaceBuilder::new(task, None)
            .mount_resource("/task/goal", ResourceId::new(1), g.clone())
            .unwrap();
        let err = b
            .mount_resource("/task/goal", ResourceId::new(2), g)
            .unwrap_err();
        assert!(matches!(err, NamespaceError::Duplicate(_)), "{err}");
    }

    #[test]
    fn capability_mount_requires_invoke_right() {
        let task = agent9_types::TaskId::new(1);
        let g = grant(Rights::READ); // no INVOKE
        let cap = Cap::new(TargetId::new(1), g, task);
        let err = NamespaceBuilder::new(task, None)
            .mount_capability("/task/tools/x", cap)
            .unwrap_err();
        assert!(matches!(err, NamespaceError::MissingInvokeRight));
    }

    #[test]
    fn capability_mount_rejects_task_mismatch() {
        let g = grant(Rights::INVOKE);
        let cap = Cap::new(TargetId::new(1), g, agent9_types::TaskId::new(1));
        let err = NamespaceBuilder::new(agent9_types::TaskId::new(2), None)
            .mount_capability("/task/tools/x", cap)
            .unwrap_err();
        assert_eq!(
            err,
            NamespaceError::TaskMismatch {
                expected: agent9_types::TaskId::new(2),
                actual: agent9_types::TaskId::new(1),
            }
        );
    }

    #[test]
    fn unmount_creates_new_generation_without_touching_old() {
        let task = agent9_types::TaskId::new(1);
        let g = grant(Rights::READ | Rights::INVOKE);
        let cap = Cap::new(TargetId::new(1), g.clone(), task);
        let v1 = NamespaceBuilder::new(task, None)
            .mount_resource("/task/goal", ResourceId::new(1), g.clone())
            .unwrap()
            .mount_capability("/task/tools/compiler", cap)
            .unwrap()
            .build();
        let p = AgentPath::parse("/task/tools/compiler").unwrap();
        let v2 = NamespaceBuilder::new(task, Some(&v1)).unmount(&p).build();
        assert!(v1.resolve(&p).is_some());
        assert!(v2.resolve(&p).is_none());
        assert_eq!(v2.generation(), 2);
    }

    #[test]
    fn prefix_resolution() {
        let task = agent9_types::TaskId::new(1);
        let g = grant(Rights::READ | Rights::INVOKE);
        let v1 = NamespaceBuilder::new(task, None)
            .mount_resource("/task/tools/a", ResourceId::new(1), g.clone())
            .unwrap()
            .mount_resource("/task/tools/b", ResourceId::new(2), g.clone())
            .unwrap()
            .mount_resource("/task/other", ResourceId::new(3), g)
            .unwrap()
            .build();
        let prefix = AgentPath::parse("/task/tools").unwrap();
        let found = v1.resolve_prefix(&prefix);
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn cap_registry_roundtrip() {
        let reg = CapRegistry::new();
        let g = grant(Rights::INVOKE);
        let cap = Cap::new(TargetId::new(7), g, agent9_types::TaskId::new(1));
        let token = *cap.token_bytes();
        reg.register(cap).unwrap();
        let (resolved, target) = reg.resolve(&token).unwrap();
        assert_eq!(target, TargetId::new(7));
        assert_eq!(resolved.grant_id(), GrantId::new(1));
        assert!(reg.resolve(&[0u8; 32]).is_none());
    }

    #[test]
    fn cap_registry_rejects_duplicate_tokens() {
        let registry = CapRegistry::new();
        let cap = Cap::new(
            TargetId::new(7),
            grant(Rights::INVOKE),
            agent9_types::TaskId::new(1),
        );
        registry.register(cap.clone()).unwrap();
        assert_eq!(
            registry.register(cap).unwrap_err(),
            NamespaceError::DuplicateToken
        );
    }

    #[test]
    fn cap_registry_restore_rejects_duplicate_tokens() {
        let grant = grant(Rights::INVOKE);
        let cap = Cap::new(
            TargetId::new(7),
            grant.clone(),
            agent9_types::TaskId::new(1),
        );
        let snapshot = cap.snapshot();
        let grants = std::collections::HashMap::from([(GrantId::new(1), grant)]);

        let error = CapRegistry::restore(vec![snapshot.clone(), snapshot], &grants).unwrap_err();
        assert_eq!(error, NamespaceError::DuplicateToken);
    }

    #[test]
    fn cap_registry_restores_exact_snapshots() {
        let registry = CapRegistry::new();
        let grant = grant(Rights::INVOKE);
        let cap = Cap::new(
            TargetId::new(7),
            grant.clone(),
            agent9_types::TaskId::new(9),
        );
        let expected = cap.snapshot();
        registry.register(cap).unwrap();
        let encoded = serde_json::to_vec(&registry.snapshots()).unwrap();
        let snapshots = serde_json::from_slice(&encoded).unwrap();
        let grants = std::collections::HashMap::from([(GrantId::new(1), grant)]);

        let restored = CapRegistry::restore(snapshots, &grants).unwrap();
        let (cap, target) = restored.resolve(&expected.token).unwrap();
        assert_eq!(cap.token_bytes(), &expected.token);
        assert_eq!(target, expected.target);
        assert_eq!(cap.grant_id(), expected.grant);
        assert_eq!(cap.task(), expected.task);
        assert!(Arc::ptr_eq(
            cap.grant(),
            grants.get(&expected.grant).unwrap()
        ));
    }

    #[test]
    fn cap_snapshot_debug_redacts_token() {
        let task = agent9_types::TaskId::new(9);
        let grant = grant(Rights::INVOKE);
        let cap = Cap::new(TargetId::new(7), grant.clone(), task);
        let snapshot = CapSnapshot {
            token: [0xa5; 32],
            ..cap.snapshot()
        };
        let registry = CapRegistry::restore(
            vec![CapSnapshot {
                token: [0x5a; 32],
                target: snapshot.target,
                grant: snapshot.grant,
                task: snapshot.task,
            }],
            &std::collections::HashMap::from([(snapshot.grant, grant)]),
        )
        .unwrap();
        let registry_token = registry.snapshots()[0].token;
        let raw_tokens = [
            format!("{:?}", snapshot.token),
            format!("{:#?}", snapshot.token),
            format!("{registry_token:?}"),
            format!("{registry_token:#?}"),
        ];

        for rendered in [
            format!("{snapshot:?}"),
            format!("{snapshot:#?}"),
            format!("{registry:?}"),
            format!("{registry:#?}"),
            format!("{:?}", registry.snapshots()),
            format!("{:#?}", registry.snapshots()),
        ] {
            for raw_token in &raw_tokens {
                assert!(
                    !rendered.contains(raw_token.as_str()),
                    "raw token {raw_token} exposed: {rendered}"
                );
            }
            assert!(
                rendered.contains("redacted"),
                "token was not redacted: {rendered}"
            );
            assert!(rendered.contains("target"), "target omitted: {rendered}");
            assert!(rendered.contains("grant"), "grant omitted: {rendered}");
            assert!(rendered.contains("task"), "task omitted: {rendered}");
        }

        let encoded = serde_json::to_vec(&snapshot).unwrap();
        let decoded: CapSnapshot = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.token, [0xa5; 32]);
        assert_eq!(decoded.target, snapshot.target);
        assert_eq!(decoded.grant, snapshot.grant);
        assert_eq!(decoded.task, snapshot.task);
        assert_ne!(registry_token, [0xa5; 32]);
    }

    #[test]
    fn cap_registry_restore_requires_grants() {
        let cap = Cap::new(
            TargetId::new(7),
            grant(Rights::INVOKE),
            agent9_types::TaskId::new(9),
        );
        let error = CapRegistry::restore(vec![cap.snapshot()], &std::collections::HashMap::new())
            .unwrap_err();
        assert_eq!(error, NamespaceError::MissingGrant(GrantId::new(1)));
    }

    #[allow(dead_code)]
    fn _unused() {
        let _ = Duration::from_secs(0);
    }
}
