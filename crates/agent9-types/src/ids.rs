//! Typed identifier newtypes over `u64` plus a process-local allocator.
//!
//! Ids are opaque to agents; they carry no authority by themselves.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(
            Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash,
            Serialize, Deserialize, JsonSchema,
        )]
        #[serde(transparent)]
        pub struct $name(u64);

        impl $name {
            pub fn new(value: u64) -> Self {
                Self(value)
            }

            pub fn get(self) -> u64 {
                self.0
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(value)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_id!(
    /// Identifies a namespace-construction task.
    TaskId
);
define_id!(
    /// Identifies a grant in the grant tree.
    GrantId
);
define_id!(
    /// Identifies the holder of a grant.
    PrincipalId
);
define_id!(
    /// Identifies a capability implementation.
    CapabilityId
);
define_id!(
    /// Broker-private handle mapping to a provider object.
    TargetId
);
define_id!(
    /// Identifies a mounted resource.
    ResourceId
);
define_id!(
    /// Identifies one invocation of a capability.
    InvocationId
);
define_id!(
    /// Identifies a committed artifact (content-addressed).
    ArtifactId
);
define_id!(
    /// Identifies a bound approval record.
    ApprovalId
);

/// Monotonic id allocator. Ids are unique within one allocator; in a
/// multi-process deployment each process owns a disjoint range (future work).
#[derive(Debug, Default)]
pub struct IdGen {
    next: AtomicU64,
}

impl IdGen {
    pub fn new() -> IdGen {
        IdGen::default()
    }

    pub fn task(&self) -> TaskId {
        TaskId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn grant(&self) -> GrantId {
        GrantId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn principal(&self) -> PrincipalId {
        PrincipalId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn capability(&self) -> CapabilityId {
        CapabilityId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn target(&self) -> TargetId {
        TargetId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn resource(&self) -> ResourceId {
        ResourceId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn invocation(&self) -> InvocationId {
        InvocationId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn artifact(&self) -> ArtifactId {
        ArtifactId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
    pub fn approval(&self) -> ApprovalId {
        ApprovalId::new(self.next.fetch_add(1, Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_distinct_and_display() {
        let ids = IdGen::new();
        let a = ids.grant();
        let b = ids.grant();
        assert_ne!(a, b);
        assert_eq!(a.to_string(), a.get().to_string());
    }

    #[test]
    fn id_serde_roundtrip() {
        let id = TaskId::new(42);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "42");
        assert_eq!(serde_json::from_str::<TaskId>(&json).unwrap(), id);
    }
}
