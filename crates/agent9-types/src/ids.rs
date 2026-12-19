//! Typed identifier newtypes over `u64` plus fallible memory or durable allocation.
//!
//! IDs are opaque to agents and carry no authority. Persistent allocation
//! commits the high-water mark before returning an ID. A later failure or crash
//! can leave a permanent gap, but an allocated ID is never reused.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Arc, Mutex};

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

pub trait IdAllocator: Send + Sync + std::fmt::Debug {
    fn next_id(&self) -> Result<u64, IdGenError>;
    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError>;
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdGenError {
    #[error("persistent ID allocation failed: {0}")]
    Storage(String),
    #[error("persistent ID high-water claim conflict")]
    Conflict,
    #[error("ID space exhausted")]
    Exhausted,
}

/// Monotonic ID allocator with optional durable high-water persistence.
#[derive(Debug)]
pub struct IdGen {
    next: Mutex<Option<u64>>,
    allocator: Option<Arc<dyn IdAllocator>>,
}

impl Default for IdGen {
    fn default() -> Self {
        Self {
            next: Mutex::new(Some(0)),
            allocator: None,
        }
    }
}

impl IdGen {
    pub fn new() -> IdGen {
        IdGen::default()
    }

    pub fn persistent(allocator: Arc<dyn IdAllocator>) -> IdGen {
        IdGen {
            next: Mutex::new(None),
            allocator: Some(allocator),
        }
    }

    fn next_id(&self) -> Result<u64, IdGenError> {
        let mut next = self.next.lock().expect("ID generator poisoned");
        let mut current = match *next {
            Some(current) => current,
            None => self
                .allocator
                .as_ref()
                .expect("uninitialized generator has an allocator")
                .next_id()?,
        };
        loop {
            let reserved = current.checked_add(1).ok_or(IdGenError::Exhausted)?;
            if let Some(allocator) = &self.allocator {
                match allocator.reserve_next(current, reserved) {
                    Ok(()) => {}
                    Err(IdGenError::Conflict) => {
                        current = allocator.next_id()?;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            *next = Some(reserved);
            return Ok(current);
        }
    }

    pub fn task(&self) -> Result<TaskId, IdGenError> {
        self.next_id().map(TaskId::new)
    }
    pub fn grant(&self) -> Result<GrantId, IdGenError> {
        self.next_id().map(GrantId::new)
    }
    pub fn principal(&self) -> Result<PrincipalId, IdGenError> {
        self.next_id().map(PrincipalId::new)
    }
    pub fn capability(&self) -> Result<CapabilityId, IdGenError> {
        self.next_id().map(CapabilityId::new)
    }
    pub fn target(&self) -> Result<TargetId, IdGenError> {
        self.next_id().map(TargetId::new)
    }
    pub fn resource(&self) -> Result<ResourceId, IdGenError> {
        self.next_id().map(ResourceId::new)
    }
    pub fn invocation(&self) -> Result<InvocationId, IdGenError> {
        self.next_id().map(InvocationId::new)
    }
    pub fn artifact(&self) -> Result<ArtifactId, IdGenError> {
        self.next_id().map(ArtifactId::new)
    }
    pub fn approval(&self) -> Result<ApprovalId, IdGenError> {
        self.next_id().map(ApprovalId::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_distinct_and_display() {
        let ids = IdGen::new();
        let a = ids.grant().unwrap();
        let b = ids.grant().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.to_string(), a.get().to_string());
    }

    #[derive(Debug)]
    struct FailingAllocator {
        fail: std::sync::atomic::AtomicBool,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl IdAllocator for FailingAllocator {
        fn next_id(&self) -> Result<u64, IdGenError> {
            let read = self
                .reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(if read == 0 { 7 } else { 11 })
        }

        fn reserve_next(&self, _expected: u64, _next: u64) -> Result<(), IdGenError> {
            if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
                Err(IdGenError::Storage("injected".into()))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn failed_id_reservation_does_not_advance_counter() {
        let allocator = Arc::new(FailingAllocator {
            fail: std::sync::atomic::AtomicBool::new(true),
            reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let ids = IdGen::persistent(allocator.clone());

        assert_eq!(
            ids.capability().unwrap_err(),
            IdGenError::Storage("injected".into())
        );
        allocator
            .fail
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(ids.capability().unwrap(), CapabilityId::new(11));
        assert_eq!(
            allocator.reads.load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }

    #[derive(Debug)]
    struct ExhaustedAllocator;

    impl IdAllocator for ExhaustedAllocator {
        fn next_id(&self) -> Result<u64, IdGenError> {
            Ok(u64::MAX)
        }

        fn reserve_next(&self, _expected: u64, _next: u64) -> Result<(), IdGenError> {
            panic!("exhausted IDs must not reserve another value")
        }
    }

    #[test]
    fn exhausted_id_space_returns_error() {
        let ids = IdGen::persistent(Arc::new(ExhaustedAllocator));
        assert_eq!(ids.task().unwrap_err(), IdGenError::Exhausted);
    }

    #[test]
    fn id_serde_roundtrip() {
        let id = TaskId::new(42);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "42");
        assert_eq!(serde_json::from_str::<TaskId>(&json).unwrap(), id);
    }
}
