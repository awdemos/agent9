//! Transactional persistent storage for broker state and related records.

mod sqlite;

pub use sqlite::SqliteStore;

use agent9_types::IdAllocator;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(i64)]
pub enum Namespace {
    Meta = 0,
    Events = 1,
    Artifacts = 2,
    Grants = 3,
    Capabilities = 4,
    Providers = 5,
    Approvals = 6,
    Idempotency = 7,
    Invocations = 8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    Put {
        namespace: Namespace,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        namespace: Namespace,
        key: Vec<u8>,
    },
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WriteBatch {
    pub operations: Vec<Operation>,
}

impl WriteBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, namespace: Namespace, key: Vec<u8>, value: Vec<u8>) {
        self.operations.push(Operation::Put {
            namespace,
            key,
            value,
        });
    }

    pub fn delete(&mut self, namespace: Namespace, key: Vec<u8>) {
        self.operations.push(Operation::Delete { namespace, key });
    }
}

pub trait Store: IdAllocator + Send + Sync + std::fmt::Debug {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;
    #[expect(
        clippy::type_complexity,
        reason = "the public contract returns owned key/value pairs"
    )]
    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError>;
    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError>;
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
    #[error("unsupported schema version {0}")]
    SchemaVersion(u64),
    #[error("store writer is locked")]
    WriterLocked,
    #[error("event chain: {0}")]
    EventChain(String),
    #[error("invalid record: {0}")]
    InvalidRecord(String),
}
