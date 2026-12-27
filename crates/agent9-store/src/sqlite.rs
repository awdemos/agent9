use crate::{Namespace, Operation, Store, StoreError, WriteBatch};
use agent9_types::{IdAllocator, IdGenError};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SCHEMA_VERSION: u64 = 1;
const SCHEMA_VERSION_KEY: &[u8] = b"schema_version";
const NEXT_ID_KEY: &[u8] = b"next_id";

pub struct SqliteStore {
    connection: Mutex<Connection>,
}

impl SqliteStore {
    /// Opens schema v1 with exclusive single-writer ownership.
    ///
    /// WAL and `synchronous=NORMAL` target process crashes, not host power-loss
    /// durability. A second live writer returns [`StoreError::WriterLocked`].
    ///
    /// # Errors
    ///
    /// Returns I/O, SQLite, invalid-metadata, or unsupported-schema errors.
    /// Unsupported schema versions are rejected without migration.
    pub fn open(path: impl AsRef<Path>) -> Result<Arc<Self>, StoreError> {
        Self::open_with_sync(path, false)
    }

    /// Opens schema v1 with explicit SQLite `synchronous` mode: `false` selects
    /// `NORMAL` (process-crash durability), `true` selects `FULL` (flushes fsync
    /// WAL frames for OS/power-loss durability at higher commit latency).
    pub fn open_with_sync(
        path: impl AsRef<Path>,
        synchronous_full: bool,
    ) -> Result<Arc<Self>, StoreError> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path == Path::new(":memory:") {
            return Err(StoreError::InvalidRecord(
                "store path must name a durable file".into(),
            ));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .map_err(map_open_error)?;
        connection.busy_timeout(Duration::ZERO)?;
        let sync_pragma = if synchronous_full { "FULL" } else { "NORMAL" };
        connection
            .execute_batch(&format!(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = {sync_pragma};
                 PRAGMA foreign_keys = ON;
                 PRAGMA locking_mode = EXCLUSIVE;"
            ))
            .map_err(map_open_error)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(map_open_error)?;
        transaction
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS records (
                     namespace INTEGER NOT NULL,
                     key BLOB NOT NULL,
                     value BLOB NOT NULL,
                     PRIMARY KEY (namespace, key)
                 );",
            )
            .map_err(map_open_error)?;
        initialize_schema(&transaction).map_err(map_store_open_error)?;
        transaction.commit().map_err(map_open_error)?;

        Ok(Arc::new(Self {
            connection: Mutex::new(connection),
        }))
    }

    /// Reads live SQLite `PRAGMA synchronous` value (1 = NORMAL, 2 = FULL).
    pub fn synchronous_mode(&self) -> Result<i64, StoreError> {
        let conn = self.connection.lock().expect("sqlite connection poisoned");
        conn.query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))
            .map_err(StoreError::from)
    }
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqliteStore")
            .finish_non_exhaustive()
    }
}

impl IdAllocator for SqliteStore {
    fn next_id(&self) -> Result<u64, IdGenError> {
        let stored = self
            .read(Namespace::Meta, NEXT_ID_KEY)
            .map_err(|error| IdGenError::Storage(error.to_string()))?;
        let stored =
            stored.ok_or_else(|| IdGenError::Storage("missing next_id metadata".to_string()))?;
        let bytes: [u8; 8] = stored
            .try_into()
            .map_err(|_| IdGenError::Storage("invalid next_id metadata length".to_string()))?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn reserve_next(&self, expected: u64, next: u64) -> Result<(), IdGenError> {
        let connection = self.connection.lock().expect("store lock poisoned");
        let claimed = connection
            .execute(
                "UPDATE records SET value = ?4
                 WHERE namespace = ?1 AND key = ?2 AND value = ?3",
                params![
                    Namespace::Meta as i64,
                    NEXT_ID_KEY,
                    expected.to_be_bytes().as_slice(),
                    next.to_be_bytes().as_slice()
                ],
            )
            .map_err(|error| IdGenError::Storage(error.to_string()))?;
        if claimed == 0 {
            return Err(IdGenError::Conflict);
        }
        Ok(())
    }
}

impl Store for SqliteStore {
    fn read(&self, namespace: Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let connection = self.connection.lock().expect("store lock poisoned");
        connection
            .query_row(
                "SELECT value FROM records WHERE namespace = ?1 AND key = ?2",
                params![namespace as i64, key],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    fn entries(&self, namespace: Namespace) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        let connection = self.connection.lock().expect("store lock poisoned");
        let mut statement = connection
            .prepare("SELECT key, value FROM records WHERE namespace = ?1 ORDER BY key")?;
        let entries = statement.query_map([namespace as i64], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        entries.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let mut connection = self.connection.lock().expect("store lock poisoned");
        let transaction = connection.transaction()?;
        for operation in batch.operations {
            match operation {
                Operation::Put {
                    namespace,
                    key,
                    value,
                } => {
                    reject_empty_key(&key)?;
                    transaction.execute(
                        "INSERT INTO records (namespace, key, value) VALUES (?1, ?2, ?3)
                         ON CONFLICT (namespace, key) DO UPDATE SET value = excluded.value",
                        params![namespace as i64, key, value],
                    )?;
                }
                Operation::PutIfAbsent {
                    namespace,
                    key,
                    value,
                } => {
                    reject_empty_key(&key)?;
                    let inserted = transaction.execute(
                        "INSERT INTO records (namespace, key, value) VALUES (?1, ?2, ?3)
                         ON CONFLICT (namespace, key) DO NOTHING",
                        params![namespace as i64, &key, value],
                    )?;
                    if inserted == 0 {
                        return Err(StoreError::RecordExists { namespace, key });
                    }
                }
                Operation::Delete { namespace, key } => {
                    reject_empty_key(&key)?;
                    transaction.execute(
                        "DELETE FROM records WHERE namespace = ?1 AND key = ?2",
                        params![namespace as i64, key],
                    )?;
                }
            }
        }
        transaction.commit()?;
        Ok(())
    }
}

fn initialize_schema(connection: &Connection) -> Result<(), StoreError> {
    let stored = connection
        .query_row(
            "SELECT value FROM records WHERE namespace = ?1 AND key = ?2",
            params![Namespace::Meta as i64, SCHEMA_VERSION_KEY],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;

    let Some(stored) = stored else {
        let records_exist =
            connection.query_row("SELECT EXISTS(SELECT 1 FROM records LIMIT 1)", [], |row| {
                row.get::<_, bool>(0)
            })?;
        if records_exist {
            return Err(StoreError::InvalidRecord(
                "missing schema version metadata".into(),
            ));
        }
        connection.execute(
            "INSERT INTO records (namespace, key, value) VALUES (?1, ?2, ?3)",
            params![
                Namespace::Meta as i64,
                SCHEMA_VERSION_KEY,
                SCHEMA_VERSION.to_be_bytes().as_slice()
            ],
        )?;
        connection.execute(
            "INSERT INTO records (namespace, key, value) VALUES (?1, ?2, ?3)",
            params![
                Namespace::Meta as i64,
                NEXT_ID_KEY,
                0_u64.to_be_bytes().as_slice()
            ],
        )?;
        return Ok(());
    };

    let bytes: [u8; 8] = stored
        .try_into()
        .map_err(|_| StoreError::InvalidRecord("invalid schema version".into()))?;
    let version = u64::from_be_bytes(bytes);
    if version != SCHEMA_VERSION {
        return Err(StoreError::SchemaVersion(version));
    }
    let next_id = connection
        .query_row(
            "SELECT value FROM records WHERE namespace = ?1 AND key = ?2",
            params![Namespace::Meta as i64, NEXT_ID_KEY],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    let Some(next_id) = next_id else {
        return Err(StoreError::InvalidRecord("missing next_id metadata".into()));
    };
    let bytes: [u8; 8] = next_id
        .try_into()
        .map_err(|_| StoreError::InvalidRecord("invalid next_id metadata length".into()))?;
    let _ = u64::from_be_bytes(bytes);
    Ok(())
}

fn reject_empty_key(key: &[u8]) -> Result<(), StoreError> {
    if key.is_empty() {
        return Err(StoreError::InvalidRecord("empty key".into()));
    }
    Ok(())
}

fn map_store_open_error(error: StoreError) -> StoreError {
    match error {
        StoreError::Sqlite(error) => map_open_error(error),
        error => error,
    }
}

fn map_open_error(error: rusqlite::Error) -> StoreError {
    match error {
        rusqlite::Error::SqliteFailure(code, _)
            if matches!(
                code.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            ) =>
        {
            StoreError::WriterLocked
        }
        error => StoreError::Sqlite(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_timeout_is_zero() {
        let path = std::env::temp_dir().join(format!(
            "agent9-store-busy-timeout-{}.sqlite3",
            std::process::id()
        ));
        let cleanup = || {
            for suffix in ["", "-wal", "-shm"] {
                let mut file = path.as_os_str().to_os_string();
                file.push(suffix);
                let _ = fs::remove_file(file);
            }
        };
        cleanup();

        let store = SqliteStore::open(&path).unwrap();
        let timeout = store
            .connection
            .lock()
            .expect("store lock poisoned")
            .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
            .unwrap();
        drop(store);
        cleanup();

        assert_eq!(timeout, 0);
    }
}
