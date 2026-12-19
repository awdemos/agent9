use agent9_store::{Namespace, SqliteStore, Store, StoreError, WriteBatch};
use rusqlite::{Connection, params};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TestDatabase {
    path: PathBuf,
}

impl TestDatabase {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "agent9-store-{}-{name}.sqlite3",
            std::process::id()
        ));
        let database = Self { path };
        database.remove_files();
        database
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn remove_files(&self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = OsString::from(&self.path);
            path.push(suffix);
            let _ = fs::remove_file(PathBuf::from(path));
        }
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        self.remove_files();
    }
}

#[test]
fn commit_is_atomic_and_records_survive_reopen() {
    let database = TestDatabase::new("atomic");
    let store = SqliteStore::open(database.path()).unwrap();

    let mut batch = WriteBatch::new();
    batch.put(Namespace::Meta, b"first".to_vec(), b"committed".to_vec());
    store.commit(batch).unwrap();
    assert_eq!(
        store.read(Namespace::Meta, b"first").unwrap(),
        Some(b"committed".to_vec())
    );

    let mut invalid = WriteBatch::new();
    invalid.put(Namespace::Meta, b"rollback".to_vec(), b"yes".to_vec());
    invalid.put(Namespace::Meta, vec![], b"invalid-empty-key".to_vec());
    let error = store.commit(invalid).unwrap_err();
    assert!(
        matches!(&error, StoreError::InvalidRecord(message) if message == "empty key"),
        "unexpected error: {error:?}"
    );
    assert_eq!(store.read(Namespace::Meta, b"rollback").unwrap(), None);

    drop(store);
    let reopened = SqliteStore::open(database.path()).unwrap();
    assert_eq!(
        reopened.read(Namespace::Meta, b"first").unwrap(),
        Some(b"committed".to_vec())
    );
}

#[test]
fn open_returns_shared_store() {
    let database = TestDatabase::new("shared-store");
    let store: Arc<SqliteStore> = SqliteStore::open(database.path()).unwrap();
    let writer = Arc::clone(&store);

    let mut batch = WriteBatch::new();
    batch.put(Namespace::Meta, b"shared".to_vec(), b"committed".to_vec());
    writer.commit(batch).unwrap();

    drop(writer);
    drop(store);
    let reopened = SqliteStore::open(database.path()).unwrap();
    assert_eq!(
        reopened.read(Namespace::Meta, b"shared").unwrap(),
        Some(b"committed".to_vec())
    );
}

#[test]
fn second_live_writer_is_rejected() {
    let database = TestDatabase::new("writer-lock");
    let first = SqliteStore::open(database.path()).unwrap();

    let error = SqliteStore::open(database.path()).unwrap_err();
    assert!(
        matches!(error, StoreError::WriterLocked),
        "unexpected error: {error:?}"
    );

    drop(first);
    let reopened = SqliteStore::open(database.path()).unwrap();
    drop(reopened);
}

#[test]
fn newer_schema_is_rejected() {
    let database = TestDatabase::new("schema-version");
    let store = SqliteStore::open(database.path()).unwrap();
    drop(store);

    let connection = Connection::open(database.path()).unwrap();
    let version = 2_u64.to_be_bytes();
    let updated = connection
        .execute(
            "UPDATE records SET value = ?1 WHERE namespace = ?2 AND key = ?3",
            params![version.as_slice(), 0_i64, b"schema_version".as_slice()],
        )
        .unwrap();
    assert_eq!(updated, 1);
    drop(connection);

    let error = SqliteStore::open(database.path()).unwrap_err();
    assert!(
        matches!(error, StoreError::SchemaVersion(2)),
        "unexpected error: {error:?}"
    );
}
