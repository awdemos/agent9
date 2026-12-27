use agent9_store::{Namespace, SqliteStore, Store, StoreError, WriteBatch};
use agent9_types::IdGen;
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
fn put_if_absent_distinguishes_conflicts_from_other_constraints() {
    let database = TestDatabase::new("put-if-absent-constraints");
    let store = SqliteStore::open(database.path()).unwrap();
    let mut initial = WriteBatch::new();
    initial.put(Namespace::Meta, b"existing".to_vec(), b"original".to_vec());
    store.commit(initial).unwrap();
    let mut conflict = WriteBatch::new();
    conflict.put_if_absent(
        Namespace::Meta,
        b"existing".to_vec(),
        b"replacement".to_vec(),
    );

    let error = store.commit(conflict).unwrap_err();

    assert!(matches!(
        error,
        StoreError::RecordExists {
            namespace: Namespace::Meta,
            ..
        }
    ));
    assert_eq!(
        store.read(Namespace::Meta, b"existing").unwrap(),
        Some(b"original".to_vec())
    );
    drop(store);

    let connection = Connection::open(database.path()).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_constraint_record
             BEFORE INSERT ON records
             WHEN NEW.key = X'636f6e73747261696e74'
             BEGIN
                 SELECT RAISE(ABORT, 'injected constraint failure');
             END;",
        )
        .unwrap();
    drop(connection);
    let store = SqliteStore::open(database.path()).unwrap();
    let mut rejected = WriteBatch::new();
    rejected.put_if_absent(Namespace::Meta, b"constraint".to_vec(), b"value".to_vec());

    let error = store.commit(rejected).unwrap_err();

    assert!(
        matches!(
            &error,
            StoreError::Sqlite(rusqlite::Error::SqliteFailure(code, Some(message)))
                if code.code == rusqlite::ErrorCode::ConstraintViolation
                    && message == "injected constraint failure"
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(store.read(Namespace::Meta, b"constraint").unwrap(), None);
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
fn existing_store_rejects_second_live_writer() {
    let database = TestDatabase::new("existing-writer-lock");
    let initialized = SqliteStore::open(database.path()).unwrap();
    drop(initialized);

    let first = SqliteStore::open(database.path()).unwrap();
    let error = SqliteStore::open(database.path()).unwrap_err();

    assert!(
        matches!(error, StoreError::WriterLocked),
        "unexpected error: {error:?}"
    );
    drop(first);
}

#[test]
fn non_durable_paths_are_rejected() {
    for path in [Path::new(""), Path::new(":memory:")] {
        assert!(
            SqliteStore::open(path).is_err(),
            "path {path:?} must not be accepted"
        );
    }
}

#[test]
fn failed_new_store_initialization_rolls_back_all_metadata() {
    let database = TestDatabase::new("atomic-metadata-initialization");
    let connection = Connection::open(database.path()).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE records (
                 namespace INTEGER NOT NULL,
                 key BLOB NOT NULL,
                 value BLOB NOT NULL,
                 PRIMARY KEY (namespace, key)
             );
             CREATE TRIGGER fail_next_id_insert
             BEFORE INSERT ON records
             WHEN NEW.key = X'6e6578745f6964'
             BEGIN
                 SELECT RAISE(ABORT, 'injected next_id failure');
             END;",
        )
        .unwrap();
    drop(connection);

    let error = SqliteStore::open(database.path()).unwrap_err();
    assert!(
        matches!(error, StoreError::Sqlite(_)),
        "unexpected error: {error:?}"
    );

    let connection = Connection::open(database.path()).unwrap();
    let record_count: i64 = connection
        .query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))
        .unwrap();
    assert_eq!(record_count, 0, "metadata initialization must roll back");
    connection
        .execute("DROP TRIGGER fail_next_id_insert", [])
        .unwrap();
    drop(connection);

    let reopened = SqliteStore::open(database.path()).unwrap();
    assert_eq!(
        reopened.read(Namespace::Meta, b"schema_version").unwrap(),
        Some(1_u64.to_be_bytes().to_vec())
    );
    assert_eq!(
        reopened.read(Namespace::Meta, b"next_id").unwrap(),
        Some(0_u64.to_be_bytes().to_vec())
    );
}

#[test]
fn malformed_next_id_on_reopen_is_rejected_without_recovery_mutation() {
    let database = TestDatabase::new("malformed-next-id-reopen");
    let store = SqliteStore::open(database.path()).unwrap();
    let mut batch = WriteBatch::new();
    batch.put(
        Namespace::Invocations,
        b"invocation".to_vec(),
        b"pending".to_vec(),
    );
    batch.put(
        Namespace::Events,
        0_u64.to_be_bytes().to_vec(),
        b"logged".to_vec(),
    );
    batch.put(Namespace::Meta, b"next_id".to_vec(), vec![1, 2, 3]);
    store.commit(batch).unwrap();
    drop(store);

    let error = SqliteStore::open(database.path()).unwrap_err();

    assert!(
        matches!(&error, StoreError::InvalidRecord(message) if message == "invalid next_id metadata length"),
        "unexpected error: {error:?}"
    );
    let connection = Connection::open(database.path()).unwrap();
    let event_key = 0_u64.to_be_bytes();
    for (namespace, key, expected) in [
        (
            Namespace::Invocations,
            b"invocation".as_slice(),
            b"pending".as_slice(),
        ),
        (
            Namespace::Events,
            event_key.as_slice(),
            b"logged".as_slice(),
        ),
        (Namespace::Meta, b"next_id".as_slice(), &[1, 2, 3]),
    ] {
        let stored: Vec<u8> = connection
            .query_row(
                "SELECT value FROM records WHERE namespace = ?1 AND key = ?2",
                params![namespace as i64, key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, expected);
    }
}

#[test]
fn missing_next_id_on_reopen_is_rejected_without_reinitialization() {
    let database = TestDatabase::new("missing-next-id-reopen");
    let store = SqliteStore::open(database.path()).unwrap();
    let ids = IdGen::persistent(store.clone());
    assert_eq!(ids.capability().unwrap().get(), 0);
    let mut batch = WriteBatch::new();
    batch.put(Namespace::Meta, b"existing".to_vec(), b"intact".to_vec());
    batch.delete(Namespace::Meta, b"next_id".to_vec());
    store.commit(batch).unwrap();
    drop(ids);
    drop(store);

    let error = SqliteStore::open(database.path()).unwrap_err();

    assert!(
        matches!(&error, StoreError::InvalidRecord(message) if message == "missing next_id metadata"),
        "unexpected error: {error:?}"
    );
    let connection = Connection::open(database.path()).unwrap();
    let existing: Vec<u8> = connection
        .query_row(
            "SELECT value FROM records WHERE namespace = ?1 AND key = ?2",
            params![Namespace::Meta as i64, b"existing".as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(existing, b"intact");
    let next_id_records: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM records WHERE namespace = ?1 AND key = ?2",
            params![Namespace::Meta as i64, b"next_id".as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(next_id_records, 0, "reopen must not recreate next_id");
}

#[test]
fn missing_schema_version_with_records_is_rejected_without_reinitialization() {
    let database = TestDatabase::new("missing-schema-version");
    let store = SqliteStore::open(database.path()).unwrap();
    let mut batch = WriteBatch::new();
    batch.put(Namespace::Meta, b"existing".to_vec(), b"intact".to_vec());
    batch.delete(Namespace::Meta, b"schema_version".to_vec());
    store.commit(batch).unwrap();
    drop(store);

    let error = SqliteStore::open(database.path()).unwrap_err();

    assert!(
        matches!(&error, StoreError::InvalidRecord(message) if message == "missing schema version metadata"),
        "unexpected error: {error:?}"
    );
    let connection = Connection::open(database.path()).unwrap();
    let existing: Vec<u8> = connection
        .query_row(
            "SELECT value FROM records WHERE namespace = ?1 AND key = ?2",
            params![Namespace::Meta as i64, b"existing".as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(existing, b"intact");
    let schema_records: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM records WHERE namespace = ?1 AND key = ?2",
            params![Namespace::Meta as i64, b"schema_version".as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(schema_records, 0, "reopen must not recreate schema_version");
}

#[test]
fn schema_version_zero_is_rejected() {
    let database = TestDatabase::new("schema-version-zero");
    let store = SqliteStore::open(database.path()).unwrap();
    drop(store);

    let connection = Connection::open(database.path()).unwrap();
    let version = 0_u64.to_be_bytes();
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
        matches!(error, StoreError::SchemaVersion(0)),
        "unexpected error: {error:?}"
    );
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

#[test]
fn open_with_sync_selects_normal_or_full_pragma() {
    let db_n = TestDatabase::new("sync-normal-check");
    let db_f = TestDatabase::new("sync-full-check");
    let s1 = SqliteStore::open(db_n.path()).unwrap();
    assert_eq!(s1.synchronous_mode().unwrap(), 1);
    drop(s1);
    let s2 = SqliteStore::open_with_sync(db_f.path(), true).unwrap();
    assert_eq!(s2.synchronous_mode().unwrap(), 2);
    drop(s2);
}
