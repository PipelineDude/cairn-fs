//! P2 hardening: overflow-safe GC grace period, plaintext_hash index,
//! busy_timeout from DbTuning (regressions for P2 #22, #29a, #29h).

use cairn_index::{Db, DbTuning};

#[test]
fn gc_grace_period_overflow_returns_error() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Db::new(tmp.path().join("p2.db").to_str().unwrap(), None).unwrap();
    // u64::MAX * 3600 overflows: must be Err, never a panic or a wrapped value.
    assert!(db.get_orphaned_chunks(u64::MAX).is_err());
    // A sane huge-but-legal value still works.
    assert!(db.get_orphaned_chunks(24).is_ok());
}

#[test]
fn plaintext_hash_index_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Db::new(tmp.path().join("p2.db").to_str().unwrap(), None).unwrap();
    let conn = db.pool.get().unwrap();
    let n: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='index' \
             AND name='idx_chunk_index_phash'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1, "idx_chunk_index_phash missing — dedup lookups full-scan");
}

#[test]
fn busy_timeout_from_tuning_is_applied() {
    let tmp = tempfile::tempdir().unwrap();
    let tuning = DbTuning {
        busy_timeout_ms: 4_321,
        ..Default::default()
    };
    let db = Db::new_with_tuning(
        tmp.path().join("p2.db").to_str().unwrap(),
        None,
        &tuning,
    )
    .unwrap();
    let conn = db.pool.get().unwrap();
    let ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap();
    assert_eq!(ms, 4_321, "tuned busy_timeout was overwritten");
}

#[test]
fn busy_timeout_default_is_15000() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Db::new(tmp.path().join("p2.db").to_str().unwrap(), None).unwrap();
    let conn = db.pool.get().unwrap();
    let ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap();
    assert_eq!(ms, 15_000);
}
