// P2 #29 (J2): equivalence guard for the get_orphaned_chunks single-SQL rewrite.
//
// Mandatory equivalence protocol: this pins the EXACT output set of the CURRENT
// implementation across every axis the function decides on. Run against the OLD
// code first and pin the actual set as `EXPECTED`; then apply the rewrite and
// re-run — the set must be identical (identical semantics).
//
// Fixture (grace_period_hours = 24 -> grace_secs = 86400; thresholds chosen far
// from the grace boundary so strftime('%s','now') skew between the two runs
// cannot flip any decision):
//   (a) orp_old  : only in chunk_index, age ~100000s > grace, unreferenced, not queued -> ORPHAN
//   (b) live_ref : referenced by the LIVE file_chunks tree, old                       -> NOT orphan
//   (c) snap_pin : old, not in live tree, but pinned by a frozen snapshot (db_data.file_chunks)
//                  -> the CURRENT function ignores snapshots, so it IS an orphan.
//                  (If a rewrite wrongly adds snapshot exclusion this fixture fails.)
//   (d) young    : age ~100s < grace, unreferenced                                    -> NOT orphan
//   (e) queued   : old, unreferenced, but in upload_queue (upload pin)                 -> NOT orphan
use cairn_index::Db;

// Build a standalone archive-DB blob whose file_chunks pins snap_pin, then store
// it as a snapshot in the live db so snap_pin is genuinely snapshot-pinned.
fn make_snapshot_pinning(db: &Db, blob_path: &std::path::Path) {
    {
        let conn = rusqlite::Connection::open(blob_path).unwrap();
        conn.execute(
            "CREATE TABLE file_chunks (inode INTEGER NOT NULL, offset INTEGER NOT NULL, \
             object_id TEXT NOT NULL, plain_len INTEGER NOT NULL, comp_type INTEGER NOT NULL, \
             PRIMARY KEY (inode, offset))",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO file_chunks (inode, offset, object_id, plain_len, comp_type) \
             VALUES (1, 0, 'snap_pin', 0, 0)",
            [],
        )
        .unwrap();
    }
    let blob = std::fs::read(blob_path).unwrap();
    db.pool.get().unwrap().execute(
        "INSERT INTO snapshots (name, timestamp, db_data, tree_root) VALUES ('equiv-snap', 1700000000, ?1, NULL)",
        rusqlite::params![blob],
    )
    .unwrap();
}

fn build_fixture(db: &Db, blob_path: &std::path::Path) {
    let conn = db.pool.get().unwrap();
    // (a) old, unreferenced, not queued -> orphan.
    conn.execute(
        "INSERT INTO chunk_index (object_id, plaintext_hash, sym_key, created_at) \
         VALUES ('orp_old', 'ph-orp-old', ?1, strftime('%s','now') - 100000)",
        rusqlite::params![vec![0u8; 8]],
    )
    .unwrap();
    // (b) old but referenced by the live tree -> not orphan.
    conn.execute(
        "INSERT INTO chunk_index (object_id, plaintext_hash, sym_key, created_at) \
         VALUES ('live_ref', 'ph-live', ?1, strftime('%s','now') - 100000)",
        rusqlite::params![vec![0u8; 8]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO file_chunks (inode, offset, object_id, plain_len, comp_type) \
         VALUES (1, 0, 'live_ref', 0, 0)",
        [],
    )
    .unwrap();
    // (c) old, not in the live tree, but pinned by a frozen snapshot.
    conn.execute(
        "INSERT INTO chunk_index (object_id, plaintext_hash, sym_key, created_at) \
         VALUES ('snap_pin', 'ph-snap', ?1, strftime('%s','now') - 100000)",
        rusqlite::params![vec![0u8; 8]],
    )
    .unwrap();
    make_snapshot_pinning(db, blob_path);
    // (d) younger than grace -> not orphan.
    conn.execute(
        "INSERT INTO chunk_index (object_id, plaintext_hash, sym_key, created_at) \
         VALUES ('young', 'ph-young', ?1, strftime('%s','now') - 100)",
        rusqlite::params![vec![0u8; 8]],
    )
    .unwrap();
    // (e) old, unreferenced, but queued for upload -> not orphan.
    conn.execute(
        "INSERT INTO chunk_index (object_id, plaintext_hash, sym_key, created_at) \
         VALUES ('queued', 'ph-queued', ?1, strftime('%s','now') - 100000)",
        rusqlite::params![vec![0u8; 8]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO upload_queue (hash_key, added_at) VALUES ('queued', 1700000000)",
        [],
    )
    .unwrap();
    let _ = blob_path; // keep lints quiet
}

#[test]
fn p2_29_orphan_equiv_pins_current_behavior() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Db::new(tmp.path().join("p2_29.db").to_str().unwrap(), None).unwrap();
    let blob_path = tmp.path().join("p2_29_snap_src.db");
    build_fixture(&db, &blob_path);
    let got: std::collections::BTreeSet<String> =
        db.get_orphaned_chunks(24).unwrap().into_iter().collect();
    println!("P2 #29 pinned orphan set: {:?}", got);
    let expected: std::collections::BTreeSet<String> =
        ["orp_old".to_string(), "snap_pin".to_string()].into_iter().collect();
    assert_eq!(got, expected, "get_orphaned_chunks semantics changed");
}
