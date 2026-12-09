// P0 regression: recursive directory removal (atomic_unlink enforce=false →
// delete_inode_recursive_internal) must NOT touch EXTERNAL hardlinks to
// files inside the tree: the dentry, inode, nlink and chunks must survive.
use cairn_index::Db;
use tempfile::TempDir;

fn setup() -> (Db, TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let db = Db::new(tmp.path().join("test.db").to_str().unwrap(), None).unwrap();
    (db, tmp)
}

#[test]
fn recursive_dir_delete_preserves_external_hardlink() {
    let (db, _t) = setup();
    {
        let conn = db.pool.get().unwrap();
        conn.execute(
            "INSERT INTO inodes (id, mode, uid, gid, mtime_sec, mtime_nsec, size, nlink, rdev) VALUES (2, 16877, 0, 0, 0, 0, 0, 2, 0)",
            [],
        )
        .unwrap(); // dir /d
        conn.execute(
            "INSERT INTO inodes (id, mode, uid, gid, mtime_sec, mtime_nsec, size, nlink, rdev) VALUES (3, 33188, 0, 0, 0, 0, 4, 2, 0)",
            [],
        )
        .unwrap(); // file, nlink=2 (hardlink)
        conn.execute("INSERT INTO dentries (parent_inode, name, inode_id) VALUES (1, 'd', 2)", [])
            .unwrap();
        conn.execute("INSERT INTO dentries (parent_inode, name, inode_id) VALUES (2, 'f', 3)", [])
            .unwrap();
        conn.execute("INSERT INTO dentries (parent_inode, name, inode_id) VALUES (1, 'hl', 3)", [])
            .unwrap();
        conn.execute("INSERT INTO chunk_index (object_id, plaintext_hash, sym_key) VALUES ('aa', 'aa', X'00')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO file_chunks (inode, offset, object_id, plain_len, comp_type) VALUES (3, 0, 'aa', 4, 0)",
            [],
        )
        .unwrap();
    }

    db.atomic_unlink(1, "d", false).unwrap();

    let conn = db.pool.get().unwrap();
    let d_left: i64 = conn
        .query_row("SELECT COUNT(*) FROM dentries WHERE parent_inode=1 AND name='d'", [], |r| r.get(0))
        .unwrap();
    let hl_left: i64 = conn
        .query_row("SELECT COUNT(*) FROM dentries WHERE parent_inode=1 AND name='hl'", [], |r| r.get(0))
        .unwrap();
    let inode_left: i64 = conn
        .query_row("SELECT COUNT(*) FROM inodes WHERE id=3", [], |r| r.get(0))
        .unwrap();
    let nlink: i64 = conn.query_row("SELECT nlink FROM inodes WHERE id=3", [], |r| r.get(0)).unwrap();
    let chunks: i64 = conn
        .query_row("SELECT COUNT(*) FROM file_chunks WHERE inode=3", [], |r| r.get(0))
        .unwrap();
    drop(conn);
    let fc = db.get_file_chunks(3).unwrap();

    assert_eq!(d_left, 0, "the directory dentry was removed");
    assert_eq!(hl_left, 1, "the EXTERNAL hardlink must survive");
    assert_eq!(inode_left, 1, "the inode must survive (nlink>0)");
    assert_eq!(nlink, 1, "nlink decremented by 1");
    assert_eq!(chunks, 1, "the hardlink file's chunks must remain");
    assert_eq!(fc.len(), 1);
}
