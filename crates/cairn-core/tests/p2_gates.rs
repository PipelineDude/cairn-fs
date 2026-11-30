// P2 regression gates:
//  #20 mknod normalizes a bare perm mode (no S_IFMT) to a visible regular inode.
//  #21 symlink rejects targets > PATH_MAX at creation (ENAMETOOLONG).
//  #24 merkle_root_consistent(&[]) returns the zero root instead of panicking.
//  #26 symlink inline-write failure rolls back the dangling dentry + inode.

use cairn_core::CairnEngine;
use cairn_core::types::*;
use dashmap::DashMap;
use lru::LruCache;
use std::ffi::OsStr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tempfile::TempDir;
use tokio::sync::Mutex;

async fn setup_engine() -> (CairnEngine, TempDir) {
    let temp_dir = tempfile::tempdir().unwrap();
    let pub_path = temp_dir.path().join("pub.pem");
    let priv_path = temp_dir.path().join("priv.pem");
    use age::secrecy::ExposeSecret;
    let identity = age::x25519::Identity::generate();
    let priv_key_val = identity.to_string().expose_secret().to_string();
    let pub_key_str = identity.to_public().to_string();
    std::fs::write(&pub_path, pub_key_str).unwrap();
    std::fs::write(&priv_path, priv_key_val).unwrap();
    // file-backed DB (like production) — a pooled `:memory:` SQLite DB is
    // per-connection, so the r2d2 pool hands out separate empty databases and
    // many-op tests intermittently hit a fresh one (mknod EIO, flaky suite).
    let db_path = temp_dir.path().join("test.db");
    let db = Arc::new(cairn_index::Db::new(db_path.to_str().unwrap(), None).unwrap());
    let cache_dir = temp_dir.path().join("cache").to_string_lossy().to_string();
    std::fs::create_dir_all(&cache_dir).unwrap();
    let crypto_ctx = cairn_seal::CryptoCtx::new(
        pub_path.to_str().unwrap(),
        Some(priv_path.to_str().unwrap()),
        3,
        10,
        "zstd".to_string(),
        "chacha20".to_string(),
        None,
        true,
        1024,
    )
    .unwrap();
    let store = Arc::new(cairn_store::CairnStore::new(
        cache_dir.clone(),
        vec![],
        None,
    ));
    let engine = CairnEngine {
        db,
        cache_dir,
        crypto: Arc::new(crypto_ctx),
        store,
        op: None,
        operators: vec![],
        raid_mode: "1".to_string(),
        skip_read_verify: false,
        force_remote_read: false,
        async_upload: false,
        auto_heal: false,
        write_buffers: Arc::new(dashmap::DashMap::new()),
        last_index_hash: Default::default(),
        no_comp_ext: vec!["jpg".to_string(), "zip".to_string()],
        write_locks: DashMap::new(),
        open_files: std::sync::Arc::new(dashmap::DashMap::new()),
        decrypted_chunk_cache: Arc::new(Mutex::new(LruCache::new(
            std::num::NonZeroUsize::new(100).unwrap(),
        ))),
        global_write_buffer_bytes: Arc::new(AtomicUsize::new(0)),
        chunk_cache_bytes: Arc::new(AtomicUsize::new(0)),
        write_buffer_inode_max: cairn_core::DEFAULT_WRITE_BUFFER_INODE_MAX,
        write_buffer_global_max: cairn_core::DEFAULT_WRITE_BUFFER_GLOBAL_MAX,
        chunk_cache_max_bytes: cairn_core::DEFAULT_CHUNK_CACHE_MAX_BYTES,
        max_write: cairn_core::DEFAULT_MAX_WRITE,
        max_file_size: cairn_core::DEFAULT_MAX_FILE_SIZE,
        backup_stats: std::sync::Arc::new(cairn_core::BackupStats::new()),
        meta_cache: std::sync::Arc::new(dashmap::DashMap::new()),
        gc_running: std::sync::Arc::new(tokio::sync::Mutex::new(())),
    };
    engine.init(Request::default()).await.unwrap();
    (engine, temp_dir)
}

/// #20: a bare perm mode with no S_IFMT bits is normalized so the resulting
/// inode carries S_IFREG and stays visible to list/verify/gc.
#[tokio::test]
async fn p2_20_mknod_mode_normalized() {
    let (engine, _dir) = setup_engine().await;
    let req = Request::default();
    let r = engine
        .mknod(req.clone(), 1, OsStr::new("m.bin"), 0o644, 0)
        .await
        .unwrap();
    let row = engine
        .db
        .get_inode(r.attr.ino)
        .unwrap()
        .expect("inode exists");
    assert_eq!(row.0 & libc::S_IFMT, libc::S_IFREG, "bare perm must normalize to S_IFREG");
}

/// #21: a symlink target longer than PATH_MAX is rejected at creation with
/// ENAMETOOLONG, so an unreadable symlink can never be planted.
#[tokio::test]
async fn p2_21_symlink_target_path_max() {
    let (engine, _dir) = setup_engine().await;
    let req = Request::default();
    let target = "a".repeat(5000);
    let res = engine
        .symlink(req.clone(), 1, OsStr::new("lnk"), OsStr::new(&target))
        .await;
    assert!(
        res.as_ref().unwrap_err().raw_os_error() == Some(libc::ENAMETOOLONG),
        "expected ENAMETOOLONG, got {:?}",
        res
    );
    // nothing was planted on the rollback.
    assert!(
        engine.db.get_dentry_inode(1, "lnk").unwrap().is_none(),
        "dangling dentry must not remain after a rejected symlink"
    );
}

/// #24: an empty leaf set returns the zero root (the "no leaves" sentinel) and
/// does not panic; two leaves still produce a nonzero root.
#[tokio::test]
async fn p2_24_merkle_empty_no_panic() {
    let empty = cairn_core::hashing::merkle_root_consistent(&[]);
    assert_eq!(empty, [0u8; 32], "empty input must return the zero root");
    let two = cairn_core::hashing::merkle_root_consistent(&[[1u8; 32], [2u8; 32]]);
    assert_ne!(two, [0u8; 32], "two leaves must not produce a zero root");
}

/// #26 happy-path sanity: a normal (short, inline) symlink round-trips and the
/// created dentry + inode are consistent (no dangling dentry). A real SQLite
/// write failure is not injectable from an integration test, so the rollback's
/// error detection is pinned unit-side by `p2_26_task_db_error_is_not_success`
/// (a DB error inside spawn_blocking must not look like success).
#[tokio::test]
async fn p2_26_symlink_rollback() {
    let (engine, _dir) = setup_engine().await;
    let req = Request::default();
    let r = engine
        .symlink(req.clone(), 1, OsStr::new("good"), OsStr::new("/tmp/target"))
        .await
        .unwrap();
    let d = engine
        .db
        .get_dentry_inode(1, "good")
        .unwrap()
        .expect("dentry exists");
    assert_eq!(d, r.attr.ino, "dentry must point at the symlink inode");
    let row = engine.db.get_inode(r.attr.ino).unwrap().expect("inode exists");
    assert_eq!(row.0 & libc::S_IFMT, libc::S_IFLNK, "inode must be a symlink");
    let back = engine.readlink(req.clone(), r.attr.ino).await.unwrap();
    assert_eq!(back, b"/tmp/target".to_vec(), "readlink must return the target");
}
