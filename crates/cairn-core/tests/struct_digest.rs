//! /#16 regressions: key-independent layout
//! binding (struct digest) + explicit digest_status lifecycle.

use std::ffi::OsStr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use cairn_core::types::*;
use cairn_core::CairnEngine;
use dashmap::DashMap;
use lru::LruCache;
use tempfile::TempDir;
use tokio::sync::Mutex;

async fn setup_engine() -> (CairnEngine, TempDir) {
    let temp_dir = tempfile::tempdir().unwrap();
    let pub_path = temp_dir.path().join("pub.pem");
    let priv_path = temp_dir.path().join("priv.pem");

        // Hybrid ML-KEM-768 + X25519 keypair (mirrors gen_keys::cmd_gen; the
        // legacy age-X25519 path was removed).
        use ml_kem::{EncodedSizeUser, KemCore};
        use rand::RngCore;
        let mut hy_rng = rand::rngs::OsRng;
        let (hy_dk, hy_ek) = ml_kem::MlKem768::generate(&mut hy_rng);
        let mut hy_xs = [0u8; 32];
        hy_rng.fill_bytes(&mut hy_xs);
        let hy_xp = x25519_dalek::x25519(hy_xs, x25519_dalek::X25519_BASEPOINT_BYTES);
        let priv_key_val = format!(
            "cairn-pq-v1\n{}\n{}\n",
            hex::encode(hy_xs),
            hex::encode(hy_dk.as_bytes().as_slice())
        );
        let pub_key_str = format!(
            "cairn-pq-v1\n{}\n{}\n",
            hex::encode(hy_xp),
            hex::encode(hy_ek.as_bytes().as_slice())
        );
    std::fs::write(&pub_path, pub_key_str).unwrap();
    std::fs::write(&priv_path, priv_key_val.to_string()).unwrap();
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
    let store = Arc::new(cairn_store::CairnStore::new(cache_dir.clone(), vec![], None));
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
        write_buffers: Arc::new(DashMap::new()),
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
        backup_stats: Arc::new(cairn_core::BackupStats::new()),
        meta_cache: Arc::new(DashMap::new()),
        gc_running: Arc::new(Mutex::new(())),
    };
    engine.init(Request::default()).await.unwrap();
    (engine, temp_dir)
}

/// All-zero payload: a deleted chunk row over zeros is INVISIBLE to the 
/// content digest (gaps re-hash as zeros) — exactly the audit #41 blind spot.
async fn write_zeros(engine: &CairnEngine, name: &str, len: usize) -> u64 {
    let req = Request::default();
    let (entry, fh, _) = engine
        .create(req.clone(), 1, OsStr::new(name), 0o100644, 0)
        .await
        .unwrap();
    let ino = entry.attr.ino;
    let payload = vec![0u8; len];
    engine
        .write(req.clone(), ino, fh, 0, &payload, 0, 0)
        .await
        .unwrap();
    engine.fsync(req.clone(), ino, 0, false).await.unwrap();
    engine.store_file_digest(ino).await.unwrap();
    ino
}

#[tokio::test]
async fn write_publishes_struct_binding_and_ok_status() {
    let (engine, _t) = setup_engine().await;
    let ino = write_zeros(&engine, "bound.bin", 3_000_000).await;
    assert!(engine.db.get_struct_digest(ino).unwrap().is_some(), "layout bound at write");
    assert_eq!(engine.db.get_digest_status(ino).unwrap(), 1, "digest ok after store_file_digest");
    let res = engine.verify_all().await.unwrap();
    assert_eq!(res, (1, 0, 0), "clean archive verifies fully bound");
}

#[tokio::test]
async fn zero_region_row_loss_without_content_digest_is_caught() {
    // audit #41 (was: verify_all declares a gapped file intact when the content
    // digest is absent). POST-FIX: the struct binding catches it.
    let (engine, _t) = setup_engine().await;
    let ino = write_zeros(&engine, "big.bin", 6_000_000).await;
    let chunks = engine.db.get_file_chunks(ino).unwrap();
    assert!(chunks.len() >= 2, "need a multi-chunk file");
    let clean = engine.verify_all().await.unwrap();
    assert_eq!(clean, (1, 0, 0));
    {
        let conn = engine.db.pool.get().unwrap();
        conn.execute(
            "DELETE FROM file_chunks WHERE inode=?1 AND offset=?2",
            [ino as i64, chunks[0].1 as i64],
        )
        .unwrap();
        // Simulate the pre-fix state where no content digest stands guard.
        conn.execute("UPDATE inodes SET file_digest=NULL WHERE id=?1", [ino])
            .unwrap();
    }
    let after = engine.verify_all().await.unwrap();
    assert!(after.1 >= 1, "row loss must be caught (got {after:?})");
}

#[tokio::test]
async fn pending_digest_files_reported_content_unbound() {
    // an explicit pending state is REPORTED, never silently OK and
    // never compared against a stale digest.
    let (engine, _t) = setup_engine().await;
    let ino = write_zeros(&engine, "pubonly.bin", 3_000_000).await;
    engine.db.mark_digest_pending(ino).unwrap();
    assert_eq!(engine.db.get_digest_status(ino).unwrap(), 2);
    assert!(engine.db.get_file_digest(ino).unwrap().is_none(), "pending drops the stale digest");
    let res = engine.verify_all().await.unwrap();
    assert_eq!(res, (1, 0, 1), "structure verified, content binding missing => unverified");
}

#[tokio::test]
async fn legacy_blind_spot_then_repair_then_detection() {
    let (engine, _t) = setup_engine().await;
    let ino = write_zeros(&engine, "legacy.bin", 6_000_000).await;
    let chunks = engine.db.get_file_chunks(ino).unwrap();
    assert!(chunks.len() >= 3, "need >=3 chunks");
    {
        let conn = engine.db.pool.get().unwrap();
        // Emulate an archive written before bindings existed...
        conn.execute("UPDATE inodes SET struct_digest=NULL, file_digest=NULL, digest_status=0 WHERE id=?1", [ino]).unwrap();
        // .and already missing one row.
        conn.execute("DELETE FROM file_chunks WHERE inode=?1 AND offset=?2", [ino as i64, chunks[0].1 as i64]).unwrap();
    }
    let blind = engine.verify_all().await.unwrap();
    assert_eq!(blind, (1, 0, 0), "unbound legacy file is the documented blind spot");
    let rebound = engine.db.rebind_all_struct_digests().unwrap();
    assert!(rebound >= 1, "repair binds regular files");
    {
        let conn = engine.db.pool.get().unwrap();
        conn.execute("DELETE FROM file_chunks WHERE inode=?1 AND offset=?2", [ino as i64, chunks[1].1 as i64]).unwrap();
    }
    let caught = engine.verify_all().await.unwrap();
    assert!(caught.1 >= 1, "after --repair-index further row loss is caught (got {caught:?})");
}
