// + .
//
// fh is always 0, so two `open()`s on one inode share a single handle.
// The old code dropped the shared `write_buffers` state on the *first*
// `release()`, letting a second still-open writer write into a freshly-recreated
// state (digest-chain loss +, under cloud-storage, a cleared write lock while
// another writer was still active). These tests pin that the first release keeps
// the buffer/resident state for the second handle and that the second release
// (last handle) flushes it.
//
// `read_file_all` reads a point-in-time DB snapshot and never sees bytes
// still resident in the pending write buffer. This overlays them, matching the
// FUSE `read()` path.

use cairn_core::CairnEngine;
use cairn_core::types::*;
use dashmap::DashMap;
use lru::LruCache;
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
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
    std::fs::write(&priv_path, priv_key_val).unwrap();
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
        open_files: std::sync::Arc::new(dashmap::DashMap::new()),
        last_index_hash: Default::default(),
        no_comp_ext: vec!["jpg".to_string(), "zip".to_string()],
        write_locks: DashMap::new(),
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

/// A deterministic ~100 KiB write pattern (independent of the page-cache
/// threshold): byte i is `(i * 31 + 7) & 0xFF`.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect()
}

// the first release() must keep the buffer/resident state alive for the
// still-open second handle (fh==0 means both handles share one slot).
#[tokio::test]
async fn refcount_first_release_keeps_buffer_for_second_handle() {
    let (engine, _dir) = setup_engine().await;
    let req = Request::default();

    let file_name = OsString::from("refcount.bin");
    let reply = engine
        .mknod(req.clone(), 1, &file_name, 0o644, 0)
        .await
        .unwrap();
    let ino = reply.attr.ino;

    // Two opens on the same inode share fh==0.
    engine
        .open(req.clone(), ino, libc::O_RDWR as u32)
        .await
        .unwrap();
    engine
        .open(req.clone(), ino, libc::O_RDWR as u32)
        .await
        .unwrap();
    assert!(
        engine.open_files.get(&ino).is_some(),
        "open() must record the handle in open_files"
    );
    assert_eq!(*engine.open_files.get(&ino).unwrap().value(), (2, 2));

    // Write through ONE of the (shared) handles.
    let data = pattern(1024 * 100);
    let written = engine.write(req.clone(), ino, 0, 0, &data, 0, 0).await.unwrap();
    assert_eq!(written as usize, data.len());

    // Release the FIRST handle: buffer + refcount must survive for the second.
    engine
        .release(req.clone(), ino, 0, libc::O_RDWR as u32, 0, true)
        .await
        .unwrap();
    assert!(
        engine.write_buffers.contains_key(&ino),
        "first release must keep the buffer for the still-open second handle"
    );
    assert_eq!(
        *engine.open_files.get(&ino).unwrap().value(),
        (1, 1),
        "one open + one write-open handle should remain"
    );
    // read() overlays the pending buffer.
    let overlaid = engine.read(req.clone(), ino, 0, 0, data.len() as u32).await.unwrap();
    assert_eq!(overlaid, data, "released buffer must still overlay via read()");

    // Release the SECOND (last) handle: buffer flushes and the slot frees.
    engine
        .release(req.clone(), ino, 0, libc::O_RDWR as u32, 0, true)
        .await
        .unwrap();
    assert!(
        engine.write_buffers.get(&ino).is_none(),
        "last release must drop the buffer"
    );
    assert!(
        engine.open_files.get(&ino).is_none(),
        "last release must drop the open refcount entry"
    );

    // Content is now durable in the DB and matches what was written.
    let read_all = engine.read_file_all(ino).await.unwrap().unwrap();
    assert_eq!(read_all, data, "flushed content must match the written bytes");
    let bytes = engine
        .global_write_buffer_bytes
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(bytes, 0, "global write-buffer byte counter must return to 0");
}

// read_file_all must overlay bytes that are still resident in the write
// buffer but not yet flushed to the DB (before the fix it returned Some([])).
#[tokio::test]
async fn overlay_read_read_file_all_overlays_pending() {
    let (engine, _dir) = setup_engine().await;
    let req = Request::default();

    let file_name = OsString::from("pending.bin");
    let reply = engine
        .mknod(req.clone(), 1, &file_name, 0o644, 0)
        .await
        .unwrap();
    let ino = reply.attr.ino;

    engine
        .open(req.clone(), ino, libc::O_RDWR as u32)
        .await
        .unwrap();

    // Write 4 KiB without fsync/release: it stays in the pending buffer.
    let data = pattern(4 * 1024);
    engine.write(req.clone(), ino, 0, 0, &data, 0, 0).await.unwrap();
    assert!(
        engine.write_buffers.get(&ino).is_some(),
        "un-flushed bytes must be resident in the write buffer"
    );

    // read_file_all overlays the pending buffer even though the DB size is 0.
    let overlaid = engine.read_file_all(ino).await.unwrap();
    assert_eq!(
        overlaid,
        Some(data.clone()),
        "read_file_all must overlay the pending buffer"
    );

    // After fsync the bytes are durable in the DB and read_file_all still returns
    // exactly the same content.
    engine.fsync(req.clone(), ino, 0, false).await.unwrap();
    let after = engine.read_file_all(ino).await.unwrap();
    assert_eq!(after, Some(data), "content must be unchanged after fsync");
}

// Audit follow-up (): the write-open count must decrement ONLY when a
// write handle is released. Releasing a read-only handle while a writer is
// still open used to zero the count, so the live writer lost the cloud
// write-lock — the exact invariant the refcount exists to protect.
#[tokio::test]
async fn audit_release_read_handle_keeps_write_count() {
    let (engine, _dir) = setup_engine().await;
    let req = Request::default();
    let file_name = OsString::from("mixed.bin");
    let reply = engine
        .mknod(req.clone(), 1, &file_name, 0o644, 0)
        .await
        .unwrap();
    let ino = reply.attr.ino;

    engine
        .open(req.clone(), ino, libc::O_RDONLY as u32)
        .await
        .unwrap();
    engine
        .open(req.clone(), ino, libc::O_RDWR as u32)
        .await
        .unwrap();
    assert_eq!(
        *engine.open_files.get(&ino).unwrap().value(),
        (2, 1),
        "one read + one write handle"
    );

    // Release the READ handle; the write handle is still open.
    engine
        .release(req.clone(), ino, 0, libc::O_RDONLY as u32, 0, false)
        .await
        .unwrap();
    assert_eq!(
        *engine.open_files.get(&ino).unwrap().value(),
        (1, 1),
        "releasing a read handle must NOT decrement write_open_count"
    );

    // Release the write handle (last): the slot disappears.
    engine
        .release(req.clone(), ino, 0, libc::O_RDWR as u32, 0, false)
        .await
        .unwrap();
    assert!(
        engine.open_files.get(&ino).is_none(),
        "the last release must drop the open refcount slot"
    );
}
