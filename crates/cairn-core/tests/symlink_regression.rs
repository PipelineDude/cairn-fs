// P0 regression: resolve_path must preserve the path tail after a symlink
// (absolute and relative) and walk symlink chains correctly.
use cairn_core::types::*;
use cairn_core::vfs::Vfs;
use cairn_core::CairnEngine;
use dashmap::DashMap;
use lru::LruCache;
use std::ffi::{OsStr, OsString};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tempfile::TempDir;
use tokio::sync::Mutex;

async fn setup_vfs() -> (Vfs, TempDir) {
    let temp_dir = tempfile::tempdir().unwrap();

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
    let pub_path = temp_dir.path().join("pub.pem");
    let priv_path = temp_dir.path().join("priv.pem");
    std::fs::write(&pub_path, pub_key_str).unwrap();
    std::fs::write(&priv_path, priv_key_val).unwrap();
    let db_path = temp_dir.path().join("test.db");
    let db = Arc::new(cairn_index::Db::new(db_path.to_str().unwrap(), None).unwrap());
    let cache_dir = temp_dir.path().join("cache").to_string_lossy().to_string();
    std::fs::create_dir_all(&cache_dir).unwrap();
    let crypto = cairn_seal::CryptoCtx::new(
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
        crypto: Arc::new(crypto),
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
        no_comp_ext: vec!["jpg".to_string()],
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
        meta_cache: Arc::new(dashmap::DashMap::new()),
        gc_running: Arc::new(tokio::sync::Mutex::new(())),
    };
    let req = Request::default();
    engine.init(req).await.unwrap();
    let vfs = Vfs::from_engine(Arc::new(engine));
    (vfs, temp_dir)
}

const INNER: &[u8] = b"nested file contents";

#[tokio::test]
async fn resolve_path_keeps_tail_after_symlink() {
    let (vfs, _t) = setup_vfs().await;
    let req = Request::default();
    let e = vfs.engine();
    let sub = e
        .mkdir(req.clone(), 1, &OsString::from("sub"), 0o755, 0)
        .await
        .unwrap()
        .attr
        .ino;
    let inner = e
        .mknod(req.clone(), sub, OsStr::new("inner.txt"), 0o100644, 0)
        .await
        .unwrap()
        .attr
        .ino;
    e.write(req.clone(), inner, 0, 0, INNER, 0, 0).await.unwrap();
    e.fsync(req.clone(), inner, 0, false).await.unwrap();

    // absolute symlink /abs -> /sub
    e.symlink(req.clone(), 1, OsStr::new("abs"), OsStr::new("/sub"))
        .await
        .unwrap();
    // relative symlink /rel -> sub
    e.symlink(req.clone(), 1, OsStr::new("rel"), OsStr::new("sub"))
        .await
        .unwrap();

    let a = vfs.resolve_path("/abs/inner.txt").await.unwrap();
    let r = vfs.resolve_path("/rel/inner.txt").await.unwrap();
    assert_eq!(a, Some(inner), "absolute: the path tail after the symlink was dropped");
    assert_eq!(r, Some(inner), "relative: the path tail after the symlink looped");

    // chain /chain -> link2 -> /sub
    e.symlink(req.clone(), 1, OsStr::new("link2"), OsStr::new("/abs"))
        .await
        .unwrap();
    e.symlink(req.clone(), 1, OsStr::new("chain"), OsStr::new("link2"))
        .await
        .unwrap();
    let c = vfs.resolve_path("/chain/inner.txt").await.unwrap();
    assert_eq!(c, Some(inner), "symlink chain with a tail");

    // symlink straight to a file
    e.symlink(req.clone(), 1, OsStr::new("fl"), OsStr::new("/sub/inner.txt"))
        .await
        .unwrap();
    let f = vfs.resolve_path("/fl").await.unwrap();
    assert_eq!(f, Some(inner));
    let data = vfs.read_file(f.unwrap()).await.unwrap();
    assert_eq!(data, INNER);
}
