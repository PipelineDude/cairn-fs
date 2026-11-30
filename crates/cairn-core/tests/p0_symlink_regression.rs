// P0 regression: resolve_path должен сохранять хвост пути после симлинка
// (абсолютного и относительного) и корректно проходить цепочки.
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
    use age::secrecy::ExposeSecret;
    let identity = age::x25519::Identity::generate();
    let pub_path = temp_dir.path().join("pub.pem");
    let priv_path = temp_dir.path().join("priv.pem");
    std::fs::write(&pub_path, identity.to_public().to_string()).unwrap();
    std::fs::write(&priv_path, identity.to_string().expose_secret()).unwrap();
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

    // абсолютный симлинк /abs -> /sub
    e.symlink(req.clone(), 1, OsStr::new("abs"), OsStr::new("/sub"))
        .await
        .unwrap();
    // относительный симлинк /rel -> sub
    e.symlink(req.clone(), 1, OsStr::new("rel"), OsStr::new("sub"))
        .await
        .unwrap();

    // --- временный зонд для отладки relative-ветки ---
    let root_dl = vfs.engine().db.list_dentries(1).unwrap();
    eprintln!("PROBE root dentries: {root_dl:?}");
    let rel_ino = vfs.resolve_path("/rel").await.unwrap();
    eprintln!("PROBE resolve(/rel) = {rel_ino:?}");
    if let Some(ri) = rel_ino {
        let mode = vfs.engine().db.get_inode(ri).unwrap();
        eprintln!("PROBE /rel inode = {mode:?}");
        let t = vfs.readlink(ri).await;
        eprintln!("PROBE /rel target = {:?}", t.as_ref().map(|v| String::from_utf8_lossy(v).into_owned()));
        let dl = vfs.engine().db.list_dentries(3).unwrap();
        eprintln!("PROBE dentries(sub=3): {dl:?}");
    }
    let a = vfs.resolve_path("/abs/inner.txt").await.unwrap();
    let r = vfs.resolve_path("/rel/inner.txt").await.unwrap();
    assert_eq!(a, Some(inner), "абсолютный: хвост после симлинка терялся");
    assert_eq!(r, Some(inner), "относительный: хвост после симлинка зацикливался");

    // цепочка /chain -> link2 -> /sub
    e.symlink(req.clone(), 1, OsStr::new("link2"), OsStr::new("/abs"))
        .await
        .unwrap();
    e.symlink(req.clone(), 1, OsStr::new("chain"), OsStr::new("link2"))
        .await
        .unwrap();
    let c = vfs.resolve_path("/chain/inner.txt").await.unwrap();
    assert_eq!(c, Some(inner), "цепочка симлинков с хвостом");

    // симлинк прямо на файл
    e.symlink(req.clone(), 1, OsStr::new("fl"), OsStr::new("/sub/inner.txt"))
        .await
        .unwrap();
    let f = vfs.resolve_path("/fl").await.unwrap();
    assert_eq!(f, Some(inner));
    let data = vfs.read_file(f.unwrap()).await.unwrap();
    assert_eq!(data, INNER);
}
