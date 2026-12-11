// export_snapshot_bundle must not leave a temp residue.
//
// On success the destination file exists and the archive dir (the bundle
// parent) has no leftover `.cairn-export-*` / `*.tmp*` files: we compare the
// directory listing before and after the export. The regression is the old
// `temp.keep()` before rename, which detached the TempDir RAII guard so a
// failed publish (or any post-keep error) left the temp tree behind.
use std::ffi::OsStr;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use cairn_core::types::*;
use cairn_core::{BackupStats, CairnEngine};

use cairn_index::Db;
use dashmap::DashMap;
use lru::LruCache;
use tokio::sync::Mutex;

async fn setup_engine() -> (CairnEngine, tempfile::TempDir) {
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
    let db = Arc::new(Db::new(db_path.to_str().unwrap(), None).unwrap());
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
        backup_stats: Arc::new(BackupStats::new()),
        meta_cache: std::sync::Arc::new(dashmap::DashMap::new()),
        gc_running: Arc::new(Mutex::new(())),
    };
    engine.init(Request::default()).await.unwrap();
    (engine, temp_dir)
}

async fn make_file(engine: &CairnEngine, name: &str, payload: &[u8]) {
    let req = Request::default();
    let (entry, fh, _) = engine
        .create(req.clone(), 1, OsStr::new(name), 0o100644, 0)
        .await
        .unwrap();
    engine
        .write(req.clone(), entry.attr.ino, fh, 0, payload, 0, 0)
        .await
        .unwrap();
    engine
        .flush_range(entry.attr.ino, 0, payload)
        .await
        .unwrap();
    engine
        .release(req.clone(), entry.attr.ino, fh, 0, 0, true)
        .await
        .unwrap();
}

fn list_archive_entries(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
    let mut s = std::collections::BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            s.insert(e.file_name().to_string_lossy().into_owned());
        }
    }
    s
}

// temp-utechka: after a successful export the only new entry in the archive
// dir is the bundle itself; no `.cairn-export-*` / `*.tmp*` leftovers.
#[tokio::test]
async fn export_snapshot_bundle_leaves_no_temp_residue() {
    let (engine, dir) = setup_engine().await;
    make_file(&engine, "j1.bin", &vec![0x42u8; 30_000]).await;
    engine.db.create_snapshot("portable").unwrap();
    let id = engine.db.list_snapshots().unwrap()[0].0;

    let dest = dir.path().join("bundle");
    let parent = dest.parent().unwrap().to_path_buf();
    let before = list_archive_entries(&parent);

    engine.export_snapshot_bundle(id, &dest).await.unwrap();

    assert!(
        dest.is_dir(),
        "bundle is published as a directory at {dest:?}"
    );
    let after = list_archive_entries(&parent);
    let new_entries: Vec<String> = after
        .iter()
        .filter(|x| !before.contains(*x))
        .cloned()
        .collect();
    assert_eq!(
        new_entries,
        vec![dest.file_name().unwrap().to_string_lossy().into_owned()],
        "only the bundle should appear; temp residue present: {:?}",
        new_entries
    );

    // Explicit sweep for any temp-style prefix/suffix anywhere in the dir.
    let temps: Vec<String> = list_archive_entries(&parent)
        .iter()
        .filter(|n| n.contains(".cairn-export-") || n.ends_with(".tmp"))
        .cloned()
        .collect();
    assert!(temps.is_empty(), "temp residue in archive dir: {:?}", temps);
}

// Fail path that exercises the exact leak window: force rename(2) to fail AFTER
// the temp tree is fully built, then assert the TempDir guard still removes it.
// A path component longer than Linux NAME_MAX (255) makes rename fail with
// ENANTOOOLONG deterministically; Path::exists() treats such a name as "not
// exists", and create_dir_all(parent) is unaffected, so we reach the rename
// with a complete temp tree. The old `temp.keep()` before rename leaked here;
// the fix keeps the guard alive so drop() cleans up.
#[tokio::test]
async fn export_snapshot_bundle_cleans_temp_on_rename_failure() {
    let (engine, dir) = setup_engine().await;
    make_file(&engine, "j1fail.bin", &vec![0x44u8; 30_000]).await;
    engine.db.create_snapshot("portable").unwrap();
    let id = engine.db.list_snapshots().unwrap()[0].0;

    let parent = dir.path().to_path_buf();
    let long_name: String = "x".repeat(300);
    let dest = parent.join(&long_name);
    assert!(!dest.exists(), "sanity: too-long name should read as not-exists");

    let _before = list_archive_entries(&parent);
    let res = engine.export_snapshot_bundle(id, &dest).await;
    assert!(res.is_err(), "rename over NAME_MAX must fail: {res:?}");

    let after = list_archive_entries(&parent);
    let residue: Vec<String> = after
        .iter()
        .filter(|n| n.contains(".cairn-export-") || n.ends_with(".tmp"))
        .cloned()
        .collect();
    assert!(
        residue.is_empty(),
        "temp residue after failed rename: {:?}",
        residue
    );
    let before_set: std::collections::BTreeSet<&String> = _before.iter().collect();
    let left_behind: Vec<&String> = after
        .iter()
        .filter(|n| !before_set.contains(*n) && !n.contains(".cairn-export-"))
        .collect();
    assert!(
        left_behind.is_empty(),
        "failed publish left entries behind: {:?}",
        left_behind
    );
}
