#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

// Real-coverage target for dentry-name validation (P2: the old target only
// did String::from_utf8_lossy and called nothing).
//
// Production validator: `is_dentry_name_safe` (crates/cairn-core/src/lib.rs:526)
// is a PRIVATE free function — unreachable from an external crate, and other
// crates must not be modified here. The closest public entry point that runs
// the check on attacker-influenced names is `CairnEngine::extract_all`
// (cairn-core:5227): it lists every dentry, resolves the name via
// `resolve_dentry_name` (cairn-core:1001 — a pure pass-through in normal
// archives) and calls `is_dentry_name_safe` before touching the path
// (cairn-core:5293; same policy in the extract_single_file/extract_matching
// path at cairn-core:5616).
//
// Each iteration therefore: fresh on-disk SQLite index -> insert a regular
// file inode + dentry under the root inode with the fuzzer name stored
// verbatim (`insert_inode_with_dentry`, crates/cairn-index/src/lib.rs:759) ->
// run `extract_all` into a scratch dir. Unsafe names are rejected/counted by
// the production validator before any filesystem effect; safe names
// materialize an empty regular file inside the scratch dir only.

static SETUP: OnceLock<(cairn_core::CairnEngine, tokio::runtime::Runtime)> = OnceLock::new();
static ITER: AtomicU64 = AtomicU64::new(0);

fn setup() -> &'static (cairn_core::CairnEngine, tokio::runtime::Runtime) {
    SETUP.get_or_init(|| {
        let db = cairn_index::Db::new(":memory:", None).expect("fuzz: base index");
        let crypto = std::sync::Arc::new(
            cairn_seal::CryptoCtx::new_symmetric(
                1,
                90,
                "zstd".to_string(),
                "xchacha20poly1305".to_string(),
                None,
                false,
                64,
                secrecy::SecretString::from("cairn-fuzz-symmetric".to_string()),
                None,
            )
            .expect("fuzz: symmetric CryptoCtx"),
        );
        let engine = cairn_core::CairnEngine::new_readonly(db, crypto, String::new(), Vec::new());
        (engine, tokio::runtime::Runtime::new().expect("fuzz: tokio runtime"))
    })
}

fuzz_target!(|data: &[u8]| {
    // NAME_MAX-scale cap: a dentry component, not a path.
    if data.len() > 4096 {
        return;
    }
    let (base, rt) = setup();
    let n = ITER.fetch_add(1, Ordering::Relaxed);
    let scratch = std::env::temp_dir().join(format!("cairn-fuzz-dentry-{}", std::process::id()));
    if std::fs::create_dir_all(&scratch).is_err() {
        return;
    }
    let db_rel = format!("idx-{n}.db");
    let db_path = scratch.join(&db_rel);
    let dest = scratch.join(format!("out-{n}"));
    // SQLite binds UTF-8 text: only embedded NULs are neutralized; '/', '.',
    // '..', control bytes and overlong sequences — exactly what the validator
    // must reject — are passed through verbatim.
    let name: String = String::from_utf8_lossy(data).replace('\0', "\u{FFFD}");
    let db = match cairn_index::Db::new(db_path.to_string_lossy().as_ref(), None) {
        Ok(db) => db,
        Err(_) => return,
    };
    if db
        .insert_inode_with_dentry(
            0o100_644, // S_IFREG | 0644
            cairn_index::current_uid(),
            cairn_index::current_gid(),
            0,    // size
            1,    // nlink
            0,    // rdev
            1,    // parent inode: root
            &name,
            None, // name_enc: normal archive -> pass-through
        )
        .is_err()
    {
        let _ = std::fs::remove_file(&db_path);
        return;
    }
    let engine = base.new_from_db(db);
    // Production entry: extract_all reads the dentry back and validates the
    // name (is_dentry_name_safe at cairn-core:5293) before any path use.
    let _ = rt.block_on(engine.extract_all(dest.to_string_lossy().as_ref(), false));
    let _ = std::fs::remove_dir_all(&dest);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(scratch.join(format!("{db_rel}-wal")));
    let _ = std::fs::remove_file(scratch.join(format!("{db_rel}-shm")));
});
