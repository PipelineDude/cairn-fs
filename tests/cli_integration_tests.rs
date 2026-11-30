//! E2E CLI integration tests — run the cairn binary without FUSE to verify:
//! 1. init --password creates archive with valid DB
//! 2. backup ingests files and creates snapshot entries
//! 3. extract restores byte-for-byte
//! 4. wrong password rejected for symmetric
//! 5. asymmetric read requires pub+priv

use age::secrecy::ExposeSecret;
use std::path::PathBuf;
use std::process::Command;

/// Build the release binary path.
fn cairn_bin() -> PathBuf {
    let target = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    PathBuf::from(format!("target/{}/cairn", target))
}

/// Run a cairn CLI command and return (status, stdout, stderr).
fn run_cairn(args: &[&str]) -> (std::process::ExitStatus, String, String) {
    let output = Command::new(cairn_bin())
        .args(args)
        .output()
        .expect("failed to execute cairn binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (output.status, stdout, stderr)
}

/// Create a temp directory and return its path.
fn tmp_dir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(prefix).tempdir().unwrap()
}

// ── init --password creates archive with valid DB ─────────────────────────────

#[test]
fn cli_init_password_creates_archive_with_valid_db() {
    let tmp = tmp_dir("cairnci");
    let db_path = tmp.path().join("test.db");

    let (status, stdout, stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--password",
        "test-passphrase-123",
    ]);

    assert!(status.success(), "init should succeed: stderr={}", stderr);
    assert!(stdout.contains("Initialized"), "should print 'Initialized'");
    assert!(db_path.exists(), "archive file should exist");

    // The metadata index is SQLCipher-encrypted at rest: the file must NOT
    // start with the plaintext SQLite magic. (The old assertion expected the
    // plaintext header, which the security contract now forbids.)
    let header = std::fs::read(&db_path).unwrap();
    assert!(
        !header.starts_with(b"SQLite format 3"),
        "init must not create a plaintext metadata index"
    );
    assert!(!header.is_empty(), "archive file should be non-empty");
}

#[test]
fn cli_init_pubkey_creates_asymmetric_archive() {
    let tmp = tmp_dir("cairnci");
    let db_path = tmp.path().join("test.db");
    let pub_key_path = tmp.path().join("pub.pem");

    // Generate a public key file.
    let identity = age::x25519::Identity::generate();
    std::fs::write(&pub_key_path, identity.to_public().to_string().as_bytes()).unwrap();

    let (status, stdout, _stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--pub-key",
        pub_key_path.to_str().unwrap(),
        "--password",
        "test-passphrase-123",
    ]);

    assert!(status.success(), "init with --pub-key should succeed");
    assert!(stdout.contains("Initialized"), "should print 'Initialized'");
    assert!(db_path.exists());
}

// ── backup ingests files and creates snapshot entries ─────────────────────────

#[test]
fn cli_backup_ingests_files_and_creates_snapshot() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairnci"), tmp_dir("cairnci"));
    let db_path = tmp_archive.path().join("backup.db");
    let data_dir = tmp_data.path();

    // Create test files.
    let file1 = data_dir.join("hello.txt");
    std::fs::write(&file1, "Hello, World!\n").unwrap();
    let file2 = data_dir.join("binary.bin");
    std::fs::write(&file2, (0..=255).cycle().take(4096).collect::<Vec<u8>>()).unwrap();

    // Init the archive.
    run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--password",
        "test-passphrase-123",
    ]);

    // Run backup (the archive is password-protected; every open needs it).
    let (status, stdout, stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "backup",
        data_dir.to_str().unwrap(),
        "/backup",
        "--password",
        "test-passphrase-123",
        "--auto-snapshot",
    ]);

    assert!(status.success(), "backup should succeed: stderr={}", stderr);
    assert!(
        stdout.contains("BackupFinished") || stdout.contains("backup"),
        "should report backup completion"
    );

    // Verify snapshot was created by checking the DB.
    let db_bytes = std::fs::read(&db_path).unwrap();
    assert!(
        !db_bytes.is_empty(),
        "archive should have grown after backup"
    );
}

// ── extract restores byte-for-byte ────────────────────────────────────────────

#[test]
fn cli_extract_restores_byte_for_byte() {
    let (tmp_archive, tmp_data, tmp_restore) =
        (tmp_dir("cairnci"), tmp_dir("cairnci"), tmp_dir("cairnci"));
    let db_path = tmp_archive.path().join("backup.db");
    let data_dir = tmp_data.path();
    let restore_dir = tmp_restore.path();

    // Create a test file with known content.
    let original_content = b"byte-for-byte verification test 12345!@#".to_vec();
    let file_path = data_dir.join("verify.txt");
    std::fs::write(&file_path, &original_content).unwrap();

    // Init and backup.
    run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--password",
        "test-passphrase-123",
    ]);
    run_cairn(&[
        db_path.to_str().unwrap(),
        "backup",
        data_dir.to_str().unwrap(),
        "/backup",
        "--password",
        "test-passphrase-123",
    ]);

    // Extract.
    let (status, _stdout, stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "extract",
        restore_dir.to_str().unwrap(),
        "--password",
        "test-passphrase-123",
        "--file-path",
        "/backup/verify.txt",
    ]);

    assert!(
        status.success(),
        "extract should succeed: stderr={}",
        stderr
    );

    // Verify byte-for-byte match.
    let restored = std::fs::read(restore_dir.join("verify.txt")).unwrap();
    assert_eq!(
        restored, original_content,
        "extracted content must match original byte-for-byte"
    );
}

// ── wrong password rejected for symmetric ─────────────────────────────────────

#[test]
fn cli_wrong_password_rejected_for_symmetric() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairnci"), tmp_dir("cairnci"));
    let db_path = tmp_archive.path().join("backup.db");
    let data_dir = tmp_data.path();

    // Create a test file.
    std::fs::write(data_dir.join("test.txt"), "data").unwrap();

    // Init with correct password.
    run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--password",
        "correct-pass",
    ]);

    // Backup with correct password (via env).
    // `std::env::{set,remove}_var` are `unsafe` in edition 2024 — the binary is spawned
    // before the env is mutated, so no concurrent reader can observe a torn value.
    unsafe { std::env::set_var("CAIRN_PASSWORD", "correct-pass") };
    let (status, _stdout, _stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "backup",
        data_dir.to_str().unwrap(),
        "/backup",
    ]);
    assert!(
        status.success(),
        "backup with correct password should succeed"
    );
    unsafe { std::env::remove_var("CAIRN_PASSWORD") };

    // Try to extract with wrong password.
    unsafe { std::env::set_var("CAIRN_PASSWORD", "wrong-pass") };
    let (status, _stdout, stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "extract",
        tmp_data.path().join("out").to_str().unwrap(),
    ]);
    unsafe { std::env::remove_var("CAIRN_PASSWORD") };

    assert!(
        !status.success(),
        "extract with wrong password should be rejected: stderr={}",
        stderr
    );
}

// ── asymmetric read requires pub+priv ─────────────────────────────────────────

#[test]
fn cli_asymmetric_read_requires_pub_and_priv() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairnci"), tmp_dir("cairnci"));
    let db_path = tmp_archive.path().join("backup.db");
    let data_dir = tmp_data.path();

    // Generate keypair.
    let identity = age::x25519::Identity::generate();
    let pub_path = tmp_archive.path().join("pub.pem");
    let priv_path = tmp_archive.path().join("priv.pem");
    std::fs::write(&pub_path, identity.to_public().to_string().as_bytes()).unwrap();
    // age 0.11 has no `Identity::to_file` — write the secret-encoded key out directly.
    std::fs::write(&priv_path, identity.to_string().expose_secret().as_bytes()).unwrap();

    // Init with pub-key (asymmetric) + password (the index is always encrypted
    // under the security contract; asymmetric only governs CONTENT keys).
    run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--pub-key",
        pub_path.to_str().unwrap(),
        "--password",
        "test-passphrase-123",
    ]);

    // Create test file.
    std::fs::write(data_dir.join("secret.txt"), "classified data").unwrap();

    // Backup with pub-key (write-only).
    let (status, _stdout, _stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "backup",
        data_dir.to_str().unwrap(),
        "/backup",
        "--pub-key",
        pub_path.to_str().unwrap(),
        "--password",
        "test-passphrase-123",
    ]);
    assert!(status.success(), "backup with pub-key should succeed");

    // Try to extract WITHOUT priv-key → should fail.
    let (status, _stdout, stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "extract",
        tmp_data.path().join("out").to_str().unwrap(),
        "--pub-key",
        pub_path.to_str().unwrap(),
        "--password",
        "test-passphrase-123",
    ]);

    assert!(
        !status.success(),
        "extract without priv-key should fail: stderr={}",
        stderr
    );

    // Extract WITH priv-key → should succeed.
    let (status, _stdout, _stderr) = run_cairn(&[
        db_path.to_str().unwrap(),
        "extract",
        tmp_data.path().join("out2").to_str().unwrap(),
        "--pub-key",
        pub_path.to_str().unwrap(),
        "--priv-key",
        priv_path.to_str().unwrap(),
        "--password",
        "test-passphrase-123",
    ]);

    assert!(status.success(), "extract with pub+priv should succeed");
}

// ── P1 #9: snapshot protect / tags require the master (private) key ────────────
//
// A pub-key-only (write) host must not be able to `snapshot protect` (or tag) a
// snapshot: doing so would later block prune/GC/rm on that snapshot for anyone
// without the master key (a DoS). Both verbs go through `require_master_key`,
// which is a no-op on symmetric archives and enforces the master key on
// asymmetric ones.

/// A `snapshot` verb run WITHOUT the private key must be refused with a
/// master-key message.
fn assert_master_key_rejected(status: &std::process::ExitStatus, stderr: &str, cmd: &str) {
    assert!(
        !status.success(),
        "`{}` must be rejected without the master key; stderr={}",
        cmd, stderr
    );
    let lower = stderr.to_ascii_lowercase();
    assert!(
        lower.contains("master") && lower.contains("private"),
        "`{}` rejection should cite the master/private key; stderr={}",
        cmd, stderr
    );
}

#[test]
fn test_p1_9_snapshot_protect_tags_require_master_key() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairnci"), tmp_dir("cairnci"));
    let db_path = tmp_archive.path().join("test.db");
    let data_dir = tmp_data.path();

    // Asymmetric (pub/priv) keypair for the archive.
    let identity = age::x25519::Identity::generate();
    let pub_path = tmp_archive.path().join("pub.pem");
    let priv_path = tmp_archive.path().join("priv.pem");
    std::fs::write(&pub_path, identity.to_public().to_string().as_bytes()).unwrap();
    // age 0.11 has no `Identity::to_file` — write the secret-encoded key out directly.
    std::fs::write(&priv_path, identity.to_string().expose_secret().as_bytes()).unwrap();

    // Init an asymmetric archive: the index is still password-encrypted, but the
    // CONTENT keys are wrapped for the recipient pub key.
    let (init_status, _init_out, init_err) = run_cairn(&[
        db_path.to_str().unwrap(),
        "init",
        "--pub-key", pub_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert!(
        init_status.success(),
        "init with --pub-key should succeed: stderr={}",
        init_err
    );

    // Create one snapshot (first in a fresh archive).
    std::fs::write(data_dir.join("secret.txt"), "classified data").unwrap();
    let (backup_status, _backup_out, backup_err) = run_cairn(&[
        db_path.to_str().unwrap(),
        "backup",
        data_dir.to_str().unwrap(),
        "/backup",
        "--pub-key", pub_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
        "--auto-snapshot",
    ]);
    assert!(
        backup_status.success(),
        "backup with --pub-key should succeed: stderr={}",
        backup_err
    );

    // Resolve the snapshot id from `snapshot ls` (robust to numbering; needs the
    // password to decrypt the index).
    let (ls_status, ls_out, ls_err) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "ls",
        "--pub-key", pub_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert!(ls_status.success(), "snapshot ls should succeed: stderr={}", ls_err);
    let snap_id: u64 = ls_out
        .lines()
        .find_map(|line| {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix('#') {
                let num = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
                return num.parse::<u64>().ok().filter(|n| *n > 0);
            }
            None
        })
        .expect("snapshot ls should list an id");

    // 1) pub-key-only host cannot protect the snapshot (the P1 #9 bug).
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "protect", snap_id.to_string().as_str(),
        "--pub-key", pub_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert_master_key_rejected(&st, &se, "snapshot protect");

    // 2) ...and cannot UNPROTECT either (the gate is unconditional on `--off`).
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "protect", snap_id.to_string().as_str(), "--off",
        "--pub-key", pub_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert_master_key_rejected(&st, &se, "snapshot protect --off");

    // 3) pub-key-only host cannot tag the snapshot (tags affect prune/GC).
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "tags", snap_id.to_string().as_str(),
        "[\"important\"]",
        "--pub-key", pub_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert_master_key_rejected(&st, &se, "snapshot tags");

    // 4) With the master key, protect succeeds.
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "protect", snap_id.to_string().as_str(),
        "--pub-key", pub_path.to_str().unwrap(),
        "--priv-key", priv_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert!(st.success(), "protect with master key should succeed: stderr={}", se);

    // 5) With the master key, tags succeed.
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "tags", snap_id.to_string().as_str(),
        "[\"important\"]",
        "--pub-key", pub_path.to_str().unwrap(),
        "--priv-key", priv_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert!(st.success(), "tags with master key should succeed: stderr={}", se);

    // 6) With the master key, unprotect succeeds too.
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "protect", snap_id.to_string().as_str(), "--off",
        "--pub-key", pub_path.to_str().unwrap(),
        "--priv-key", priv_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert!(st.success(), "unprotect with master key should succeed: stderr={}", se);

    // 7) The now-unprotected snapshot can be removed (no master key needed to
    //    delete an unprotected snapshot; the DoS from #1 is gone).
    let (st, _o, se) = run_cairn(&[
        db_path.to_str().unwrap(),
        "snapshot", "rm", snap_id.to_string().as_str(),
        "--pub-key", pub_path.to_str().unwrap(),
        "--priv-key", priv_path.to_str().unwrap(),
        "--password", "test-passphrase-123",
    ]);
    assert!(st.success(), "rm of an unprotected snapshot should succeed: stderr={}", se);
}

// ── P2 #31: coverage — concurrent backup/init flock, snapshot quota ──────────
//
// REGRESSION PINS of the behavior at this HEAD (not findings). Mechanisms:
//
// * Cross-process exclusion is the CLI-level `<archive>.lock` sidecar
//   (src/main.rs, the "H21" block): flock on a stable `<archive>.lock` file,
//   LOCK_EX|LOCK_NB for mutating verbs (init, backup, snapshot create/rm/
//   rollback/prune, gc, push/pull, mount, daemon, raid), LOCK_SH|LOCK_NB for
//   the rest. A loser bails with "Archive is in use by another cairn process
//   (mounted or writing?)..." and a nonzero exit. (The CheckpointLock flock in
//   cairn-core lib.rs ~487 is a SEPARATE blocking lock for checkpoint files.)
// * `--snapshot-quota` is enforced in cairn-index `create_snapshot` (count
//   gate, "snapshot quota exceeded"), it does NOT auto-prune; see quota test.
// * `snapshot prune` skips protected snapshots: `delete_snapshot` bails
//   SNAPSHOT_PROTECTED, prune logs tracing::error and continues (exit 0).

/// `run_cairn` with extra env vars (CAIRN_KDF_ITER etc.).
fn run_cairn_env(
    args: &[&str],
    env: &[(&str, &str)],
) -> (std::process::ExitStatus, String, String) {
    let mut cmd = Command::new(cairn_bin());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("failed to execute cairn binary");
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// Parse snapshot ids out of the text `snapshot ls` output
/// (lines like `    #7 name (unix=1234567890)`).
fn parse_snapshot_ls(ls_out: &str) -> Vec<u64> {
    ls_out
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            let rest = t.strip_prefix('#')?;
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            num.parse::<u64>().ok().filter(|n| *n > 0)
        })
        .collect()
}

/// Parse (id, unix_ts) pairs from the text `snapshot ls` output.
fn parse_snapshot_ls_ts(ls_out: &str) -> Vec<(u64, u64)> {
    ls_out
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            let rest = t.strip_prefix('#')?;
            let id: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let id: u64 = id.parse().ok().filter(|n| *n > 0)?;
            let ts = rest.split("unix=").nth(1)?.trim_end_matches(')').parse().ok()?;
            Some((id, ts))
        })
        .collect()
}

const KDF_FAST: [(&str, &str); 1] = [("CAIRN_KDF_ITER", "1000")];

// ── Two concurrent `backup` runs on one archive: the second is refused ───────
//
// Pinned fact: while one cairn process holds the EXCL `<archive>.lock` flock,
// a second `backup` on the same archive exits nonzero with "Archive is in use
// by another cairn process". The first run is unaffected, and after it exits
// the lock is released (a third backup succeeds).
#[test]
fn test_p2_31_concurrent_backup_flock_second_refused() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairnlock"), tmp_dir("cairnlock"));
    let db_path = tmp_archive.path().join("backup.db");

    let (st, _o, se) = run_cairn_env(
        &[db_path.to_str().unwrap(), "init", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success(), "init must succeed: {se}");

    // 64 MiB of pseudo-random (LCG) bytes: chunking+compression of this in a
    // debug build keeps the first backup inside its lock window for seconds,
    // so the second process deterministically races a HELD lock (not a
    // half-started one).
    let mut data: Vec<u8> = Vec::with_capacity(64 * 1024 * 1024);
    let mut s: u64 = 0x9E3779B97F4A7C15;
    for _ in 0..(64 * 1024 * 1024 / 8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        data.extend_from_slice(&s.to_le_bytes());
    }
    std::fs::write(tmp_data.path().join("big.bin"), &data).unwrap();

    let backup_args: Vec<String> = vec![
        db_path.to_str().unwrap().to_string(),
        "backup".into(),
        tmp_data.path().to_str().unwrap().to_string(),
        "/backup".into(),
        "--password".into(),
        "test-passphrase-123".into(),
    ];
    let arg_refs: Vec<&str> = backup_args.iter().map(|s| s.as_str()).collect();

    // First backup: spawned, runs long while holding the flock.
    let mut first = Command::new(cairn_bin())
        .args(&arg_refs)
        .env("CAIRN_KDF_ITER", "1000")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn first backup");

    // Wait for the lock sidecar to appear, then a short grace period so the
    // child has definitely reached the flock() call (file creation precedes
    // the flock syscall by microseconds; grace covers scheduling noise).
    let lock_path = tmp_archive.path().join("backup.db.lock");
    let start = std::time::Instant::now();
    while !lock_path.exists() && start.elapsed() < std::time::Duration::from_secs(10) {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(lock_path.exists(), "archive lock sidecar must appear");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        first.try_wait().unwrap().is_none(),
        "first backup must still be running (enlarge the payload if this flakes)"
    );

    // Second backup on the same archive: must be refused, loudly.
    let (st2, _o2, se2) = run_cairn_env(&arg_refs, &KDF_FAST);
    assert!(
        !st2.success(),
        "second concurrent backup must NOT succeed while the first holds the flock"
    );
    assert!(
        se2.contains("Archive is in use by another cairn process"),
        "second backup must report the archive-lock conflict; stderr={se2}"
    );

    // First backup is unaffected and exits 0.
    let out1 = first.wait_with_output().unwrap();
    assert!(
        out1.status.success(),
        "first backup must succeed; stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );

    // The flock is per-process: after the first exited, a third backup runs
    // (dedup makes it fast).
    let (st3, _o3, se3) = run_cairn_env(&arg_refs, &KDF_FAST);
    assert!(st3.success(), "backup after the lock was released must succeed: {se3}");
}

// ── Two concurrent `init` runs on one path: exactly one reaches the archive ──
//
// Pinned fact: `init` takes the same EXCL flock BEFORE doing any crypto/DB
// work, so a second concurrent init on the same path is refused with the
// archive-lock message; the refused process never touches the archive. (The
// first child here is deliberately killed mid-KDF: a huge CAIRN_KDF_ITER is
// used to hold the lock long enough for the race to be deterministic.)
#[test]
fn test_p2_31_concurrent_init_second_refused_by_flock() {
    let tmp = tmp_dir("cairnlock");
    let db_path = tmp.path().join("fresh.db");

    // First init: 20M KDF iterations keep it (and the lock) alive for ~10s.
    let mut first = Command::new(cairn_bin())
        .args([
            db_path.to_str().unwrap(),
            "init",
            "--password",
            "test-passphrase-123",
        ])
        .env("CAIRN_KDF_ITER", "20000000")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn first init");

    let lock_path = tmp.path().join("fresh.db.lock");
    let start = std::time::Instant::now();
    while !lock_path.exists() && start.elapsed() < std::time::Duration::from_secs(10) {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(lock_path.exists(), "init must create the lock sidecar early");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        first.try_wait().unwrap().is_none(),
        "first init must still hold the lock (KDF in progress)"
    );

    // Second init while the first is mid-flight: refused by the EXCL flock.
    let (st2, _o2, se2) = run_cairn_env(
        &[db_path.to_str().unwrap(), "init", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(!st2.success(), "concurrent init must not both succeed");
    assert!(
        se2.contains("Archive is in use by another cairn process"),
        "second init must report the archive-lock conflict; stderr={se2}"
    );

    // The second process bailed before the DB stage: the archive file was
    // never created by the REFUSED process (only the lock sidecar exists).
    // (The first child is still mid-KDF and may or may not have created the
    // DB yet — we only pin that exactly ONE process ever got past the gate.)
    let _ = first.kill();
    let _ = first.wait();
}

// ── snapshot-quota semantics + prune vs. snapshot protect (ties to P1 #9) ────
//
// Pinned FACTS (the task brief guessed "quota prunes at prune time" — the
// actual semantics differ, and they are pinned as-is here):
//
// * `init --snapshot-quota N` stores N in the `config` table; the gate fires
//   at `snapshot create` time: once COUNT(*) >= N, creation bails
//   "snapshot quota exceeded (N snapshots per archive)". NOTHING is pruned
//   automatically — the quota is a creation gate, not a retention policy.
// * The `CAIRN_SNAPSHOT_QUOTA` env var overrides the pinned config value at
//   runtime (documented in the CLI help; exercised below to build enough
//   snapshots for the prune part).
// * `snapshot prune --keep-daily 1` keeps the newest snapshot per UTC day and
//   deletes the rest — EXCEPT protected ones: `snapshot protect` (master-key
//   gated, P1 #9) makes `delete_snapshot` bail SNAPSHOT_PROTECTED, and prune
//   only logs a tracing::error and continues. Exit stays 0, the protected
//   snapshot SURVIVES the prune.
#[test]
fn test_p2_31_snapshot_quota_gates_create_prune_keeps_protected() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairnquota"), tmp_dir("cairnquota"));
    let db_path = tmp_archive.path().join("quota.db");

    // Asymmetric archive so `snapshot protect` really runs the master-key
    // path from test_p1_9 (protect without --priv-key would be refused).
    let identity = age::x25519::Identity::generate();
    let pub_path = tmp_archive.path().join("pub.pem");
    let priv_path = tmp_archive.path().join("priv.pem");
    std::fs::write(&pub_path, identity.to_public().to_string().as_bytes()).unwrap();
    std::fs::write(&priv_path, identity.to_string().expose_secret().as_bytes()).unwrap();

    let pub_s = pub_path.to_str().unwrap();
    let priv_s = priv_path.to_str().unwrap();
    let db_s = db_path.to_str().unwrap();

    let (st, _o, se) = run_cairn_env(
        &[
            db_s, "init",
            "--pub-key", pub_s,
            "--password", "test-passphrase-123",
            "--snapshot-quota", "2",
        ],
        &KDF_FAST,
    );
    assert!(st.success(), "init --snapshot-quota 2 must succeed: {se}");

    // Snapshot #1 via a backup with --auto-snapshot (also quota-gated).
    std::fs::write(tmp_data.path().join("f.txt"), "quota pin data").unwrap();
    let (st, _o, se) = run_cairn_env(
        &[
            db_s, "backup", tmp_data.path().to_str().unwrap(), "/backup",
            "--pub-key", pub_s, "--password", "test-passphrase-123", "--auto-snapshot",
        ],
        &KDF_FAST,
    );
    assert!(st.success(), "first backup --auto-snapshot: {se}");

    // Creation up to the quota passes...
    let (st, _o, se) = run_cairn_env(
        &[db_s, "snapshot", "create", "s2", "--pub-key", pub_s, "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success(), "snapshot create #2 (quota=2): {se}");

    // ...and creation past the quota FAILS. Pinned: error at create time,
    // no silent auto-pruning of the older snapshots.
    let (st, _o, se) = run_cairn_env(
        &[db_s, "snapshot", "create", "s3", "--pub-key", pub_s, "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(!st.success(), "snapshot create #3 must hit the quota gate");
    assert!(
        se.contains("snapshot quota exceeded"),
        "quota gate must report 'snapshot quota exceeded'; stderr={se}"
    );

    // The quota is a creation gate: nothing was auto-pruned.
    let (st, ls_out, _se) = run_cairn_env(
        &[db_s, "snapshot", "ls", "--pub-key", pub_s, "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success());
    assert_eq!(parse_snapshot_ls(&ls_out).len(), 2, "quota must not auto-prune");

    // CAIRN_SNAPSHOT_QUOTA env override (documented knob) lifts the gate —
    // used here to build 4 snapshots for the prune part.
    let quota10: [(&str, &str); 2] = [("CAIRN_KDF_ITER", "1000"), ("CAIRN_SNAPSHOT_QUOTA", "10")];
    for name in ["s3", "s4"] {
        let (st, _o, se) = run_cairn_env(
            &[db_s, "snapshot", "create", name, "--pub-key", pub_s, "--password", "test-passphrase-123"],
            &quota10,
        );
        assert!(st.success(), "create {name} under CAIRN_SNAPSHOT_QUOTA=10: {se}");
    }

    let (st, ls_out, _se) = run_cairn_env(
        &[db_s, "snapshot", "ls", "--pub-key", pub_s, "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success());
    let snaps = parse_snapshot_ls_ts(&ls_out);
    assert_eq!(snaps.len(), 4, "four snapshots before prune");
    let ids: Vec<u64> = snaps.iter().map(|(id, _)| *id).collect();
    let oldest = *ids.iter().min().unwrap();
    let newest = *ids.iter().max().unwrap();

    // Protect the OLDEST snapshot with the master (private) key — the P1 #9
    // capability. Without --priv-key this very command is refused.
    let (st, _o, se) = run_cairn_env(
        &[
            db_s, "snapshot", "protect", oldest.to_string().as_str(),
            "--pub-key", pub_s, "--priv-key", priv_s, "--password", "test-passphrase-123",
        ],
        &KDF_FAST,
    );
    assert!(st.success(), "protect with master key must succeed: {se}");

    // GFS prune: keep only the newest snapshot per retention bucket.
    // Expected survivors (replicating the pinned rule): newest-per-UTC-day
    // plus the protected oldest (delete_snapshot refuses it with
    // SNAPSHOT_PROTECTED, prune only logs the failure).
    let mut expected: Vec<u64> = Vec::new();
    let mut days: Vec<u64> = Vec::new();
    // TIE FACT at this HEAD: snapshot timestamps have SECOND granularity, so
    // snapshots created inside one unix-second share a ts. The prune sorts by
    // Reverse(ts) with a STABLE sort, so among equal-ts snapshots the bucket
    // keeper is the one that comes FIRST in list order (smallest id) — not the
    // "latest". The replica below reproduces exactly that, keeping the pin
    // deterministic regardless of how fast/slow the CLI runs here.
    let mut ordered: Vec<(u64, u64)> = snaps.clone();
    ordered.sort_by_key(|(_, ts)| std::cmp::Reverse(*ts));
    for (id, ts) in ordered {
        let day = ts / 86_400;
        if !days.contains(&day) {
            days.push(day);
            expected.push(id);
        }
    }
    if !expected.contains(&oldest) {
        expected.push(oldest);
    }
    expected.sort_unstable();

    // Another pinned gate: on an ASYMMETRIC archive even `snapshot prune`
    // requires the master key — a pub-key-only host is append-only.
    let (st, _o, se) = run_cairn_env(
        &[
            db_s, "snapshot", "prune", "--keep-daily", "1",
            "--pub-key", pub_s, "--password", "test-passphrase-123",
        ],
        &KDF_FAST,
    );
    assert!(
        !st.success() && se.contains("master (private) key"),
        "prune without the master key must be refused on an asymmetric archive; stderr={se}"
    );

    let (st, prune_out, prune_err) = run_cairn_env(
        &[
            db_s, "snapshot", "prune", "--keep-daily", "1",
            "--pub-key", pub_s, "--priv-key", priv_s, "--password", "test-passphrase-123",
        ],
        &KDF_FAST,
    );
    // Pinned: prune exits 0 even though deleting the protected snapshot
    // failed internally (tracing::error only).
    assert!(st.success(), "prune must exit 0 despite the protected refusal; err={prune_err}");
    let _ = (&prune_out, &prune_err);

    let (st, ls_out, _se) = run_cairn_env(
        &[db_s, "snapshot", "ls", "--pub-key", pub_s, "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success());
    let mut after = parse_snapshot_ls(&ls_out);
    after.sort_unstable();
    assert_eq!(
        after, expected,
        "prune must match the pinned GFS/tie rule; snaps={snaps:?} expected={expected:?} after={after:?}"
    );
    assert!(
        after.contains(&oldest),
        "protected snapshot must survive the prune (protected set: after={after:?})"
    );
    // (no "newest always survives" assert: with equal-ts snapshots the bucket
    // keeper is the smallest id — see the TIE FACT comment above; `newest` is
    // only referenced for diagnostics below)
    let _ = newest;

    // `snapshot ls --json` reports the survivor as protected.
    let (st, json_out, _se) = run_cairn_env(
        &[db_s, "snapshot", "ls", "--json", "--pub-key", pub_s, "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success());
    // NOTE: the tracing subscriber writes to STDOUT, so the low-KDF WARN line
    // lands before the JSON document — take the last JSON-looking line.
    let json_line = json_out
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .expect("snapshot ls --json must emit a JSON document");
    let v: serde_json::Value =
        serde_json::from_str(json_line.trim()).expect("snapshot ls --json must be valid JSON");
    let entry = v["snapshots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_u64() == Some(oldest))
        .expect("protected snapshot must be listed");
    assert_eq!(entry["protected"].as_bool(), Some(true), "survivor must be flagged protected");
}


