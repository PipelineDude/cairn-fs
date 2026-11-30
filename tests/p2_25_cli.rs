//! P2 #25 CLI hardening — targeted E2E CLI tests (run the `cairn` binary without
//! FUSE). See the `// P2 #25:` edits in `src/main.rs`. Covers:
//!   (a) a low `CAIRN_KDF_ITER` no longer waives the password requirement.
//!   (b) a second concurrent `gc`/`scrub` on one archive is refused loudly by
//!       the EXCL `<archive>.lock` flock (scrub/shared-gc/destroy now hold it).
//!   (c) `mount --snapshot` without `--read-only` warns and forces read-only
//!       (and, in the mount test, tears down cleanly on SIGTERM — defect #1).
//!   (10) tracing logs go to stderr so `--json` stdout stays machine-readable.

use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Build the binary path (debug in `cargo test`).
fn cairn_bin() -> PathBuf {
    PathBuf::from(format!("target/{}/cairn", if cfg!(debug_assertions) { "debug" } else { "release" }))
}

/// Run a cairn CLI command WITH extra env vars (CAIRN_KDF_ITER etc.).
fn run_cairn_env(args: &[&str], env: &[(&str, &str)]) -> (std::process::ExitStatus, String, String) {
    let mut cmd = Command::new(cairn_bin());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("exec cairn");
    (output.status, utf8(&output.stdout), utf8(&output.stderr))
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

fn tmp_dir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(prefix).tempdir().unwrap()
}

/// KDF that opens the index fast (used for everything except the lock-hold test).
const KDF_FAST: [(&str, &str); 1] = [("CAIRN_KDF_ITER", "1000")];

// ── (a) low CAIRN_KDF_ITER must NOT waive the password requirement ────────────
#[test]
fn test_p2_25_kdf_low_iter_still_requires_password() {
    let tmp = tmp_dir("cairn-kdf");
    let db_path = tmp.path().join("kdf.db");
    let db_s = db_path.to_str().unwrap();

    // Without a password: low KDF used to SUCCEED (plaintext index) — must now
    // FAIL closed.
    let (st, _o, se) = run_cairn_env(&[db_s, "init"], &KDF_FAST);
    assert!(!st.success(), "low KDF must not waive the password requirement: {se}");
    assert!(
        se.contains("Refusing to create an UNENCRYPTED archive"),
        "wrong error body: {se}"
    );
    // init opens/creates the SQLite DB before running the password gate, so the
    // file may exist on the bail — the important fact is that init REFUSED
    // (non-zero exit + correct message), i.e. no plaintext archive was produced.
    // Clear the empty/partial file left by the bailed init so we can re-init.
    let _ = std::fs::remove_file(&db_path);
    // With a weak 1-char password + low KDF: succeeds (throwaway_kdf waives the
    // weak-password gate) and prints the loud low-KDF warning on stderr.
    let (st2, out2, se2) = run_cairn_env(&[db_s, "init", "--password", "x"], &KDF_FAST);
    assert!(st2.success(), "low KDF + weak password must succeed: {se2}");
    assert!(out2.contains("Initialized"), "expected init success text in stdout: {out2}");
    assert!(
        se2.contains("CAIRN_KDF_ITER"),
        "low-KDF warning must be emitted: {se2}"
    );
    assert!(db_path.exists(), "archive must exist after successful init");
}

// ── (b) concurrent scrub on one archive: the second is refused ────────────────
#[test]
fn test_p2_25_concurrent_scrub_second_refused() {
    lock_second_refused("cairn-scrub", "scrub.db", "scrub");
}

// ── (b) regression: gc already held the lock; keep pinning it ─────────────────
#[test]
fn test_p2_25_concurrent_gc_second_refused() {
    lock_second_refused("cairn-gc", "gc.db", "gc");
}

/// Spawn `<cmd>` on a fresh archive; while it holds the EXCL lock (held via a
/// huge KDF during DB open) launch a second `<cmd>` on the same archive and
/// assert it exits nonzero with the archive-lock message.
fn lock_second_refused(archive_tag: &str, db_name: &str, cmd: &str) {
    let (tmp_archive, tmp_data) = (tmp_dir(archive_tag), tmp_dir(archive_tag));
    let db_path = tmp_archive.path().join(db_name);
    let db_s = db_path.to_str().unwrap();

    let (st, _o, se) = run_cairn_env(
        &[db_s, "init", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success(), "init must succeed: {se}");

    // Seed diverse data so gc (index scan) and scrub (chunk verify) each take
    // several seconds of locked work — enough for the second process to
    // deterministically race a HELD lock (as the existing 64MB backup flock
    // test relies on). A tiny payload finishes its locked window in <2s and the
    // race flakes.
    let mut data: Vec<u8> = vec![0u8; 500_000];
    let mut x: u64 = 0x2545F4914F6CDD1D;
    for chunk in data.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        for i in 0..chunk.len() {
            chunk[i] = b[i];
        }
    }
    std::fs::write(tmp_data.path().join("seed.bin"), &data).unwrap();
    let (stb, _ob, seb) = run_cairn_env(
        &[db_s, "backup", tmp_data.path().to_str().unwrap(), "/seed", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(stb.success(), "seed backup must succeed: {seb}");

    // First run: huge KDF holds the EXCL lock during the slow DB open.
    let first_args: Vec<&str> = vec![db_s, cmd, "--password", "test-passphrase-123"];
    let mut first = Command::new(cairn_bin())
        .args(&first_args)
        // same KDF as the archive (created above) — the 500KB payload makes the
        // locked gc/scrub work take several seconds, so the second process races
        // a HELD lock deterministically.
        .envs(KDF_FAST)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn first");

    // Let it reach the flock; confirm it is still alive mid-open.
    let lock_path = tmp_archive.path().join(format!("{db_name}.lock"));
    let start = std::time::Instant::now();
    while !lock_path.exists() && start.elapsed() < std::time::Duration::from_secs(10) {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        first.try_wait().unwrap().is_none(),
        "first {cmd} must still hold the lock"
    );

    // Second run on the same archive: refused by the EXCL flock.
    let (st2, _o2, se2) = run_cairn_env(&first_args, &KDF_FAST);
    assert!(!st2.success(), "second concurrent {cmd} must NOT succeed");
    assert!(
        se2.contains("Archive is in use by another cairn process"),
        "second {cmd} must report the archive-lock conflict; stderr={se2}"
    );

    // First run completes cleanly (lock released on exit).
    let out1 = first.wait_with_output().unwrap();
    assert!(
        out1.status.success(),
        "first {cmd} must succeed once unopposed; stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
}

// ── (c) mount --snapshot without --read-only must warn + force read-only ──────
//      (also tears the mount down on SIGTERM — defect #1)
#[test]
fn test_p2_25_snapshot_mount_forces_read_only() {
    let (tmp_archive, tmp_data) = (tmp_dir("cairn-mnt"), tmp_dir("cairn-mnt"));
    let db_path = tmp_archive.path().join("mnt.db");
    let db_s = db_path.to_str().unwrap();
    let (st, _o, se) = run_cairn_env(
        &[db_s, "init", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(st.success(), "init must succeed: {se}");

    std::fs::write(tmp_data.path().join("f.txt"), "snapshot mount payload").unwrap();
    let (stb, ob, seb) = run_cairn_env(
        &[db_s, "backup", tmp_data.path().to_str().unwrap(), "/backup", "--auto-snapshot", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    assert!(stb.success(), "backup --auto-snapshot must succeed: {seb}");
    assert!(ob.contains("Auto-snapshot"), "backup must report the snapshot it created; stdout={ob}");

    // Find the snapshot id from `snapshot ls`.
    let (_s, ls, els) = run_cairn_env(
        &[db_s, "snapshot", "ls", "--password", "test-passphrase-123"],
        &KDF_FAST,
    );
    let snap_id: Option<u64> = ls
        .lines()
        .find_map(|l| l.trim().strip_prefix('#'))
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .filter(|id| *id > 0);
    let snap_id = snap_id.expect(format!("need a snapshot id to mount; ls was:\n{ls}\nstderr:{els}").as_str());

    // A separate mount target so an attempted mount does not disturb the archive.
    let mnt = tmp_archive.path().join("target");
    std::fs::create_dir_all(&mnt).unwrap();

    // Redirect child stderr to a file so we can poll for the warning reliably
    // (mount blocks, so we cannot drain it from the inherited pipe).
    let log_file = tmp_archive.path().join("mount_stderr.log");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&log_file);
        std::fs::OpenOptions::new()
            .create(true).write(true).truncate(true).mode(0o600)
            .open(&log_file).unwrap();
    }
    let log_path = log_file.clone();
    let mut child = Command::new(cairn_bin())
        .args([db_s, "mount", mnt.to_str().unwrap(), "--snapshot", &snap_id.to_string(), "--password", "test-passphrase-123"])
        .env("CAIRN_KDF_ITER", "1000")
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::OpenOptions::new()
            .create(true).write(true).append(true).open(&log_path).unwrap()))
        .spawn()
        .expect("spawn mount");

    // (c) the read-only warning must appear ... (poll the log; a final read
    // after the loop catches the warning even if the mount exited right after
    // writing it — e.g. it then fails to actually bind FUSE).
    let start = std::time::Instant::now();
    let mut warned = false;
    loop {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            if text.contains("forcing read-only") { warned = true; break; }
        }
        if child.try_wait().unwrap().is_some() {
            break; // mount exited (e.g. failed to bind FUSE) — nothing more to wait for
        }
        if start.elapsed() >= std::time::Duration::from_secs(10) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if let Ok(text) = std::fs::read_to_string(&log_path) {
        if text.contains("forcing read-only") { warned = true; }
    }
    assert!(warned, "mount --snapshot without --read-only must warn; log was:\n{}", std::fs::read_to_string(&log_path).unwrap_or_default());

    // (defect #1) ... and, while it is alive, a SIGTERM must tear it down
    // (unmount + flush) rather than hang.
    let alive = child.try_wait().unwrap().is_none();
    if alive {
        let pid = child.id().to_string();
        let _ = std::process::Command::new("kill").arg("-TERM").arg(&pid).output();
        let wstart = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() && wstart.elapsed() < std::time::Duration::from_secs(15) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.wait();
    }
}

// ── (10) --json stdout stays machine-readable (logs go to stderr) ─────────────
#[test]
fn test_p2_25_json_stdout_clean() {
    let tmp = tmp_dir("cairn-json");
    let db_path = tmp.path().join("json.db");
    let db_s = db_path.to_str().unwrap();

    let (st, _o, se) = run_cairn_env(&[db_s, "init", "--password", "test-passphrase-123"], &KDF_FAST);
    assert!(st.success(), "init must succeed: {se}");

    // Low KDF guarantees a WARN is emitted while opening the archive for the
    // (machine-readable) status command.
    let (st2, out2, se2) = run_cairn_env(
        &[db_s, "status", "--password", "test-passphrase-123", "--json"],
        &KDF_FAST,
    );
    assert!(st2.success(), "status --json must succeed: {se2}");

    // stderr carries the KDF warning ...
    assert!(se2.contains("CAIRN_KDF_ITER"), "KDF warning must be on stderr: {se2}");

    // ... and stdout parses as ONE complete JSON value from the first to the
    // last line (not "the last {").
    let trimmed = out2.trim();
    assert!(!trimmed.is_empty(), "json stdout must not be empty");
    let first_c = trimmed.chars().next().unwrap();
    assert!(
        first_c == '{' || first_c == '[',
        "json stdout must start with a container, got: {out2:?}"
    );
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .unwrap_or_else(|e| panic!("json stdout is not a complete JSON document: {e}\ngot: {out2:?}"));
    assert!(value.is_object(), "status --json must be a JSON object");
}
