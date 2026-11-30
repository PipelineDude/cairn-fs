//! P0#2 regression (fleet review 2026-11-29): backup must never destroy the
//! previous version before the new one is durable (COW staging + atomic swap).
//!
//! `source_emptied_midbackup_preserves_previous_version` reproduces the exact
//! pre-fix destruction window (open succeeds, the read loop then fails on the
//! source): the old code had ALREADY truncated the archive inode to 0, the
//! patched code keeps the previous version current.
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn cairn_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CAIRN_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/cairn")
}

fn run_cairn(dir: &std::path::Path, args: &[&str]) -> (std::process::ExitStatus, String, String) {
    let output = Command::new(cairn_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to execute cairn binary");
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn rebackup_failure_preserves_previous_version() {
    let tmp = tempfile::Builder::new().prefix("cairnp02").tempdir().unwrap();
    let work = tmp.path();
    let db_path = work.join("backup.db");
    let _db = db_path.to_str().unwrap();
    let src = work.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("old.bin"), b"V1-original-content").unwrap();
    let big: Vec<u8> = (0..2_000_000u32).map(|i| (i.wrapping_mul(31) % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();

    let (st, _o, e) = run_cairn(work, &["backup.db", "init", "--password", "test-pw-123"]);
    assert!(st.success(), "init: {e}");

    // First full backup: old.bin (inline) + big.bin (chunked) land.
    let (st, _o, e) = run_cairn(work, &[
        "backup.db", "backup", src.to_str().unwrap(), "/bk",
        "--password", "test-pw-123",
    ]);
    assert!(st.success(), "first backup: {e}");

    // Source changed, but the new copy CANNOT be read (0600 as non-root, or
    // a dangling symlink) — the re-backup must fail on this file.
    #[cfg(unix)]
    std::fs::set_permissions(src.join("old.bin"), std::fs::Permissions::from_mode(0o000)).unwrap();

    let (st, _o, _e) = run_cairn(work, &[
        "backup.db", "backup", src.to_str().unwrap(), "/bk",
        "--password", "test-pw-123",
    ]);
    assert!(!st.success(), "backup with unreadable source must report failure");

    // (this open-failure path predates the truncate even pre-fix; kept as a
    // regression for staged-copy cleanup on early failure)
    let out = work.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let (st, o, e) = run_cairn(work, &[
        "backup.db", "extract", out.to_str().unwrap(),
        "--password", "test-pw-123", "--file-path", "/bk/old.bin",
    ]);
    assert!(st.success(), "extract after failed re-backup: stdout={o} stderr={e}");
    assert_eq!(
        std::fs::read(out.join("old.bin")).unwrap(),
        b"V1-original-content",
        "the previous version must survive a failed re-backup"
    );

    // Restore readability and re-run: the staged leftover sweep must let the
    // real replacement through, and the archive must verify clean.
    #[cfg(unix)]
    std::fs::set_permissions(src.join("old.bin"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(src.join("old.bin"), b"V2-updated").unwrap();
    let (st, _o, e) = run_cairn(work, &[
        "backup.db", "backup", src.to_str().unwrap(), "/bk",
        "--password", "test-pw-123",
    ]);
    assert!(st.success(), "re-backup after repair: {e}");

    let out2 = work.join("out2");
    std::fs::create_dir_all(&out2).unwrap();
    let (st, _o, e) = run_cairn(work, &[
        "backup.db", "extract", out2.to_str().unwrap(),
        "--password", "test-pw-123", "--file-path", "/bk/old.bin",
    ]);
    assert!(st.success(), "extract V2: {e}");
    assert_eq!(std::fs::read(out2.join("old.bin")).unwrap(), b"V2-updated");

    let (st, o, e) = run_cairn(work, &["backup.db", "verify", "--password", "test-pw-123"]);
    assert!(st.success(), "verify: stdout={o} stderr={e}");

    // No staged leftovers may leak into extracts.
    let names: Vec<String> = std::fs::read_dir(&out2)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".cairn-staged-")),
        "staged garbage leaked into extract: {names:?}");
}

/// The actual P0#2 defect: failure AFTER the previous version was already
/// destroyed. Uses the double-gated test-only injection
/// (CAIRN_TEST_WRITE_FAIL_AFTER + CAIRN_I_ACCEPT_CORRUPTION=1) to fail the
/// write loop deterministically mid-file. Pre-fix, `truncate_inode(0)` ran
/// before any write: the failed re-backup left the archive copy at 0/partial
/// bytes — the previously good backup was destroyed by a failed attempt.
/// Post-fix the new version lives under a staged name until complete, so the
/// previous version survives every write-path failure.
#[test]
fn injected_midwrite_failure_preserves_previous_version() {
    let tmp = tempfile::Builder::new().prefix("cairnp02c").tempdir().unwrap();
    let work = tmp.path();
    let src = work.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("old.bin"), b"V1-original-content").unwrap();
    let big: Vec<u8> = (0..4_000_000u32).map(|i| (i.wrapping_mul(37) % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();

    let (st, _o, e) = run_cairn(work, &["backup.db", "init", "--password", "test-pw-123"]);
    assert!(st.success(), "init: {e}");
    let (st, _o, e) = run_cairn(work, &[
        "backup.db", "backup", src.to_str().unwrap(), "/bk",
        "--password", "test-pw-123",
    ]);
    assert!(st.success(), "first backup: {e}");

    // Re-backup with an injected failure 1.5 MB into big.bin.
    let output = std::process::Command::new(cairn_bin())
        .current_dir(work)
        .env("CAIRN_TEST_WRITE_FAIL_AFTER", "1500000")
        .env("CAIRN_I_ACCEPT_CORRUPTION", "1")
        .args([
            "backup.db", "backup", src.to_str().unwrap(), "/bk",
            "--password", "test-pw-123",
        ])
        .output()
        .expect("spawn cairn backup");
    assert!(!output.status.success(), "injected failure must fail the backup");

    // The previous good copy of big.bin MUST survive.
    let out = work.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let (st, o, e) = run_cairn(work, &[
        "backup.db", "extract", out.to_str().unwrap(),
        "--password", "test-pw-123", "--file-path", "/bk/big.bin",
    ]);
    let got = std::fs::read(out.join("big.bin")).unwrap_or_default();
    assert!(
        got == big,
        "previous version of big.bin destroyed by failed re-backup \
         (extract status={} stdout={o} stderr={e}, got {} bytes, want {})",
        st.success(),
        got.len(),
        big.len()
    );

    // Clean re-backup: sweep clears staged garbage, archive verifies, content right.
    let (st, _o, e) = run_cairn(work, &[
        "backup.db", "backup", src.to_str().unwrap(), "/bk",
        "--password", "test-pw-123",
    ]);
    assert!(st.success(), "post-failure backup: {e}");
    let (st, o, e) = run_cairn(work, &["backup.db", "verify", "--password", "test-pw-123"]);
    assert!(st.success(), "post-failure verify: stdout={o} stderr={e}");
    let out2 = work.join("out2");
    std::fs::create_dir_all(&out2).unwrap();
    let (st, _o, e) = run_cairn(work, &[
        "backup.db", "extract", out2.to_str().unwrap(),
        "--password", "test-pw-123", "--file-path", "/bk/big.bin",
    ]);
    assert!(st.success(), "post-failure extract: {e}");
    assert_eq!(std::fs::read(out2.join("big.bin")).unwrap().len(), big.len());
}
