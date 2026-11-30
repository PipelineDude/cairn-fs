//! P2 #31: raid10 partial-shard FACTS at this HEAD (regression pins, not
//! findings). "raid10" here is a mirror-PAIR topology: each chunk is placed on
//! exactly one pair `(2*p, 2*p+1)` with `p = (stable_hash_index(hash, n) / 2)
//! % (n/2)` (see `build_raid_shards` / the fetch path in cairn-store lib.rs).
//! Pinned consequences of that layout:
//!
//! * A DEAD backend inside the chosen pair: `upload_chunk_impl` retries only
//!   the failing slot a bounded number of times and then returns the honest
//!   "NOT fully redundant" error — but the live pair member still holds the
//!   object (partial redundancy survives; no silent Ok).
//! * A dead backend OUTSIDE the chosen pair: the upload succeeds untouched —
//!   the out-of-pair slots are `None` for this chunk and are never written,
//!   so per-chunk partial tolerance is real.
//! * Reads tolerate one dead member of the mirror pair: `fetch_chunk_impl`
//!   returns the blake3-verified payload from the surviving member.
//!
//! The "dead shard" is an opendal `Fs` backend rooted at a REGULAR FILE (same
//! trick as l03_failing_backend): every write under it fails for any POSIX
//! user — unlike a chmod 0555 dir, it is also honest when tests run as root.
#![cfg(feature = "cloud-storage")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use cairn_store::{CloudOperator, fetch_chunk_impl, stable_hash_index, upload_chunk_impl};
use opendal::services::Fs;

/// Live Fs backend rooted at a fresh directory.
fn live_backend(dir: &std::path::Path) -> CloudOperator {
    std::fs::create_dir_all(dir).unwrap();
    opendal::Operator::new(Fs::default().root(dir.to_str().unwrap())).unwrap()
}

/// Dead backend: Fs rooted at a regular FILE — every op fails deterministically.
fn dead_backend(path: &std::path::Path) -> CloudOperator {
    std::fs::write(path, b"not a directory").unwrap();
    opendal::Operator::new(Fs::default().root(path.to_str().unwrap())).unwrap()
}

fn payload_and_hash() -> (Vec<u8>, String) {
    let payload: Vec<u8> = (0..4096).map(|i| (i as u64).wrapping_mul(0x9E3779B97F4A7C15) as u8).collect();
    let hash = blake3::hash(&payload).to_hex().to_string();
    (payload, hash)
}

/// n=2 ⇒ exactly one pair (0,1): every chunk touches BOTH backends, so a dead
/// member is always "in the pair". Upload must fail honestly after a bounded
/// number of retries, and the surviving member must still hold the object.
#[tokio::test]
async fn raid10_dead_pair_member_upload_is_honest_error_not_silent_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let live = live_backend(&tmp.path().join("live"));
    let dead = dead_backend(&tmp.path().join("dead.file"));

    let (payload, hash) = payload_and_hash();
    let operators = vec![live.clone(), dead.clone()];

    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_arc = attempts.clone();
    let fast_backoff = move |_attempt: u32| {
        attempts_arc.fetch_add(1, Ordering::Relaxed);
        0u64
    };

    let err = upload_chunk_impl(
        payload.clone(),
        &hash,
        &operators,
        "raid10",
        &None,
        &fast_backoff,
    )
    .await
    .expect_err("upload with a dead mirror member of the chosen pair must NOT be Ok");
    assert!(
        err.to_string().contains("NOT fully redundant"),
        "error must name the partial-ack condition: {err}"
    );
    assert_eq!(attempts.load(Ordering::Relaxed), 5, "retry rounds must stay bounded");

    let obj = format!("chunks/{hash}");
    assert_eq!(
        live.read(&obj).await.unwrap().to_vec(),
        payload,
        "the surviving pair member must hold the exact object (partial redundancy)"
    );
    assert!(
        dead.read(&obj).await.is_err(),
        "the dead backend never got the object"
    );
}

/// Reads tolerate one dead member: the object exists only on the live backend,
/// `fetch_chunk_impl` under raid10 must return the verified payload.
#[tokio::test]
async fn raid10_read_survives_one_dead_mirror_member() {
    let tmp = tempfile::tempdir().unwrap();
    let live = live_backend(&tmp.path().join("live"));
    let dead = dead_backend(&tmp.path().join("dead.file"));

    let (payload, hash) = payload_and_hash();
    live.write(&format!("chunks/{hash}"), payload.clone())
        .await
        .unwrap();

    let cache = tempfile::tempdir().unwrap();
    let operators = vec![dead.clone(), live.clone()];
    let got = fetch_chunk_impl(
        cache.path().to_str().unwrap(),
        &operators,
        &hash,
        "raid10",
        false,
        false,
        true, // force_cloud: never consult the (empty) local cache
    )
    .await
    .expect("raid10 read must tolerate ONE dead mirror member");
    assert_eq!(got, payload, "payload must come back byte-for-byte via the live member");
}

/// n=4 ⇒ two pairs. A chunk lands on ONE pair; a dead backend OUTSIDE that
/// pair never participates in the chunk's plan, so the upload succeeds with
/// ZERO retries, and even the other LIVE out-of-pair backend stays empty.
#[tokio::test]
async fn raid10_dead_backend_outside_pair_does_not_block_upload() {
    let tmp = tempfile::tempdir().unwrap();

    let (payload, hash) = payload_and_hash();
    // Pair chosen by the pinned placement rule — deterministic for this hash.
    let n = 4usize;
    let pair_idx = (stable_hash_index(&hash, n) / 2) % (n / 2);
    let in_pair = [pair_idx * 2, pair_idx * 2 + 1];
    let dead_idx = (0..n).find(|i| !in_pair.contains(i)).unwrap();

    let mut operators = Vec::new();
    for i in 0..n {
        operators.push(if i == dead_idx {
            dead_backend(&tmp.path().join(format!("dead{i}.file")))
        } else {
            live_backend(&tmp.path().join(format!("live{i}")))
        });
    }

    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_arc = attempts.clone();
    let fast_backoff = move |_attempt: u32| {
        attempts_arc.fetch_add(1, Ordering::Relaxed);
        0u64
    };

    upload_chunk_impl(
        payload.clone(),
        &hash,
        &operators,
        "raid10",
        &None,
        &fast_backoff,
    )
    .await
    .expect("a dead backend outside the chunk's pair must not fail the upload");
    assert_eq!(attempts.load(Ordering::Relaxed), 0, "no retries for an out-of-pair dead shard");

    let obj = format!("chunks/{hash}");
    for &i in &in_pair {
        assert_eq!(
            operators[i].read(&obj).await.unwrap().to_vec(),
            payload,
            "both pair members must hold the object"
        );
    }
    for i in 0..n {
        if !in_pair.contains(&i) {
            assert!(
                operators[i].read(&obj).await.is_err(),
                "out-of-pair backends (live or dead) hold nothing for this chunk"
            );
        }
    }
}
