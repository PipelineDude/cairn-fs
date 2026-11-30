#![no_main]
use cairn_core::hashing::{replica_matches, FileHasher};
use libfuzzer_sys::fuzz_target;

// Real-coverage target (P2: the old target just spun the blake3 crate itself,
// covering cairn's dependencies instead of cairn's code). Now it drives the
// production cairn wrappers around blake3:
//   * `cairn_core::hashing::replica_matches`
//     (crates/cairn-core/src/hashing.rs:333) — replica verification:
//     `blake3(object) == object_id` with an attacker-controlled id AND bytes;
//   * `cairn_core::hashing::FileHasher` (crates/cairn-core/src/hashing.rs:24)
//     — the keyed file-digest path used by compute/verify_file_digest:
//     `new_derive_key(FILE_CONTEXT)` + logical-size binding in `finish()`.

const MAX_INPUT: usize = 1024 * 1024; // 1 MiB input cap

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let (id_part, payload) = data.split_at(data.len().min(64));
    let object_id = String::from_utf8_lossy(id_part).into_owned();
    let _ = replica_matches(&object_id, payload);

    let mut h = FileHasher::new();
    let _ = h.update(payload);
    // update_zeros is bounded by the first input byte (< 16 KiB of zeros) —
    // it is streaming, but the cap keeps per-iteration work predictable.
    let _ = h.update_zeros(u64::from(id_part.first().copied().unwrap_or(0)) * 64);
    let _ = h.finish();
});
