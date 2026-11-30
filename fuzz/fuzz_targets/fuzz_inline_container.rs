#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};

// Real-coverage target for inline-container parsing (P2: the old target
// re-implemented the CIN01 framing inside the fuzz target and called nothing).
//
// Production parser: `CairnEngine::unwrap_inline` (crates/cairn-core/src/lib.rs:939),
// the inverse of `CairnEngine::wrap_inline` (cairn-core:917). It validates the
// on-disk framing
//     CIN01 || BE32(wrapped record len) || wrapped record || ciphertext
// (magic check, header_len bounds, checked_add against length overflow,
// `wrapped_len == 0` and truncation rejection) and then hands the parts to
// `CryptoCtx::decrypt_sealed_chunk` (crates/cairn-seal/src/lib.rs:1278).
//
// `unwrap_inline` is a `pub` method on `CairnEngine`; it only touches
// `self.crypto` (never db/store), so the engine is built once per fuzz process
// via `CairnEngine::new_readonly` (cairn-core:820) with an in-memory SQLite
// index and `CryptoCtx::new_symmetric` (cairn-seal:513) holding a freshly
// generated KEK. Fuzzer bytes flow through the production framing + AEAD path;
// garbage wrapped records fail authentication and are rejected there.

static ENGINE: OnceLock<cairn_core::CairnEngine> = OnceLock::new();

fn engine() -> &'static cairn_core::CairnEngine {
    ENGINE.get_or_init(|| {
        let db = cairn_index::Db::new(":memory:", None).expect("fuzz: in-memory index");
        let crypto = cairn_seal::CryptoCtx::new_symmetric(
            1,                               // comp_level
            90,                              // comp_min_ratio
            "zstd".to_string(),              // comp_algo
            "xchacha20poly1305".to_string(), // crypto_algo
            None,                            // dedup_secret -> generated random
            false,                           // disable_dedup
            64,                              // comp_min_size
            secrecy::SecretString::from("cairn-fuzz-symmetric".to_string()),
            None,                            // wrapped_kek -> fresh KEK
        )
        .expect("fuzz: symmetric CryptoCtx");
        cairn_core::CairnEngine::new_readonly(db, Arc::new(crypto), String::new(), Vec::new())
    })
}

fuzz_target!(|data: &[u8]| {
    // Input cap: a CSK02 sealed record is a fixed 119 bytes, so realistic
    // containers are tiny; the 1 MiB guard keeps allocation noise bounded.
    if data.len() > 1024 * 1024 {
        return;
    }
    let _ = engine().unwrap_inline(data);
});
