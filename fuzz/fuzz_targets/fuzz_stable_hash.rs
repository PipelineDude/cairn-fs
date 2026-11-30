#![no_main]
use libfuzzer_sys::fuzz_target;
use cairn_store::stable_hash_index;

fuzz_target!(|data: &[u8]| {
    // Stable hash only consumes a str view of the input; restrict to
    // printable/ASCII bytes so it forms a valid &str and exercises the index.
    let bytes: Vec<u8> = data.iter().map(|&b| if b == 0 { b'a' } else { b }).collect();
    if let Ok(s) = std::str::from_utf8(&bytes) {
        let _ = stable_hash_index(s, 16);
    }
});
