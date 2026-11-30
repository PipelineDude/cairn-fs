#![no_main]
use libfuzzer_sys::fuzz_target;
use cairn_store::shared_dedup::fingerprint_secret;

fuzz_target!(|data: &[u8]| {
    let _ = fingerprint_secret(data);
});
