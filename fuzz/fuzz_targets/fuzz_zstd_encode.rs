#![no_main]
use libfuzzer_sys::fuzz_target;

// Input cap: encode cost and per-iteration memory scale linearly with the
// input; 1 MiB is far beyond realistic chunk sizes.
const MAX_INPUT: usize = 1024 * 1024; // 1 MiB input cap

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let _ = zstd::stream::encode_all(data, 3);
});
