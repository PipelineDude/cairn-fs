#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Read;

// Hard output cap (decompression-bomb guard): a crafted zstd frame can expand
// thousands of times, and `decode_all` would buffer the entire result — an
// attacker-controlled size prefix kills the fuzz worker. `Read::take` bounds
// the stream: at most CAP+1 bytes ever reach memory, and anything past the
// cap is rejected without being kept.
const MAX_DECOMPRESSED: u64 = 64 * 1024 * 1024; // 64 MiB hard cap
const MAX_INPUT: usize = 1024 * 1024; // 1 MiB input cap

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Ok(dec) = zstd::stream::read::Decoder::new(data) {
        let mut out = Vec::new();
        let mut limited = dec.take(MAX_DECOMPRESSED + 1);
        let res = limited.read_to_end(&mut out);
        if out.len() as u64 > MAX_DECOMPRESSED {
            return; // bomb past the cap: stop, do not buffer further
        }
        let _ = res;
    }
});
