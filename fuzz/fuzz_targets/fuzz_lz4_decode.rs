#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Read;

// Hard output cap, same as the zstd target (decompression-bomb guard):
// a frame can declare unbounded output; `take` bounds memory at CAP+1 bytes.
const MAX_DECOMPRESSED: u64 = 64 * 1024 * 1024; // 64 MiB hard cap
const MAX_INPUT: usize = 1024 * 1024; // 1 MiB input cap

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // LZ4 *frame* format via `lz4_flex::frame::FrameDecoder`
    // (lz4_flex/src/frame/decompress.rs:48, Read impl at :352): the block
    // helpers (decompress_block / decompress_size_prepended) must not be fed
    // arbitrary fuzzer bytes — the frame decoder parses block boundaries and
    // errors on malformed input. Same take-bound as the zstd target.
    let dec = lz4_flex::frame::FrameDecoder::new(data);
    let mut out = Vec::new();
    let mut limited = dec.take(MAX_DECOMPRESSED + 1);
    let _ = limited.read_to_end(&mut out);
    if out.len() as u64 > MAX_DECOMPRESSED {
        return;
    }
});
