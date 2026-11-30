#![no_main]
use cairn_seal::parse_sealed_record;
use libfuzzer_sys::fuzz_target;

// Input cap: parse_sealed_record only accepts the fixed CSK02 length anyway,
// so anything past 1 MiB is pure rejection cost — skip it.
const MAX_INPUT: usize = 1024 * 1024; // 1 MiB input cap

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let _ = parse_sealed_record(data);
});
