#![no_main]

use libfuzzer_sys::fuzz_target;
use nexari_primitives::{BlockHeader, Decode};

fuzz_target!(|data: &[u8]| {
    let _ = BlockHeader::decode_exact(data);
});
