#![no_main]

use libfuzzer_sys::fuzz_target;
use nexari_primitives::{Decode, Transaction};

fuzz_target!(|data: &[u8]| {
    let _ = Transaction::decode_exact(data);
});
