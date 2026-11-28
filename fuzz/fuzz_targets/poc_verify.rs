#![no_main]

use libfuzzer_sys::fuzz_target;
use nexari_p2p::CompactBlock;
use nexari_poc::{PLOT_HEADER_BYTES, PlotHeader};
use nexari_primitives::Decode;

fuzz_target!(|data: &[u8]| {
    if let Ok(header_bytes) = <[u8; PLOT_HEADER_BYTES]>::try_from(data) {
        let _ = PlotHeader::from_bytes(&header_bytes);
    }
    let _ = CompactBlock::decode_exact(data);
});
