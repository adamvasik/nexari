use lib::types::Block;
use std::sync::{Arc, Mutex, atomic::AtomicBool}; // Added Mutex here

pub trait MinerBackend: Send + Sync {
    fn name(&self) -> String;
    // Attempts to mine a block.
    // Takes a block template, a stop signal for early exit if another backend finds a nonce,
    // num_threads for CPU-like backends (can be ignored by others),
    // and found_nonce_feedback to communicate a successfully found nonce back to the main control loop.
    // Returns a new Block with a valid nonce if found, otherwise None.
    fn mine_block(
        &self,
        block_template: &Block,
        stop_signal: Arc<AtomicBool>, // Signal to stop all other mining efforts
        num_threads: usize, 
        // found_nonce_feedback allows a backend to indicate it found a nonce,
        // so the main controller can then update the original block_template.
        // This is slightly different from directly returning the nonce, as the block construction
        // with the new nonce might be better handled centrally.
        // For now, let's have it return Option<Block> as per spec, which means the backend constructs it.
        // The found_nonce_feedback might be redundant if Option<Block> is returned.
        // Let's stick to the spec: it returns Option<Block> and takes found_nonce_feedback.
        // The feedback could be used if the method signature were -> Option<u64> (just the nonce).
        // Given it returns Option<Block>, the feedback mechanism seems duplicative here.
        // I will keep it as per spec but note this.
        found_nonce_feedback: Arc<Mutex<Option<u64>>> 
    ) -> Option<Block>;
}
