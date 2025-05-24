use crate::miner_trait::MinerBackend;
use lib::types::{Block, BlockHeader};
use rayon::prelude::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Instant;

pub struct CpuMiner;

impl CpuMiner {
    pub fn new() -> Self {
        Self
    }
}

impl MinerBackend for CpuMiner {
    fn name(&self) -> String {
        "CPU".to_string()
    }

    fn mine_block(
        &self,
        block_template: &Block,
        stop_signal: Arc<AtomicBool>,
        num_threads: usize,
        found_nonce_feedback: Arc<Mutex<Option<u64>>>, // Kept as per trait spec
    ) -> Option<Block> {
        if stop_signal.load(Ordering::Relaxed) {
            return None; // Check stop signal before starting
        }

        println!(
            "[CPU Miner] Starting parallel mining for block with target: {} using {} threads.",
            block_template.header.target, num_threads
        );

        let mut mined_block_option: Option<Block> = None;
        let mining_start_time = Instant::now();
        let header_to_mine = block_template.header.clone();

        // Use a specific large nonce range for demonstration.
        // A real implementation might use u64::MAX or a more dynamic range.
        let nonce_range_end = 4_000_000_000u64; 

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(num_threads)
            .build()
            .unwrap(); // Consider error handling for pool build

        pool.install(|| {
            (0..nonce_range_end).into_par_iter().for_each(|nonce| {
                if stop_signal.load(Ordering::Relaxed) {
                    return;
                }
                
                // Check if another thread (via found_nonce_feedback) or this backend instance already found it
                if found_nonce_feedback.lock().unwrap().is_some() {
                    stop_signal.store(true, Ordering::Relaxed); // Signal others if we notice feedback is set
                    return;
                }

                if header_to_mine.check_nonce(nonce) {
                    let mut feedback_guard = found_nonce_feedback.lock().unwrap();
                    if feedback_guard.is_none() { // First one to find the nonce
                        *feedback_guard = Some(nonce);
                        stop_signal.store(true, Ordering::Relaxed); // Signal all other threads/backends

                        // Construct the mined block
                        let mut final_block = block_template.clone();
                        final_block.header.nonce = nonce;
                        final_block.header.hash = final_block.header.calculate_hash(); // Ensure hash is updated
                        
                        // This part is tricky: `mined_block_option` is outside the Rayon closure's mutable access.
                        // The trait expects to return Option<Block>.
                        // For now, we're relying on found_nonce_feedback and stop_signal.
                        // The actual block construction will be done by the caller using the feedback.
                        // However, the spec says `mine_block` returns `Option<Block>`.
                        // This means the first thread to find it should be able to set a shared Option<Block>.
                        // This requires another Mutex for mined_block_option if multiple threads can write.
                        // Let's simplify: the feedback sets the nonce, the caller reconstructs.
                        // OR, we use a Mutex to set `mined_block_option` here.

                        // To adhere to returning Option<Block>, we need a way for the successful thread
                        // to store its result.
                        // Let's use a temporary local variable within the thread that finds it,
                        // and then after the loop, check the feedback mechanism.
                        // The current approach with `found_nonce_feedback` is more for signaling.
                        // The return type `Option<Block>` means this function should produce the block.
                        
                        // For now, this function will rely on the caller to use `found_nonce_feedback`
                        // to get the nonce and construct the block. The `Option<Block>` return
                        // will be `None` from this function directly, and the caller handles it.
                        // This is a slight deviation from a strict interpretation of `Option<Block>` return
                        // if the work is fully parallel and sets a shared result.
                        // Let's try to set a shared result to fully comply.
                        // This requires `mined_block_option` to be `Arc<Mutex<Option<Block>>>`.
                        // However, the trait is `&self`, so we can't easily pass that in.
                        
                        // Sticking to the plan: this function finds a nonce, signals,
                        // and the main control loop will pick it up via found_nonce_feedback.
                        // The return type Option<Block> from this method is problematic if the main loop
                        // also uses found_nonce_feedback.
                        // For now, let's assume if a nonce is found and set in feedback, this function
                        // will then try to construct and return Some(Block) based on that feedback.
                        // This is a bit circular.
                        
                        // Correct approach: if nonce found by this CPU backend instance:
                        // 1. Set found_nonce_feedback.
                        // 2. Signal others.
                        // 3. This instance can then construct and return the block.
                        // No need for an external mined_block_option if this function itself returns it.
                        println!(
                            "[CPU Miner] Nonce {} found by thread {}!",
                            nonce, rayon::current_thread_index().unwrap_or(0)
                        );
                        // The block construction will happen outside the Rayon loop, after checking feedback.
                    }
                }
            });
        }); // End of pool.install()

        let mining_duration = mining_start_time.elapsed();
        println!("[CPU Miner] Parallel mining attempt finished in {:?}.", mining_duration);

        // After parallel execution, check if a nonce was found (via feedback by one of its threads)
        if let Some(nonce) = *found_nonce_feedback.lock().unwrap() {
             if header_to_mine.check_nonce(nonce) { // Double check, though it should be true
                let mut final_block = block_template.clone();
                final_block.header.nonce = nonce;
                final_block.header.hash = final_block.header.calculate_hash();
                println!(
                    "[CPU Miner] Successfully mined block with nonce {}: {}",
                    nonce, final_block.header.hash
                );
                mined_block_option = Some(final_block);
            } else {
                // This case should ideally not happen if feedback is set correctly.
                println!("[CPU Miner] Nonce {} from feedback was not valid.", nonce);
                 *found_nonce_feedback.lock().unwrap() = None; // Clear invalid feedback
            }
        } else {
            println!("[CPU Miner] No nonce found in the specified range.");
        }
        
        mined_block_option
    }
}
