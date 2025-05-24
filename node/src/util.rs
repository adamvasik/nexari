//! This module provides utility functions for the Bitcoin node,
//! including loading the blockchain from a file, periodically cleaning up the mempool,
//! and periodically saving the blockchain to a file.

use anyhow::Result;
use lib::{types::Blockchain, utils::Saveable};
use tokio::time;
// Removed unused imports: Context, TcpStream, Message

/// Loads the blockchain from a specified file into the global `BLOCKCHAIN` static variable.
///
/// After loading, it rebuilds the UTXO set and attempts to adjust the target difficulty.
///
/// # Arguments
///
/// * `blockchain_file` - A string slice representing the path to the blockchain data file.
///
/// # Returns
///
/// `Ok(())` if loading and post-processing are successful, `Err` otherwise.
pub async fn load_blockchain(blockchain_file: &str) -> Result<()> {
    println!("Blockchain file exists, loading...");
    let new_blockchain = Blockchain::load_from_file(blockchain_file)?;
    println!("Blockchain loaded.");
    let mut blockchain = crate::BLOCKCHAIN.write().await;
    *blockchain = new_blockchain;
    println!("Rebuilding UTXOs...");
    blockchain.rebuild_utxos();
    println!("UTXOs rebuilt.");
    println!("Checking if target needs to be adjusted...");
    println!("Current target: {}", blockchain.target());
    blockchain.try_adjust_target();
    println!("New target: {}", blockchain.target());
    println!("Initialization complete after loading blockchain.");
    Ok(())
}

/// Periodically cleans up old transactions from the mempool.
///
/// This function runs in an infinite loop, triggering a mempool cleanup
/// every 30 seconds. The cleanup logic is defined in `Blockchain::cleanup_mempool`.
pub async fn cleanup() {
    let mut interval = time::interval(time::Duration::from_secs(30));
    loop {
        interval.tick().await;
        println!("Cleaning the mempool from old transactions...");
        let mut blockchain = crate::BLOCKCHAIN.write().await;
        blockchain.cleanup_mempool();
        println!("Mempool cleanup finished.");
    }
}

/// Periodically saves the current blockchain state to a file.
///
/// This function runs in an infinite loop, saving the blockchain to the specified
/// file path every 15 seconds. If saving fails, it currently panics.
///
/// # Arguments
///
/// * `name` - The file path (as a `String`) where the blockchain will be saved.
pub async fn save(name: String) {
    let mut interval = time::interval(time::Duration::from_secs(15));
    loop {
        interval.tick().await;
        println!("Saving blockchain to drive at {}...", name);
        let blockchain_guard = crate::BLOCKCHAIN.read().await;
        match blockchain_guard.save_to_file(name.clone()) {
            Ok(_) => println!("Blockchain saved successfully."),
            Err(e) => eprintln!("Failed to save blockchain: {}", e), // Changed to eprintln! and not panicking
        }
    }
}
