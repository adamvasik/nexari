// node/src/lib.rs
use anyhow::{Context, Result};
use dashmap::DashMap;
use lib::network::Message;
use lib::types::Blockchain;
use static_init::dynamic;
use tokio::{net::TcpStream, sync::RwLock};


// Declare handler and util modules as public to be accessible from integration tests
// via `node::handler` and `node::util`.
// This assumes handler.rs and util.rs are in the src/ directory.
pub mod handler;
pub mod util;

// Global statics moved here
#[dynamic]
pub static BLOCKCHAIN: RwLock<Blockchain> = RwLock::new(Blockchain::new());
#[dynamic]
pub static NODES: DashMap<String, TcpStream> = DashMap::new();

// Public functions moved here
pub async fn populate_connections(nodes: &[String]) -> Result<()> {
    println!("Trying to connect to other nodes...");
    for node_addr in nodes {
        println!("Connecting to {}", node_addr);
        // Use Self::NODES or just NODES if in the same module/scope
        let mut stream = TcpStream::connect(node_addr)
            .await
            .with_context(|| format!("Failed to connect to initial node: {}", node_addr))?;
        let message = Message::DiscoverNodes;
        message
            .send_async(&mut stream)
            .await
            .with_context(|| format!("Failed to send DiscoverNodes to {}", node_addr))?;
        println!("Sent DiscoverNodes to {}", node_addr);

        let response = Message::receive_async(&mut stream)
            .await
            .with_context(|| format!("Failed to receive NodeList from {}", node_addr))?;

        if let Message::NodeList(child_nodes) = response {
            println!("Received NodeList from {}", node_addr);
            for child_node_addr in child_nodes {
                if !NODES.contains_key(&child_node_addr) && &child_node_addr != node_addr {
                    println!("Connecting to newly discovered node: {}", child_node_addr);
                    match TcpStream::connect(&child_node_addr).await {
                        Ok(new_stream) => {
                            NODES.insert(child_node_addr, new_stream);
                        }
                        Err(e) => {
                            println!(
                                "Failed to connect to discovered node {}: {}",
                                child_node_addr, e
                            );
                        }
                    }
                }
            }
        } else {
            println!(
                "Unexpected message type received from {}: {:?}",
                node_addr, response
            );
        }
        NODES.insert(node_addr.clone(), stream);
    }
    println!(
        "Finished populating connections. Total known nodes: {}",
        NODES.len()
    );
    Ok(())
}

// Placeholder for other functions to be moved from main.rs
pub async fn find_longest_chain_node() -> Result<(String, u32)> {
    // Implementation should be moved from main.rs
    // Ensure NODES and BLOCKCHAIN are accessed correctly (e.g., Self::NODES or just NODES)
    println!("Finding node with the longest blockchain...");
    let mut longest_name = String::new();
    let mut longest_count: i32 = -1;

    let node_addresses: Vec<String> = NODES.iter().map(|entry| entry.key().clone()).collect();

    if node_addresses.is_empty() {
        return Err(anyhow::anyhow!("No nodes connected to find the longest chain."));
    }

    for node_addr in node_addresses {
        println!("Asking {} for blockchain length", node_addr);
        let stream_result = NODES.get_mut(&node_addr);
        
        if let Some(mut stream_entry) = stream_result {
            let stream_ref = &mut *stream_entry;
            let message = Message::AskDifference(BLOCKCHAIN.read().await.block_height() as u32);
            if let Err(e) = message.send_async(stream_ref).await {
                println!("Failed to send AskDifference to {}: {}. Removing node.", node_addr, e);
                NODES.remove(&node_addr);
                continue;
            }
            println!("Sent AskDifference to {}", node_addr);

            match Message::receive_async(stream_ref).await {
                Ok(Message::Difference(count)) => {
                    println!("Received Difference {} from {}", count, node_addr);
                    if count > longest_count {
                        println!("New longest blockchain: {} blocks from {}", count, node_addr);
                        longest_count = count;
                        longest_name = node_addr.clone();
                    }
                }
                Ok(other_message) => println!("Unexpected message type received from {}: {:?}", node_addr, other_message),
                Err(e) => {
                    println!("Failed to receive Difference from {}: {}. Removing node.", node_addr, e);
                    NODES.remove(&node_addr);
                }
            }
        } else {
            println!("Node {} was removed during find_longest_chain_node execution.", node_addr);
        }
    }
    if longest_name.is_empty() && longest_count == -1 {
         Err(anyhow::anyhow!("Could not determine the longest chain from any connected nodes."))
    } else {
        Ok((longest_name, longest_count as u32))
    }
}

pub async fn download_blockchain(node_addr: &str, count: u32) -> Result<()> {
    // Implementation should be moved from main.rs
    println!("Downloading blockchain from {} ({} blocks)...", node_addr, count);
    let stream_entry = NODES.get_mut(node_addr);

    if stream_entry.is_none() {
        return Err(anyhow::anyhow!("Failed to get stream for node {} to download blockchain.", node_addr));
    }
    let mut stream = stream_entry.unwrap();

    for i in 0..count {
        let message = Message::FetchBlock(i as usize);
        message.send_async(&mut *stream).await.with_context(|| format!("Failed to send FetchBlock {} to {}", i, node_addr))?;

        match Message::receive_async(&mut *stream).await {
            Ok(Message::NewBlock(block)) => {
                let mut blockchain_guard = BLOCKCHAIN.write().await;
                if let Err(e) = blockchain_guard.add_block(block) {
                    println!("Failed to add block {} from {}: {}. Halting download.", i, node_addr, e);
                    return Err(e.into()); 
                }
                if (i + 1) % 100 == 0 || (i + 1) == count {
                    println!("Downloaded block {}/{} from {}", i + 1, count, node_addr);
                }
            }
            Ok(other_message) => {
                println!("Unexpected message type received from {} while fetching block {}: {:?}", node_addr, i, other_message);
                return Err(anyhow::anyhow!("Unexpected message during blockchain download from {}", node_addr));
            }
            Err(e) => {
                println!("Failed to receive block {} from {}: {}. Halting download.", i, node_addr, e);
                return Err(e.into());
            }
        }
    }
    println!("Finished downloading blockchain from {}.", node_addr);
    Ok(())
}
