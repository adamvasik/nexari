//! This module implements the main logic for a Bitcoin node.
//! It handles command-line arguments, initializes the blockchain and network connections,
//! and starts listening for incoming connections from other nodes.

use anyhow::{Context, Result};
use argh::FromArgs;
// Items moved to lib.rs are now accessed via `node::`
use node::{
    BLOCKCHAIN, NODES, download_blockchain, find_longest_chain_node,
    handler, populate_connections, util,
};
use std::path::Path;
use tokio::net::TcpListener;


/// Defines the command-line arguments accepted by the node.
#[derive(FromArgs, Debug)]
struct Args {
    /// port number to listen on for incoming connections.
    #[argh(option, default = "9000")]
    port: u16,
    /// file location for storing and loading the blockchain data.
    #[argh(option, default = "String::from(\"./blockchain.cbor\")")]
    blockchain_file: String,
    /// list of addresses of initial nodes to connect to for bootstrapping.
    #[argh(positional)]
    nodes: Vec<String>,
}

/// The main entry point for the Bitcoin node.
///
/// Parses command-line arguments, initializes the blockchain (either by loading
/// from a file or syncing from peers), and starts background tasks for cleanup
/// and saving. Finally, it binds to a TCP port and listens for incoming
/// connections, handling each in a new asynchronous task.
#[tokio::main]
async fn main() -> Result<()> {
    let args: Args = argh::from_env();

    let port = args.port;
    let blockchain_file = args.blockchain_file;
    let initial_nodes = args.nodes.clone();

    if Path::new(&blockchain_file).exists() {
        println!("Loading blockchain from {}...", blockchain_file);
        // util::load_blockchain is now node::util::load_blockchain
        node::util::load_blockchain(&blockchain_file).await?;
        println!("Blockchain loaded successfully.");
        if !initial_nodes.is_empty() {
            // populate_connections is now node::populate_connections
            node::populate_connections(&initial_nodes)
                .await
                .unwrap_or_else(|e| {
                    println!(
                        "Error connecting to initial nodes after loading blockchain: {}",
                        e
                    );
                });
        }
    } else {
        println!("Blockchain file {} not found.", blockchain_file);
        if initial_nodes.is_empty() {
            println!(
                "No initial nodes provided and no existing blockchain. Starting as a seed node."
            );
        } else {
            println!("Attempting to connect to initial nodes to download blockchain...");
            node::populate_connections(&initial_nodes)
                .await
                .unwrap_or_else(|e| {
                    println!("Failed to populate connections to initial nodes: {}", e);
                });

            // NODES is now node::NODES
            if !node::NODES.is_empty() {
                // find_longest_chain_node is now node::find_longest_chain_node
                match node::find_longest_chain_node().await {
                    Ok((longest_name, longest_count)) => {
                        // BLOCKCHAIN is now node::BLOCKCHAIN
                         if u64::from(longest_count) > node::BLOCKCHAIN.read().await.block_height() {
                            println!(
                                "Found longer chain ({} blocks) at node {}. Downloading...",
                                longest_count, longest_name
                            );
                            // download_blockchain is now node::download_blockchain
                            if let Err(e) =
                                node::download_blockchain(&longest_name, longest_count).await
                            {
                                println!(
                                    "Error downloading blockchain from {}: {}",
                                    longest_name, e
                                );
                            } else {
                                println!(
                                    "Blockchain downloaded successfully from {}.",
                                    longest_name
                                );
                            }
                        } else if longest_count == 0
                            && longest_name.is_empty()
                            // BLOCKCHAIN is now node::BLOCKCHAIN
                            && node::BLOCKCHAIN.read().await.block_height() == 0
                        {
                            println!("No other nodes reported a blockchain, and we have none. Starting fresh.");
                        } else {
                            println!("Current blockchain is up-to-date or longer than peers.");
                        }
                    }
                    Err(e) => {
                        println!("Could not find the longest chain from peers: {}. Starting with an empty or local blockchain.", e);
                    }
                }
                
                let mut blockchain_guard = node::BLOCKCHAIN.write().await;
                blockchain_guard.rebuild_utxos();
                blockchain_guard.try_adjust_target(); 
            } else {
                println!("No discoverable nodes from initial list. Starting as a seed node with an empty blockchain.");
            }
        }
    }

    // util::cleanup and util::save are now node::util::cleanup and node::util::save
    tokio::spawn(node::util::cleanup());
    tokio::spawn(node::util::save(blockchain_file.clone()));

    let addr = format!("0.0.0.0:{}", port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind to address: {}", addr))?;
    println!("Listening on {}", addr);

    loop {
        match listener.accept().await {
            Ok((socket, client_addr)) => {
                println!("Accepted new connection from: {}", client_addr);
                // handler::handle_connection is now node::handler::handle_connection
                tokio::spawn(node::handler::handle_connection(socket));
            }
            Err(e) => {
                println!("Failed to accept new connection: {}", e);
            }
        }
    }
}