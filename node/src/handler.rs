//! This module defines the main handler for incoming network messages from peer nodes.
//! It processes different types of messages and interacts with the global blockchain state.

use chrono::Utc;
use lib::{
    network::Message,
    sha256::Hash,
    types::{Block, BlockHeader, Transaction, TransactionOutput},
    utils::MerkleRoot,
};
use tokio::net::TcpStream;
use uuid::Uuid;

/// Handles an incoming connection from a peer node.
///
/// This function enters an infinite loop, continuously reading messages from the
/// provided `TcpStream`. It then processes each message based on its type.
///
/// # Arguments
///
/// * `socket` - A mutable `TcpStream` representing the connection to a peer.
///
/// # Behavior
///
/// - For messages that are only relevant to miners or wallets (like `UTXOs`, `Template`, etc.),
///   it currently prints a message and closes the connection, as this node implementation
///   primarily focuses on core node (block/transaction relay and storage) functionality.
/// - `FetchBlock`: Responds with the requested block if found in the local blockchain.
/// - `DiscoverNodes`: Responds with a list of known peer node addresses.
/// - `AskDifference`: Responds with the current height of the local blockchain.
/// - `FetchUTXOs`: Responds with UTXOs belonging to the requested public key.
/// - `NewBlock`: Attempts to add the received block to the local blockchain.
/// - `NewTransaction`: Attempts to add the received transaction to the mempool.
/// - `ValidateTemplate`: Validates a received block template against the current blockchain state.
/// - `SubmitTemplate`: If a submitted (mined) block template is valid, adds it to the blockchain
///   and broadcasts it to other known peers.
/// - `SubmitTransaction`: Adds a submitted transaction to the mempool and broadcasts it.
/// - `FetchTemplate`: Constructs and sends a block template for mining, including transactions
///   from the mempool and a coinbase transaction for the requester.
///
/// If any message processing or sending fails unexpectedly, or if an invalid message
/// is received, the connection to the peer is typically closed.
pub async fn handle_connection(mut socket: TcpStream) {
    loop {
        // read message from the socket
        let message = match Message::receive_async(&mut socket).await {
            Ok(message) => message,
            Err(e) => {
                println!("invalid message from peer: {e}, closing that connection");
                return;
            }
        };

        use lib::network::Message::*;
        match message {
            UTXOs(_) | Template(_) | Difference(_) | TemplateValidity(_) | NodeList(_) => {
                println!(
                    "I am neither a miner nor a \
                            wallet! Goodbye"
                );
                return;
            }

            FetchBlock(height) => {
                let blockchain = crate::BLOCKCHAIN.read().await;
                let Some(block) = blockchain.blocks().nth(height).cloned() else {
                    return;
                };
                let message = NewBlock(block);
                message.send_async(&mut socket).await.unwrap();
            }

            DiscoverNodes => {
                let nodes = crate::NODES
                    .iter()
                    .map(|x| x.key().clone())
                    .collect::<Vec<_>>();
                let message = NodeList(nodes);
                message.send_async(&mut socket).await.unwrap();
            }

            AskDifference(_height) => { // Prefixed height with underscore
                let blockchain = crate::BLOCKCHAIN.read().await;
                let count = blockchain.block_height() as i32;
                let message = Difference(count);
                message.send_async(&mut socket).await.unwrap();
            }

            FetchUTXOs(key) => {
                println!("received request to fetch UTXOs");
                let blockchain = crate::BLOCKCHAIN.read().await;
                let utxos = blockchain
                    .utxos()
                    .iter()
                    .filter(|(_, (_, txout))| txout.pubkey == key)
                    .map(|(_, (marked, txout))| (txout.clone(), *marked))
                    .collect::<Vec<_>>();
                let message = UTXOs(utxos);
                message.send_async(&mut socket).await.unwrap();
            }

            NewBlock(block) => {
                let mut blockchain = crate::BLOCKCHAIN.write().await;
                println!("received new block");
                if blockchain.add_block(block).is_err() {
                    println!("block rejected");
                }
            }

            NewTransaction(tx) => {
                let mut blockchain = crate::BLOCKCHAIN.write().await;
                println!("received transction from friend");
                if blockchain.add_to_mempool(tx).is_err() {
                    println!("transaction rejected, closing connection");
                    return;
                }
            }

            ValidateTemplate(block_template) => {
                let blockchain = crate::BLOCKCHAIN.read().await;
                let status = block_template.header.prev_block_hash
                    == blockchain
                        .blocks()
                        .last()
                        .map(|b| b.hash())
                        .unwrap_or(Hash::zero());
                let message = TemplateValidity(status); // Corrected typo
                message.send_async(&mut socket).await.unwrap();
            }

            SubmitTemplate(block) => {
                println!("received allegedly mined template");
                let mut blockchain = crate::BLOCKCHAIN.write().await;
                if let Err(e) = blockchain.add_block(block.clone()) {
                    println!("block rejected: {e}, closing connection");
                    return;
                }
                blockchain.rebuild_utxos();
                println!("block looks good, broadcasting");
                // send block to all friend nodes
                let nodes = crate::NODES
                    .iter()
                    .map(|x| x.key().clone())
                    .collect::<Vec<_>>();
                for node in nodes {
                    if let Some(mut stream) = crate::NODES.get_mut(&node) {
                        let message = Message::NewBlock(block.clone());
                        if message.send_async(&mut *stream).await.is_err() {
                            println!("failed to send block to {}", node);
                        }
                    }
                }
            }

            SubmitTransaction(tx) => {
                println!("submit tx");
                let mut blockchain = crate::BLOCKCHAIN.write().await;
                if let Err(e) = blockchain.add_to_mempool(tx.clone()) {
                    // Corrected tc.clone() to tx.clone()
                    println!("transaction rejected, closing connection: {e}");
                    return;
                }
                println!("added transaction to mempool");
                let nodes = crate::NODES
                    .iter()
                    .map(|x| x.key().clone())
                    .collect::<Vec<_>>();
                for node in nodes {
                    println!("sending to friend");
                    if let Some(mut stream) = crate::NODES.get_mut(&node) {
                        let message = Message::NewTransaction(tx.clone());
                        if message.send_async(&mut *stream).await.is_err() {
                            println!("failed to send transaction to {}", node);
                        }
                    }
                }
                println!("transction sent to friends");
            }

            FetchTemplate(pubkey) => {
                let blockchain = crate::BLOCKCHAIN.read().await;
                let mut transactions = vec![];
                transactions.extend(
                    blockchain
                        .mempool()
                        .iter()
                        .take(lib::BLOCK_TRANSACTION_CAP)
                        .map(|(_, tx)| tx)
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                transactions.insert(
                    0,
                    Transaction {
                        inputs: vec![],
                        outputs: vec![TransactionOutput {
                            pubkey,
                            unique_id: Uuid::new_v4(),
                            value: 0,
                        }],
                    },
                );
                let merkle_root = MerkleRoot::calculate(&transactions);
                let mut block = Block::new(
                    BlockHeader {
                        timestamp: Utc::now(),
                        prev_block_hash: blockchain
                            .blocks()
                            .last()
                            .map(|last_block| last_block.hash())
                            .unwrap_or(Hash::zero()),
                        nonce: 0,
                        target: blockchain.target(),
                        merkle_root,
                    },
                    transactions,
                );

                let miner_fees = match block.calculate_miner_fees(blockchain.utxos()) {
                    Ok(fees) => fees,
                    Err(e) => {
                        eprintln!("{e}");
                        return;
                    }
                };

                let reward = blockchain.calculate_block_reward();

                block.transactions[0].outputs[0].value = reward + miner_fees; // Corrected transcations to transactions

                block.header.merkle_root = MerkleRoot::calculate(&block.transactions);

                let message = Template(block);

                message.send_async(&mut socket).await.unwrap();
            }
        }
    }
}
