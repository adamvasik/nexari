use lib::types::Blockchain;
use lib::network::Message;
use lib::sha256::Hash;
use lib::crypto::{PrivateKey, PublicKey, Signature};
use lib::U256;
use lib::{INITIAL_REWARD, HALVING_INTERVAL};
use uuid::Uuid;
// No `use node::...` for functions/modules here. They will be fully qualified.
// Statics might need `use node::BLOCKCHAIN; use node::NODES;` or also be fully qualified.
// For now, let's try full qualification for everything from the 'node' crate.

use tokio::net::{TcpListener, TcpStream};
use anyhow::Result;
use lib::types::{BlockHeader, Transaction, TransactionInput, TransactionOutput};
use lib::utils::MerkleRoot; // Corrected path for MerkleRoot
use chrono::Utc;


// Helper function to reset the global blockchain to a fresh state
async fn reset_global_blockchain() {
    let mut blockchain_guard = node::BLOCKCHAIN.write().await; // Qualified
    *blockchain_guard = Blockchain::new();
}

// Helper function to clear global NODES
async fn clear_global_nodes() {
    node::NODES.clear(); // Qualified
}

// --- Mock Peer Setup ---

#[derive(Clone)]
enum MockPeerBehavior {
    DiscoverOnly { nodes_to_advertise: Vec<String> },
    AskDifferenceReply { height: i32 },
    AskDifferenceUnexpectedReply { reply_message: Message },
    AskDifferenceNoReply,
    ServeBlocks { blocks: Vec<lib::types::Block> },
    ServeFewerBlocks { blocks: Vec<lib::types::Block>, requested_count: usize },
    ServeInvalidBlock { valid_blocks: Vec<lib::types::Block>, invalid_block_index: usize, invalid_block: lib::types::Block },
    ServeUnexpectedMessage { blocks_before_unexpected: Vec<lib::types::Block>, unexpected_message: Message },
    GenericHandler,
}

async fn run_mock_server(listener: TcpListener, behavior: MockPeerBehavior) {
    match listener.accept().await {
        Ok((mut stream, _addr)) => {
            let listener_addr_str = listener.local_addr().map_or_else(|_| "unknown_listener".to_string(), |a| a.to_string());
            println!("MockServer [{}]: Accepted connection from {}", listener_addr_str, _addr);

            match behavior {
                MockPeerBehavior::DiscoverOnly { nodes_to_advertise } => {
                    match Message::receive_async(&mut stream).await {
                        Ok(Message::DiscoverNodes) => {
                            println!("MockServer [{}]: DiscoverNodes received. Sending: {:?}", listener_addr_str, nodes_to_advertise);
                            let response = Message::NodeList(nodes_to_advertise.clone());
                            response.send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending NodeList: {}",e));
                        }
                        Ok(m) => println!("MockServer [{}]: DiscoverOnly: Expected DiscoverNodes, got {:?}", listener_addr_str, m),
                        Err(e) => println!("MockServer [{}]: DiscoverOnly: Error receiving: {}", listener_addr_str, e),
                    }
                }
                MockPeerBehavior::AskDifferenceReply { height } => {
                     match Message::receive_async(&mut stream).await {
                        Ok(Message::AskDifference(_local_height_from_peer)) => {
                            println!("MockServer [{}]: AskDifference received. Sending height: {}", listener_addr_str, height);
                            Message::Difference(height).send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending Difference: {}",e));
                        }
                        Ok(m) => println!("MockServer [{}]: AskDifferenceReply: Expected AskDifference, got {:?}", listener_addr_str, m),
                        Err(e) => println!("MockServer [{}]: AskDifferenceReply: Error receiving: {}", listener_addr_str, e),
                    }
                }
                MockPeerBehavior::AskDifferenceUnexpectedReply { reply_message } => {
                    match Message::receive_async(&mut stream).await {
                        Ok(Message::AskDifference(_)) => {
                            println!("MockServer [{}]: AskDifference received. Sending unexpected: {:?}", listener_addr_str, reply_message);
                            reply_message.send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending unexpected reply: {}",e));
                        }
                        Ok(m) => println!("MockServer [{}]: AskDifferenceUnexpectedReply: Expected AskDifference, got {:?}", listener_addr_str, m),
                        Err(e) => println!("MockServer [{}]: AskDifferenceUnexpectedReply: Error receiving: {}", listener_addr_str, e),
                    }
                }
                 MockPeerBehavior::AskDifferenceNoReply => {
                    match Message::receive_async(&mut stream).await {
                       Ok(Message::AskDifference(_)) =>  println!("MockServer [{}]: AskDifferenceNoReply: Received AskDifference. Closing stream.", listener_addr_str),
                       Ok(m) => println!("MockServer [{}]: AskDifferenceNoReply: Expected AskDifference, got {:?}", listener_addr_str, m),
                       Err(e) => println!("MockServer [{}]: AskDifferenceNoReply: Error receiving: {}", listener_addr_str, e),
                    }
                }
                MockPeerBehavior::ServeBlocks { blocks } => {
                    loop {
                        match Message::receive_async(&mut stream).await {
                            Ok(Message::FetchBlock(index)) => {
                                if let Some(block_to_send) = blocks.get(index) {
                                    Message::NewBlock(block_to_send.clone()).send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending NewBlock: {}",e));
                                } else {
                                    println!("MockServer [{}]: ServeBlocks: No block for index {}, closing.", listener_addr_str, index);
                                    return;
                                }
                            }
                            Ok(m) => {println!("MockServer [{}]: ServeBlocks: Expected FetchBlock, got {:?}. Closing.", listener_addr_str, m); return;},
                            Err(e) => {println!("MockServer [{}]: ServeBlocks: Error receiving FetchBlock: {}. Closing.", listener_addr_str, e); return;},
                        }
                    }
                }
                MockPeerBehavior::ServeFewerBlocks{ blocks, requested_count:_ } => {
                    for (idx, block_to_send) in blocks.iter().enumerate() {
                         match Message::receive_async(&mut stream).await {
                            Ok(Message::FetchBlock(req_idx)) => {
                                assert_eq!(req_idx, idx, "MockServer: ServeFewer: Expected FetchBlock for index {} but got {}", idx, req_idx);
                                Message::NewBlock(block_to_send.clone()).send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending NewBlock (fewer): {}",e));
                            }
                            Ok(m) => {println!("MockServer [{}]: ServeFewer: Expected FetchBlock, got {:?}. Closing.", listener_addr_str, m); return;},
                            Err(e) => {println!("MockServer [{}]: ServeFewer: Error receiving FetchBlock: {}. Closing.", listener_addr_str, e); return;},
                        }
                    }
                    println!("MockServer [{}]: ServeFewer: Sent all {} blocks. Closing.", listener_addr_str, blocks.len());
                }
                MockPeerBehavior::ServeInvalidBlock { valid_blocks, invalid_block_index, invalid_block } => {
                    for _index in 0..=invalid_block_index { 
                         match Message::receive_async(&mut stream).await {
                            Ok(Message::FetchBlock(req_idx)) => {
                                let block_to_send = if req_idx < invalid_block_index { valid_blocks.get(req_idx).unwrap().clone() } else { invalid_block.clone() };
                                Message::NewBlock(block_to_send).send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending NewBlock (invalid sequence): {}",e));
                                if req_idx == invalid_block_index { return; }
                            }
                            Ok(m) => {println!("MockServer [{}]: ServeInvalid: Expected FetchBlock, got {:?}. Closing.", listener_addr_str, m); return;},
                            Err(e) => {println!("MockServer [{}]: ServeInvalid: Error receiving FetchBlock: {}. Closing.", listener_addr_str, e); return;},
                        }
                    }
                }
                MockPeerBehavior::ServeUnexpectedMessage { blocks_before_unexpected, unexpected_message } => {
                    for block_to_send in blocks_before_unexpected {
                        match Message::receive_async(&mut stream).await {
                            Ok(Message::FetchBlock(_)) => {
                                Message::NewBlock(block_to_send.clone()).send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending NewBlock (unexpected sequence): {}",e));
                            }
                            Ok(m) => {println!("MockServer [{}]: ServeUnexpected: Expected FetchBlock, got {:?}. Closing.", listener_addr_str, m); return;},
                            Err(e) => {println!("MockServer [{}]: ServeUnexpected: Error receiving FetchBlock: {}. Closing.", listener_addr_str, e); return;},
                        }
                    }
                     match Message::receive_async(&mut stream).await { 
                        Ok(Message::FetchBlock(_)) => {
                            unexpected_message.send_async(&mut stream).await.unwrap_or_else(|e| println!("MockServer: Error sending unexpected message: {}",e));
                        }
                        Ok(m) => println!("MockServer [{}]: ServeUnexpected: Expected final FetchBlock, got {:?}. Closing.", listener_addr_str, m),
                        Err(e) => println!("MockServer [{}]: ServeUnexpected: Error receiving final FetchBlock: {}. Closing.", listener_addr_str, e),
                    }
                }
                MockPeerBehavior::GenericHandler => {
                    println!("MockServer [{}]: GenericHandler: Peer ready for client requests.", listener_addr_str);
                    let mut buf = [0; 1024];
                    let _ = stream.try_read(&mut buf); 
                }
            }
        }
        Err(e) => {
            println!("MockServer: Error accepting connection: {}", e);
        }
    }
}

fn create_test_block(prev_hash: Hash, height: u64, timestamp_offset_secs: i64) -> lib::types::Block {
    let pk = PrivateKey::new_key().public_key();
    let coinbase_tx_value = INITIAL_REWARD * 10u64.pow(8) / 2u64.pow((height / HALVING_INTERVAL) as u32);
    let coinbase_transaction = Transaction::new(
        vec![],
        vec![TransactionOutput {
            value: coinbase_tx_value,
            unique_id: Uuid::new_v4(),
            pubkey: pk,
        }],
    );
    let transactions = vec![coinbase_transaction];
    let merkle_root = MerkleRoot::calculate(&transactions);
    let mut header = BlockHeader::new(
        Utc::now() + chrono::Duration::seconds(timestamp_offset_secs),
        0,
        prev_hash,
        merkle_root,
        U256::from_str_radix("000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16).unwrap(),
    );
    header.mine(100_000); 
    lib::types::Block::new(header, transactions)
}

// --- Test Cases ---

#[tokio::test]
async fn test_node_starts_and_can_be_reached() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;
    match TcpStream::connect(local_addr).await {
        Ok(_) => (),
        Err(e) => panic!("Failed to connect to test listener: {}", e),
    }
    Ok(())
}

#[tokio::test]
async fn test_populate_connections_one_initial_node_no_discovery() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?.to_string();
    tokio::spawn(run_mock_server(mock_listener, MockPeerBehavior::DiscoverOnly { nodes_to_advertise: vec![] }));
    node::populate_connections(&[mock_addr.clone()]).await?;
    assert_eq!(node::NODES.len(), 1);
    assert!(node::NODES.contains_key(&mock_addr));
    Ok(())
}

#[tokio::test]
async fn test_populate_connections_one_initial_node_discovers_one_other() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = listener_a.local_addr()?.to_string();
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let addr_b = listener_b.local_addr()?.to_string();
    tokio::spawn(run_mock_server(listener_a, MockPeerBehavior::DiscoverOnly { nodes_to_advertise: vec![addr_b.clone()] }));
    tokio::spawn(run_mock_server(listener_b, MockPeerBehavior::DiscoverOnly { nodes_to_advertise: vec![] }));
    node::populate_connections(&[addr_a.clone()]).await?;
    assert_eq!(node::NODES.len(), 2);
    assert!(node::NODES.contains_key(&addr_a));
    assert!(node::NODES.contains_key(&addr_b));
    Ok(())
}

#[tokio::test]
async fn test_populate_connections_multiple_initial_nodes() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = listener_a.local_addr()?.to_string();
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let addr_b = listener_b.local_addr()?.to_string();
    tokio::spawn(run_mock_server(listener_a, MockPeerBehavior::DiscoverOnly { nodes_to_advertise: vec![] }));
    tokio::spawn(run_mock_server(listener_b, MockPeerBehavior::DiscoverOnly { nodes_to_advertise: vec![] }));
    node::populate_connections(&[addr_a.clone(), addr_b.clone()]).await?;
    assert_eq!(node::NODES.len(), 2);
    assert!(node::NODES.contains_key(&addr_a));
    assert!(node::NODES.contains_key(&addr_b));
    Ok(())
}

#[tokio::test]
async fn test_find_longest_chain_node_no_nodes() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let result = node::find_longest_chain_node().await;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn test_find_longest_chain_node_one_node() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?.to_string();
    tokio::spawn(run_mock_server(mock_listener, MockPeerBehavior::AskDifferenceReply { height: 5 }));
    node::NODES.insert(mock_addr.clone(), TcpStream::connect(mock_addr.clone()).await?);
    let (longest_node_addr, chain_height) = node::find_longest_chain_node().await?;
    assert_eq!(longest_node_addr, mock_addr);
    assert_eq!(chain_height, 5);
    Ok(())
}

#[tokio::test]
async fn test_find_longest_chain_node_multiple_nodes() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = listener_a.local_addr()?.to_string();
    tokio::spawn(run_mock_server(listener_a, MockPeerBehavior::AskDifferenceReply { height: 5 }));
    node::NODES.insert(addr_a.clone(), TcpStream::connect(addr_a.clone()).await?);
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let addr_b = listener_b.local_addr()?.to_string();
    tokio::spawn(run_mock_server(listener_b, MockPeerBehavior::AskDifferenceReply { height: 10 }));
    node::NODES.insert(addr_b.clone(), TcpStream::connect(addr_b.clone()).await?);
    let (longest_node_addr, chain_height) = node::find_longest_chain_node().await?;
    assert_eq!(longest_node_addr, addr_b);
    assert_eq!(chain_height, 10);
    Ok(())
}

#[tokio::test]
async fn test_find_longest_chain_node_unexpected_reply() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(run_mock_server(listener, MockPeerBehavior::AskDifferenceUnexpectedReply { reply_message: Message::UTXOs(vec![]) }));
    node::NODES.insert(addr.clone(), TcpStream::connect(addr.clone()).await?);
    let result = node::find_longest_chain_node().await; 
    assert!(result.is_err()); 
    assert!(!node::NODES.contains_key(&addr)); 
    Ok(())
}

#[tokio::test]
async fn test_find_longest_chain_node_no_reply() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(run_mock_server(listener, MockPeerBehavior::AskDifferenceNoReply));
    node::NODES.insert(addr.clone(), TcpStream::connect(addr.clone()).await?);
    let result = node::find_longest_chain_node().await;
    assert!(result.is_err());
    assert!(!node::NODES.contains_key(&addr));
    Ok(())
}

#[tokio::test]
async fn test_download_blockchain_successful() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?.to_string();
    let mut peer_blocks = Vec::new();
    let mut prev_hash = Hash::zero();
    for i in 0..3 {
        let block = create_test_block(prev_hash, i, i as i64);
        prev_hash = block.hash();
        peer_blocks.push(block);
    }
    tokio::spawn(run_mock_server(mock_listener, MockPeerBehavior::ServeBlocks { blocks: peer_blocks.clone() }));
    node::NODES.insert(mock_addr.clone(), TcpStream::connect(mock_addr.clone()).await?);
    node::download_blockchain(&mock_addr, peer_blocks.len() as u32).await?;
    let blockchain_guard = node::BLOCKCHAIN.read().await;
    assert_eq!(blockchain_guard.block_height(), peer_blocks.len() as u64);
    for (i, block_in_chain) in blockchain_guard.blocks().enumerate() {
        assert_eq!(block_in_chain.hash(), peer_blocks[i].hash());
    }
    Ok(())
}

#[tokio::test]
async fn test_download_blockchain_peer_sends_fewer_blocks() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?.to_string();
    let peer_blocks = vec![create_test_block(Hash::zero(), 0, 0)];
    tokio::spawn(run_mock_server(mock_listener, MockPeerBehavior::ServeFewerBlocks { blocks: peer_blocks.clone(), requested_count: 3 }));
    node::NODES.insert(mock_addr.clone(), TcpStream::connect(mock_addr.clone()).await?);
    let result = node::download_blockchain(&mock_addr, 3).await; 
    assert!(result.is_err());
    let blockchain_guard = node::BLOCKCHAIN.read().await;
    assert_eq!(blockchain_guard.block_height(), peer_blocks.len() as u64); 
    Ok(())
}

#[tokio::test]
async fn test_download_blockchain_peer_sends_invalid_block() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?.to_string();
    let valid_blocks = vec![create_test_block(Hash::zero(), 0, 0)];
    let mut invalid_block = create_test_block(valid_blocks[0].hash(), 1, 1);
    invalid_block.header.prev_block_hash = Hash::new(&"bad_prev_hash"); 
    tokio::spawn(run_mock_server(mock_listener, MockPeerBehavior::ServeInvalidBlock { valid_blocks: valid_blocks.clone(), invalid_block_index: 1, invalid_block }));
    node::NODES.insert(mock_addr.clone(), TcpStream::connect(mock_addr.clone()).await?);
    let result = node::download_blockchain(&mock_addr, 2).await; 
    assert!(result.is_err());
    let blockchain_guard = node::BLOCKCHAIN.read().await;
    assert_eq!(blockchain_guard.block_height(), valid_blocks.len() as u64); 
    Ok(())
}

#[tokio::test]
async fn test_download_blockchain_peer_sends_unexpected_message() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?.to_string();
    let blocks_before_unexpected = vec![create_test_block(Hash::zero(), 0, 0)];
    tokio::spawn(run_mock_server(mock_listener, MockPeerBehavior::ServeUnexpectedMessage { blocks_before_unexpected: blocks_before_unexpected.clone(), unexpected_message: Message::DiscoverNodes }));
    node::NODES.insert(mock_addr.clone(), TcpStream::connect(mock_addr.clone()).await?);
    let result = node::download_blockchain(&mock_addr, 2).await; 
    assert!(result.is_err());
    let blockchain_guard = node::BLOCKCHAIN.read().await;
    assert_eq!(blockchain_guard.block_height(), blocks_before_unexpected.len() as u64);
    Ok(())
}

// --- Tests for handler.rs (Client Requests) ---

#[tokio::test]
async fn test_handler_fetch_template() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        node::handler::handle_connection(socket).await; 
    });
    let mut client_stream = TcpStream::connect(server_addr).await?;
    let miner_pk = PrivateKey::new_key().public_key();
    let owner_priv = PrivateKey::new_key();
    let owner_pub = owner_priv.public_key();
    let utxo_hash = Hash::new(&"spendable_utxo_data");
    let utxo = TransactionOutput { value: 1000, unique_id: Uuid::new_v4(), pubkey: owner_pub.clone() };
    let mempool_tx = Transaction::new(
        vec![TransactionInput{prev_transaction_output_hash: utxo_hash, signature: Signature::sign_output(&utxo_hash, &owner_priv)}],
        vec![TransactionOutput{value: 500, unique_id: Uuid::new_v4(), pubkey: PrivateKey::new_key().public_key()}]
    );
    {
        let mut bc = node::BLOCKCHAIN.write().await;
        bc.utxos_mut().insert(utxo_hash, (false, utxo));
        bc.add_to_mempool(mempool_tx.clone())?;
    }
    Message::FetchTemplate(miner_pk.clone()).send_async(&mut client_stream).await?;
    match Message::receive_async(&mut client_stream).await {
        Ok(Message::Template(template)) => {
            assert_eq!(template.transactions[0].outputs[0].pubkey, miner_pk);
            assert_eq!(template.transactions.len(), 2); 
            assert_eq!(template.transactions[1].hash(), mempool_tx.hash());
        }
        Ok(m) => panic!("Expected Template, got {:?}", m),
        Err(e) => panic!("Receive error: {}", e),
    }
    Ok(())
}

#[tokio::test]
async fn test_handler_submit_template_valid() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        node::handler::handle_connection(socket).await; 
    });
    let mut client_stream = TcpStream::connect(server_addr).await?;
    let miner_pk = PrivateKey::new_key().public_key();
    let initial_height;
    let block_to_submit;
    {
        let mut bc = node::BLOCKCHAIN.write().await;
        initial_height = bc.block_height();
        let prev_hash = bc.blocks().last().map_or(Hash::zero(), |b| b.hash());
        let target = bc.target();
        let reward = bc.calculate_block_reward();
        let coinbase = Transaction::new(vec![], vec![TransactionOutput{value: reward, unique_id: Uuid::new_v4(), pubkey: miner_pk}]);
        let mut header = BlockHeader::new(Utc::now(), 0, prev_hash, MerkleRoot::calculate(&[coinbase.clone()]), target);
        assert!(header.mine(2_000_000), "Test setup: mining failed");
        block_to_submit = lib::types::Block::new(header, vec![coinbase]);
    }
    Message::SubmitTemplate(block_to_submit.clone()).send_async(&mut client_stream).await?;
    tokio::time::sleep(tokio::time::Duration::from_millis(200)).await; 
    let bc = node::BLOCKCHAIN.read().await;
    assert_eq!(bc.block_height(), initial_height + 1);
    assert_eq!(bc.blocks().last().unwrap().hash(), block_to_submit.hash());
    Ok(())
}

#[tokio::test]
async fn test_handler_new_transaction_valid() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        node::handler::handle_connection(socket).await; 
    });
    let mut client_stream = TcpStream::connect(server_addr).await?;
    let owner_priv = PrivateKey::new_key();
    let owner_pub = owner_priv.public_key();
    let utxo_hash = Hash::new(&"spendable_utxo_for_new_tx");
    let utxo = TransactionOutput { value: 1000, unique_id: Uuid::new_v4(), pubkey: owner_pub.clone() };
    {
        node::BLOCKCHAIN.write().await.utxos_mut().insert(utxo_hash, (false, utxo));
    }
    let valid_tx = Transaction::new(
        vec![TransactionInput{prev_transaction_output_hash: utxo_hash, signature: Signature::sign_output(&utxo_hash, &owner_priv)}],
        vec![TransactionOutput{value: 800, unique_id: Uuid::new_v4(), pubkey: PrivateKey::new_key().public_key()}]
    );
    Message::NewTransaction(valid_tx.clone()).send_async(&mut client_stream).await?;
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    let bc = node::BLOCKCHAIN.read().await;
    assert_eq!(bc.mempool().len(), 1);
    assert_eq!(bc.mempool()[0].1.hash(), valid_tx.hash());
    Ok(())
}

#[tokio::test]
async fn test_handler_fetch_block_found() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let block_to_fetch = create_test_block(Hash::zero(), 0, 0);
    {
        node::BLOCKCHAIN.write().await.add_block(block_to_fetch.clone())?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        node::handler::handle_connection(socket).await; 
    });
    let mut client_stream = TcpStream::connect(server_addr).await?;
    Message::FetchBlock(0).send_async(&mut client_stream).await?;
    match Message::receive_async(&mut client_stream).await {
        Ok(Message::NewBlock(b)) => assert_eq!(b.hash(), block_to_fetch.hash()),
        Ok(m) => panic!("Expected NewBlock, got {:?}", m),
        Err(e) => panic!("Receive error: {}", e),
    }
    Ok(())
}

#[tokio::test]
async fn test_handler_fetch_block_not_found() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        node::handler::handle_connection(socket).await; 
    });
    let mut client_stream = TcpStream::connect(server_addr).await?;
    Message::FetchBlock(0).send_async(&mut client_stream).await?;
    match Message::receive_async(&mut client_stream).await {
        Ok(m) => panic!("Expected connection close or error, got {:?}", m),
        Err(_) => (), 
    }
    Ok(())
}

#[tokio::test]
async fn test_handler_fetch_utxos() -> Result<()> {
    reset_global_blockchain().await;
    clear_global_nodes().await;
    let target_pk = PrivateKey::new_key().public_key();
    let utxo1_hash = Hash::new(&"utxo1");
    let utxo1 = TransactionOutput { value: 100, unique_id: Uuid::new_v4(), pubkey: target_pk.clone() };
    let utxo2_hash = Hash::new(&"utxo2");
    let utxo2 = TransactionOutput { value: 200, unique_id: Uuid::new_v4(), pubkey: target_pk.clone() };
    {
        let mut bc = node::BLOCKCHAIN.write().await;
        bc.utxos_mut().insert(utxo1_hash, (false, utxo1.clone()));
        bc.utxos_mut().insert(utxo2_hash, (true, utxo2.clone())); 
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        node::handler::handle_connection(socket).await; 
    });
    let mut client_stream = TcpStream::connect(server_addr).await?;
    Message::FetchUTXOs(target_pk.clone()).send_async(&mut client_stream).await?;
    match Message::receive_async(&mut client_stream).await {
        Ok(Message::UTXOs(utxos)) => {
            assert_eq!(utxos.len(), 2);
            assert!(utxos.iter().any(|(out, marked)| out.value == 100 && !*marked && out.pubkey == target_pk));
            assert!(utxos.iter().any(|(out, marked)| out.value == 200 && *marked && out.pubkey == target_pk));
        }
        Ok(m) => panic!("Expected UTXOs, got {:?}", m),
        Err(e) => panic!("Receive error: {}", e),
    }
    Ok(())
}
