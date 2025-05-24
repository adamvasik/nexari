use anyhow::{anyhow, Result};
use lib::{
    crypto::{PrivateKey, PublicKey},
    network::Message,
    types::{Block, BlockHeader},
    utils::Saveable,
};
use miner::Miner; // Assuming Miner is made public from main.rs or lib.rs of the miner crate
use std::{
    net::SocketAddr,
    sync::{atomic::Ordering, Arc},
    time::Duration as StdDuration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex as TokioMutex, // Renamed to avoid clash if std::sync::Mutex is brought in
    time::timeout,
};

// Helper to create a dummy public key file and return the PublicKey and its path
fn create_dummy_public_key_file() -> Result<(PublicKey, String)> {
    let temp_dir = tempfile::tempdir()?;
    let file_path = temp_dir.path().join("test_miner_pubkey.pem");
    let priv_key = PrivateKey::new_key();
    let pub_key = priv_key.public_key();
    pub_key.save_to_file(&file_path)?;
    Ok((pub_key, file_path.to_str().unwrap().to_string()))
}

struct MockNode {
    listener: TcpListener,
    // Use an Arc<TokioMutex<Option<TcpStream>>> to hold the accepted stream if needed across awaits or tasks
    // For simple request-response, can handle stream within the accept loop.
    // Behavior can be more complex, e.g. using channels to control responses.
    // For now, keep it simple.
}

impl MockNode {
    async fn new() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        Ok(Self { listener })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    // Handles a single connection, expecting one message and sending one response.
    async fn expect_message_and_respond(
        &self,
        expected_request: Message, // Simplified: check type, not content for now
        response_to_send: Message,
    ) -> Result<()> {
        let (mut stream, _addr) = timeout(StdDuration::from_secs(1), self.listener.accept()).await??;
        println!("MockNode: Accepted connection from {}", _addr);

        match timeout(StdDuration::from_secs(1), Message::receive_async(&mut stream)).await? {
            Ok(received_message) => {
                println!("MockNode: Received message: {:?}", received_message);
                // Basic type check. More specific checks can be added per test.
                if std::mem::discriminant(&received_message) == std::mem::discriminant(&expected_request) {
                    println!("MockNode: Sending response: {:?}", response_to_send);
                    timeout(StdDuration::from_secs(1), response_to_send.send_async(&mut stream)).await??;
                } else {
                    return Err(anyhow!(
                        "MockNode: Received unexpected message type. Expected {:?}, got {:?}",
                        expected_request, received_message
                    ));
                }
            }
            Err(e) => return Err(anyhow!("MockNode: Failed to receive message: {}", e)),
        }
        Ok(())
    }
    
    // Handles a connection, expects a message, allows custom handler for response
    async fn handle_connection_with_custom_logic<F, Fut>(
        &self,
        handler_fn: F,
    ) -> Result<()>
    where
        F: FnOnce(Message, TcpStream) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let (stream, _addr) = timeout(StdDuration::from_secs(1), self.listener.accept()).await??;
        println!("MockNode: Accepted connection from {} for custom logic", _addr);
        
        match timeout(StdDuration::from_secs(1), Message::receive_async(&stream)).await? {
            Ok(received_message) => {
                handler_fn(received_message, stream).await?;
            }
            Err(e) => return Err(anyhow!("MockNode: Failed to receive message for custom logic: {}", e)),
        }
        Ok(())
    }
}

// Test Miner::new()
#[tokio::test]
async fn test_miner_new_connects_to_node() -> Result<()> {
    let mock_node = MockNode::new().await?;
    let node_addr = mock_node.local_addr()?.to_string();
    let (miner_pub_key, pub_key_file_path) = create_dummy_public_key_file()?;

    // Spawn a task for the mock node to accept the connection
    // For this simple test, the mock node doesn't need to do much beyond accepting.
    tokio::spawn(async move {
        match timeout(StdDuration::from_secs(1),mock_node.listener.accept()).await {
            Ok(Ok((_socket, addr))) => {
                println!("MockNode: Successfully accepted connection from miner at {}", addr);
            }
            Ok(Err(e)) => eprintln!("MockNode: Failed to accept connection: {}", e),
            Err(_) => eprintln!("MockNode: Timeout waiting for miner to connect."),
        }
    });

    match timeout(StdDuration::from_secs(2), Miner::new(node_addr, miner_pub_key)).await {
        Ok(Ok(_miner)) => {
            // Miner successfully created and connected
            println!("Miner successfully connected to mock node.");
        }
        Ok(Err(e)) => {
            panic!("Miner::new failed: {}", e);
        }
        Err(_) => {
            panic!("Miner::new timed out - did it connect to the mock node?");
        }
    }
    
    // Cleanup dummy file (optional, as it's in temp dir)
    std::fs::remove_file(pub_key_file_path)?;
    Ok(())
}

// Helper to create a dummy block template
fn create_dummy_block_template(miner_pk: PublicKey) -> Block {
    use lib::types::{BlockHeader, Transaction, TransactionOutput};
    use lib::sha256::Hash;
    use lib::utils::MerkleRoot;
    use lib::U256;
    use chrono::Utc;
    use uuid::Uuid;

    let coinbase = Transaction::new(vec![], vec![TransactionOutput {
        value: 5000000000, // Example reward
        unique_id: Uuid::new_v4(),
        pubkey: miner_pk,
    }]);
    let header = BlockHeader::new(
        Utc::now(),
        0, // nonce
        Hash::zero(), // prev_block_hash
        MerkleRoot::calculate(&[coinbase.clone()]),
        U256::max_value(), // target (easy)
    );
    Block::new(header, vec![coinbase])
}

// Test Miner::fetch_template() - successful case
#[tokio::test]
async fn test_miner_fetch_template_success() -> Result<()> {
    let mock_node = MockNode::new().await?;
    let node_addr = mock_node.local_addr()?.to_string();
    let (miner_pub_key, pub_key_file_path) = create_dummy_public_key_file()?;
    
    let expected_template = create_dummy_block_template(miner_pub_key.clone());
    let response_to_send = Message::Template(expected_template.clone());

    tokio::spawn(async move {
        mock_node.expect_message_and_respond(
            Message::FetchTemplate(miner_pub_key.clone()), // This clone is for discriminant check
            response_to_send
        ).await.unwrap_or_else(|e| eprintln!("MockNode error for fetch_template_success: {}", e));
    });

    let miner = Miner::new(node_addr, miner_pub_key.clone()).await?;
    
    match timeout(StdDuration::from_secs(2), miner.fetch_template_for_test()).await {
        Ok(Ok(_)) => {
            let template_guard = miner.current_template_for_test().lock().unwrap();
            let template_in_miner = template_guard.as_ref().expect("Template not set in miner");
            assert_eq!(template_in_miner.hash(), expected_template.hash());
            assert!(miner.mining_status_for_test().load(Ordering::Relaxed), "Mining flag not set to true");
        }
        Ok(Err(e)) => panic!("miner.fetch_template failed: {}", e),
        Err(_) => panic!("miner.fetch_template timed out"),
    }

    std::fs::remove_file(pub_key_file_path)?;
    Ok(())
}

// Test Miner::fetch_template() - unexpected message
#[tokio::test]
async fn test_miner_fetch_template_unexpected_message() -> Result<()> {
    let mock_node = MockNode::new().await?;
    let node_addr = mock_node.local_addr()?.to_string();
    let (miner_pub_key, pub_key_file_path) = create_dummy_public_key_file()?;

    // Node will send DiscoverNodes instead of a Template
    let unexpected_response = Message::DiscoverNodes; 
    
    tokio::spawn(async move {
        mock_node.expect_message_and_respond(
            Message::FetchTemplate(miner_pub_key.clone()),
            unexpected_response
        ).await.unwrap_or_else(|e| eprintln!("MockNode error for fetch_template_unexpected: {}", e));
    });

    let miner = Miner::new(node_addr, miner_pub_key.clone()).await?;

    match timeout(StdDuration::from_secs(2), miner.fetch_template_for_test()).await {
        Ok(Ok(_)) => panic!("fetch_template should have failed due to unexpected message"),
        Ok(Err(e)) => {
            assert!(e.to_string().contains("Unexpected message received"), "Error message mismatch: {}", e);
        }
        Err(_) => panic!("miner.fetch_template timed out"),
    }
    
    assert!(!miner.mining_status_for_test().load(Ordering::Relaxed), "Mining flag should be false after error");
    assert!(miner.current_template_for_test().lock().unwrap().is_none(), "Template should be None after error");

    std::fs::remove_file(pub_key_file_path)?;
    Ok(())
}

// --- Tests for Miner::validate_template ---

#[tokio::test]
async fn test_miner_validate_template_node_responds_valid() -> Result<()> {
    let mock_node = MockNode::new().await?;
    let node_addr = mock_node.local_addr()?.to_string();
    let (miner_pub_key, pub_key_file_path) = create_dummy_public_key_file()?;
    
    let initial_template = create_dummy_block_template(miner_pub_key.clone());
    
    tokio::spawn(async move {
        mock_node.expect_message_and_respond(
            Message::ValidateTemplate(initial_template.clone()), // Miner will send its current template
            Message::TemplateValidity(true)
        ).await.unwrap_or_else(|e| eprintln!("MockNode error for validate_template_valid: {}", e));
    });

    let miner = Miner::new(node_addr, miner_pub_key.clone()).await?;
    // Manually set current template and mining status
    *miner.current_template_for_test().lock().unwrap() = Some(initial_template.clone());
    miner.mining_status_for_test().store(true, Ordering::Relaxed);

    match timeout(StdDuration::from_secs(2), miner.validate_template_for_test()).await {
        Ok(Ok(_)) => {
            assert!(miner.mining_status_for_test().load(Ordering::Relaxed), "Mining flag should remain true");
            let template_guard = miner.current_template_for_test().lock().unwrap();
            assert!(template_guard.is_some(), "Template should still be present");
            assert_eq!(template_guard.as_ref().unwrap().hash(), initial_template.hash(), "Template should not have changed");
        }
        Ok(Err(e)) => panic!("miner.validate_template failed: {}", e),
        Err(_) => panic!("miner.validate_template timed out"),
    }

    std::fs::remove_file(pub_key_file_path)?;
    Ok(())
}

#[tokio::test]
async fn test_miner_validate_template_node_responds_invalid() -> Result<()> {
    let mock_node = MockNode::new().await?;
    let node_addr = mock_node.local_addr()?.to_string();
    let (miner_pub_key, pub_key_file_path) = create_dummy_public_key_file()?;
    
    let initial_template = create_dummy_block_template(miner_pub_key.clone());

    tokio::spawn(async move {
        mock_node.expect_message_and_respond(
            Message::ValidateTemplate(initial_template.clone()),
            Message::TemplateValidity(false)
        ).await.unwrap_or_else(|e| eprintln!("MockNode error for validate_template_invalid: {}", e));
    });

    let miner = Miner::new(node_addr, miner_pub_key.clone()).await?;
    *miner.current_template_for_test().lock().unwrap() = Some(initial_template.clone());
    miner.mining_status_for_test().store(true, Ordering::Relaxed);

    match timeout(StdDuration::from_secs(2), miner.validate_template_for_test()).await {
        Ok(Ok(_)) => {
            assert!(!miner.mining_status_for_test().load(Ordering::Relaxed), "Mining flag should be false");
            assert!(miner.current_template_for_test().lock().unwrap().is_none(), "Template should be cleared");
        }
        Ok(Err(e)) => panic!("miner.validate_template failed: {}", e),
        Err(_) => panic!("miner.validate_template timed out"),
    }

    std::fs::remove_file(pub_key_file_path)?;
    Ok(())
}

#[tokio::test]
async fn test_miner_validate_template_no_current_template() -> Result<()> {
    let mock_node = MockNode::new().await?; // Listener needed, though no interaction expected
    let node_addr = mock_node.local_addr()?.to_string();
    let (miner_pub_key, pub_key_file_path) = create_dummy_public_key_file()?;

    // No mock node interaction is strictly expected as miner shouldn't send ValidateTemplate
    // But we need the listener for Miner::new() to connect.
    // The mock_node task can just accept and do nothing or timeout.
    tokio::spawn(async move {
         match timeout(StdDuration::from_millis(200), mock_node.listener.accept()).await {
            Ok(Ok((_socket, _addr))) => {
                // Connection made, do nothing further for this test.
                println!("MockNode (no_current_template_test): Accepted connection, will do nothing.");
            }
            _ => { /* Timeout or error is fine, as no message should be sent by miner */ }
         }
    });

    let miner = Miner::new(node_addr, miner_pub_key.clone()).await?;
    // Ensure no template and not mining
    *miner.current_template_for_test().lock().unwrap() = None;
    miner.mining_status_for_test().store(false, Ordering::Relaxed);

    // validate_template should not error and not change state
    match timeout(StdDuration::from_secs(1), miner.validate_template_for_test()).await {
        Ok(Ok(_)) => {
            assert!(!miner.mining_status_for_test().load(Ordering::Relaxed), "Mining flag should remain false");
            assert!(miner.current_template_for_test().lock().unwrap().is_none(), "Template should remain None");
        }
        Ok(Err(e)) => panic!("miner.validate_template failed unexpectedly: {}", e),
        Err(_) => panic!("miner.validate_template timed out unexpectedly"),
    }
    
    std::fs::remove_file(pub_key_file_path)?;
    Ok(())
}
