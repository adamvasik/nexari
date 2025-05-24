//! Miner for the simplified Bitcoin-like blockchain.
//!
//! This binary connects to a specified node, fetches block templates,
//! mines blocks, and submits them back to the node.
//!
//! It takes command-line arguments for the node's address and the path
//! to a file containing the miner's public key.

use anyhow::{anyhow, Result};
use clap::Parser;
use lib::{crypto::PublicKey, network::Message, types::Block, utils::Saveable};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};
use tokio::{
    net::TcpStream,
    sync::Mutex,
    time::{interval, Duration},
};

/// Command-line arguments for the miner.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// The network address (e.g., `localhost:9000`) of the node to connect to.
    #[arg(short, long)]
    address: String,
    /// Path to the file containing the miner's public key in PEM format.
    /// This public key will be used for the coinbase transaction reward.
    #[arg(short, long)]
    public_key_file: String,
}

/// Represents the state and logic for the miner.
struct Miner {
    /// The public key of the miner, used for receiving mining rewards.
    public_key: PublicKey,
    /// A thread-safe, mutable TCP stream for communication with the node.
    stream: Mutex<TcpStream>,
    /// The current block template received from the node that the miner is working on.
    /// Wrapped in `Arc<Mutex<Option<Block>>>` for shared access between the main async task and the mining thread.
    current_template: Arc<std::sync::Mutex<Option<Block>>>,
    /// An atomic boolean flag indicating whether the mining thread should be actively mining.
    mining: Arc<AtomicBool>,
    /// A flume sender to send a successfully mined block from the mining thread to the main async task.
    mined_block_sender: flume::Sender<Block>,
    /// A flume receiver for the main async task to receive a mined block from the mining thread.
    mined_block_receiver: flume::Receiver<Block>,
}

impl Miner {
    /// Creates a new `Miner` instance.
    ///
    /// Establishes a TCP connection to the specified node address and initializes
    /// the miner's state, including setting up a communication channel for mined blocks.
    ///
    /// # Arguments
    ///
    /// * `address` - The network address of the node to connect to.
    /// * `public_key` - The miner's public key for receiving rewards.
    ///
    /// # Returns
    ///
    /// A `Result` containing the new `Miner` instance if successful, or an error
    /// if the connection to the node fails.
    async fn new(address: String, public_key: PublicKey) -> Result<Self> {
        let stream = TcpStream::connect(&address).await?;
        let (mined_block_sender, mined_block_receiver) = flume::unbounded();
        Ok(Self {
            public_key,
            stream: Mutex::new(stream),
            current_template: Arc::new(std::sync::Mutex::new(None)),
            mining: Arc::new(AtomicBool::new(false)),
            mined_block_sender,
            mined_block_receiver,
        })
    }

    /// Runs the main loop of the miner.
    ///
    /// This function spawns a separate thread for the mining process and then enters
    /// an asynchronous loop that:
    /// 1. Periodically (every 5 seconds) fetches a new block template from the node
    ///    or validates the current one.
    /// 2. Listens for successfully mined blocks sent from the mining thread.
    /// 3. Submits any mined block to the node.
    ///
    /// # Returns
    ///
    /// A `Result` that resolves if the loop exits due to an error, or runs indefinitely.
    async fn run(&self) -> Result<()> {
        self.spawn_mining_thread();
        let mut template_interval = interval(Duration::from_secs(5));
        loop {
            let receiver_clone = self.mined_block_receiver.clone();
            tokio::select! {
                _ = template_interval.tick() => {
                    self.fetch_and_validate_template().await?;
                }
                Ok(mined_block) = receiver_clone.recv_async() => {
                    self.submit_block(mined_block).await?;
                }
            }
        }
    }

    /// Spawns a new thread dedicated to the mining process.
    ///
    /// The mining thread continuously checks if it should be mining and if a current
    /// block template is available. If so, it attempts to mine the block by calling
    /// `block.header.mine()`. If a block is successfully mined, it's sent to the
    /// main async task via the `mined_block_sender` channel.
    ///
    /// # Returns
    ///
    /// A `thread::JoinHandle<()>` for the spawned mining thread.
    fn spawn_mining_thread(&self) -> thread::JoinHandle<()> {
        let template_arc = self.current_template.clone();
        let mining_flag = self.mining.clone();
        let sender_channel = self.mined_block_sender.clone();

        thread::spawn(move || loop {
            if mining_flag.load(Ordering::Relaxed) {
                let current_block_template: Option<Block>;
                {
                    // Scope for MutexGuard
                    let template_option = template_arc.lock().unwrap();
                    current_block_template = template_option.clone();
                } // MutexGuard is dropped here

                if let Some(mut block) = current_block_template {
                    println!("Mining block with target: {}", block.header.target);
                    if block.header.mine(2_000_000) {
                        // Mine in steps
                        println!("Block mined: {}", block.hash());
                        if sender_channel.send(block).is_ok() {
                            mining_flag.store(false, Ordering::Relaxed); // Stop mining current template
                        } else {
                            // Channel disconnected, main task might have exited.
                            println!("Failed to send mined block, channel disconnected.");
                            mining_flag.store(false, Ordering::Relaxed);
                            return; // Exit mining thread
                        }
                    }
                }
            }
            // Yield to avoid busy-waiting if not mining or no template.
            // A more sophisticated approach might use a condition variable or waker.
            thread::sleep(std::time::Duration::from_millis(100));
        })
    }

    /// Fetches a new block template from the node or validates the current one.
    ///
    /// If the miner is not currently mining (e.g., at startup or after submitting a block),
    /// it fetches a new template. If it is already mining, it validates the current template
    /// to ensure it's still valid (e.g., previous block hasn't changed).
    async fn fetch_and_validate_template(&self) -> Result<()> {
        if !self.mining.load(Ordering::Relaxed) {
            println!("Not currently mining. Fetching new template.");
            self.fetch_template().await?;
        } else {
            println!("Currently mining. Validating current template.");
            self.validate_template().await?;
        }
        Ok(())
    }

    /// Fetches a new block template from the connected node.
    ///
    /// Sends a `FetchTemplate` message and expects a `Template` message in response.
    /// If successful, updates `current_template` and sets the `mining` flag to true.
    async fn fetch_template(&self) -> Result<()> {
        let message = Message::FetchTemplate(self.public_key.clone());
        let mut stream_lock = self.stream.lock().await;
        message.send_async(&mut *stream_lock).await?;

        match Message::receive_async(&mut *stream_lock).await? {
            Message::Template(template) => {
                println!(
                    "Received new template with target: {}",
                    template.header.target
                );
                *self.current_template.lock().unwrap() = Some(template);
                self.mining.store(true, Ordering::Relaxed);
                Ok(())
            }
            _ => Err(anyhow!(
                "Unexpected message received when fetching template"
            )),
        }
    }

    /// Validates the current block template with the connected node.
    ///
    /// Sends a `ValidateTemplate` message with the current template. If the node
    /// responds that the template is no longer valid, the `mining` flag is set to false.
    async fn validate_template(&self) -> Result<()> {
        // Clone the template outside the lock's scope if possible, or ensure lock is dropped.
        let template_to_validate: Option<Block> = { // Introduce a scope for the lock
            let template_guard = self.current_template.lock().unwrap();
            template_guard.clone() // Clone the Option<Block>
        }; // MutexGuard for current_template is dropped here

        if let Some(template) = template_to_validate {
            let message = Message::ValidateTemplate(template); // template is now an owned value
            let mut stream_lock = self.stream.lock().await;
            message.send_async(&mut *stream_lock).await?;

            // The stream_lock (tokio::sync::MutexGuard) is held across this await, which is fine.
            match Message::receive_async(&mut *stream_lock).await? {
                Message::TemplateValidity(valid) => {
                    if !valid {
                        println!("Current template is no longer valid. Stopping mining.");
                        self.mining.store(false, Ordering::Relaxed);
                        // Lock again to modify current_template
                        *self.current_template.lock().unwrap() = None; 
                    } else {
                        println!("Current template is still valid.");
                    }
                    Ok(())
                }
                _ => Err(anyhow!(
                    "Unexpected message received when validating template"
                )),
            }
        } else {
            // No current template to validate, perhaps try fetching one.
            println!("No current template to validate. Will attempt to fetch one.");
            self.mining.store(false, Ordering::Relaxed); // Ensure mining is stopped
            Ok(())
        }
    }

    /// Submits a successfully mined block to the connected node.
    ///
    /// Sends a `SubmitTemplate` message containing the mined block.
    /// After submission, sets the `mining` flag to false to await a new template.
    ///
    /// # Arguments
    ///
    /// * `block` - The `Block` that has been successfully mined.
    async fn submit_block(&self, block: Block) -> Result<()> {
        println!("Submitting mined block: {}", block.hash());
        let message = Message::SubmitTemplate(block);
        let mut stream_lock = self.stream.lock().await;
        message.send_async(&mut *stream_lock).await?;
        self.mining.store(false, Ordering::Relaxed); // Stop mining until new template
        *self.current_template.lock().unwrap() = None; // Clear submitted template
        println!("Block submitted successfully.");
        Ok(())
    }

    // --- Test Helper Methods ---
    // These methods are primarily for testing purposes to inspect internal state or trigger actions.
    // In a production scenario, direct access to these might be different.

    #[doc(hidden)] // Hide from public documentation if not truly part of public API
    pub fn current_template_for_test(&self) -> Arc<std::sync::Mutex<Option<Block>>> {
        self.current_template.clone()
    }

    #[doc(hidden)]
    pub fn mining_status_for_test(&self) -> Arc<AtomicBool> {
        self.mining.clone()
    }
    
    #[doc(hidden)]
    pub async fn fetch_template_for_test(&self) -> Result<()> {
        self.fetch_template().await
    }

    #[doc(hidden)]
    pub async fn validate_template_for_test(&self) -> Result<()> {
        self.validate_template().await
    }

    #[doc(hidden)]
    pub async fn submit_block_for_test(&self, block: Block) -> Result<()> {
        self.submit_block(block).await
    }
    
    #[doc(hidden)]
    pub fn mined_block_sender_for_test(&self) -> flume::Sender<Block> {
        self.mined_block_sender.clone()
    }
}

/// Main entry point for the miner application.
///
/// Parses command-line arguments for the node address and public key file,
/// initializes the `Miner`, and starts its main processing loop.
#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let public_key = PublicKey::load_from_file(&cli.public_key_file).map_err(|e| {
        anyhow!(
            "Error reading public key file {}: {}",
            cli.public_key_file,
            e
        )
    })?;

    println!(
        "Miner starting. Node address: {}, Public key file: {}",
        cli.address, cli.public_key_file
    );
    let miner = Miner::new(cli.address, public_key).await?;
    if let Err(e) = miner.run().await {
        eprintln!("Miner exited with an error: {}", e);
        // Optionally, exit with a non-zero status code
        // std::process::exit(1);
    }
    Ok(())
}
