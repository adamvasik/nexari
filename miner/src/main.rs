//! Miner for the simplified Bitcoin-like blockchain.
//!
//! This binary connects to a specified node, fetches block templates,
//! mines blocks, and submits them back to the node.
//!
//! It takes command-line arguments for the node's address and the path
//! to a file containing the miner's public key.

// Module declarations
mod miner_trait;
mod cpu_miner;
mod gpu_miner;
mod tpu_miner;

use lib::{crypto::PublicKey, types::{Block, BlockHeader}, utils::Saveable, network::Message};
use std::{sync::{atomic::{AtomicBool, Ordering}, Arc}, thread, time::Instant};
use tokio::{net::TcpStream, sync::Mutex as TokioMutex, time::{interval, Duration}}; // Renamed Mutex to avoid conflict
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
use num_cpus;

// Use statements for new modules
use miner_trait::MinerBackend;
use cpu_miner::CpuMiner;
use gpu_miner::GpuMiner;
use tpu_miner::TpuMiner;


#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// The network address (e.g., `localhost:9000`) of the node to connect to.
    #[arg(short, long)]
    address: String,
    /// Path to the file containing the miner's public key in PEM format.
    /// This public key will be used for the coinbase transaction reward.
    #[arg(short, long)]
    public_key_file: String,
    #[arg(long, short = 't', help = "Number of mining threads (defaults to number of logical CPUs)")]
    threads: Option<usize>,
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
    stream: TokioMutex<TcpStream>, // Use Tokio's Mutex for async contexts
    current_template: Arc<std::sync::Mutex<Option<Block>>>, // std::sync::Mutex for data shared between threads
    mining_active_flag: Arc<AtomicBool>,
    mined_block_sender: flume::Sender<Block>,
    /// A flume receiver for the main async task to receive a mined block from the mining thread.
    mined_block_receiver: flume::Receiver<Block>,
    mined_block_receiver: flume::Receiver<Block>,
    num_threads_for_cpu: usize, // Specifically for CPU miner
    backends: Vec<Box<dyn MinerBackend>>,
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
    async fn new(address: String, public_key: PublicKey, num_threads_for_cpu: usize) -> Result<Self> {
        let stream = TcpStream::connect(&address).await?;
        let (mined_block_sender, mined_block_receiver) = flume::unbounded();

        let mut backends: Vec<Box<dyn MinerBackend>> = Vec::new();
        
        // Add CPU Miner
        backends.push(Box::new(CpuMiner::new()));
        println!("Registered CPU Miner.");

        // Add GPU Miner (conditionally)
        if cfg!(feature = "opencl") || cfg!(feature = "cuda") {
            if let Some(gpu_miner) = GpuMiner::new() {
                println!("Registered GPU Miner (Features: {}).", gpu_miner.name());
                backends.push(Box::new(gpu_miner));
            } else {
                println!("GPU Miner initialization failed or no GPU features enabled/available.");
            }
        } else {
            println!("GPU Miner not compiled (no 'opencl' or 'cuda' features).");
        }
        
        // Add TPU Miner (conditionally, or always if it's just a stub without specific features)
        if let Some(tpu_miner) = TpuMiner::new() { // Assuming TpuMiner::new() returns Option<Self>
            println!("Registered TPU Miner.");
            backends.push(Box::new(tpu_miner));
        } else {
            println!("TPU Miner initialization failed (if it had specific checks).");
        }


        Ok(Self {
            public_key,
            stream: TokioMutex::new(stream),
            current_template: Arc::new(std::sync::Mutex::new(None)),
            mining_active_flag: Arc::new(AtomicBool::new(false)),
            mined_block_sender,
            mined_block_receiver,
            mined_block_receiver,
            num_threads_for_cpu, // Store for passing to CPU backend
            backends,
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
        self.spawn_mining_control_loop(); // Renamed
        let mut template_interval = interval(Duration::from_secs(5));
        loop {
            let receiver_clone = self.mined_block_receiver.clone();
            let mined_block_receiver_clone = self.mined_block_receiver.clone();
            tokio::select! {
                _ = template_interval.tick() => {
                _ = template_interval.tick() => {
                    self.fetch_and_validate_template().await?;
                }
                Ok(mined_block) = receiver_clone.recv_async() => {
                Ok(mined_block) = mined_block_receiver_clone.recv_async() => {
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
    fn spawn_mining_control_loop(&self) -> thread::JoinHandle<()> {
        let template_arc = self.current_template.clone();
        let mining_flag_arc = self.mining_active_flag.clone();
        let sender_clone = self.mined_block_sender.clone();
        let backends_arc = Arc::new(self.backends.iter().map(|b| b.name()).collect::<Vec<String>>()); // Just for logging names
                                                                                                   // Actual backend calls will need to handle Box<dyn MinerBackend> properly.
                                                                                                   // This is complex because Vec<Box<dyn MinerBackend>> is not easily Clone or Send for Arc if not careful.
                                                                                                   // For simplicity, let's pass what's needed or reconstruct.
                                                                                                   // A better way: Arc references to individual backends if they need to be shared,
                                                                                                   // or the main Miner struct is Arc-ed and methods are called.
                                                                                                   // For now, the mining loop will be more complex.

        // This needs to be rethought. The backends Vec<Box<dyn Trait>> isn't directly Send + Sync for Arc sharing.
        // The simplest way is for the mining_control_loop to own or have access to the backends
        // and iterate them directly. This means the Miner struct itself might need to be Arc-ed
        // if this loop is spawned as a separate long-running thread like before.

        // Let's simplify: the control loop iterates through backends when a template is ready.
        // It's not a constantly running parallel task for *all* backends simultaneously in this design,
        // but rather tries them sequentially for a given template.

        // The previous `start_parallel_mining_task` was for ONE backend (CPU).
        // Now, `mining_control_loop` will manage attempts across multiple backends.

        let mining_active_flag = self.mining_active_flag.clone();
        let current_template_lock = self.current_template.clone();
        let mined_block_sender = self.mined_block_sender.clone();
        // num_threads_for_cpu is needed for the CpuMiner.
        let num_cpu_threads = self.num_threads_for_cpu; 
        
        // This is tricky: Vec<Box<dyn MinerBackend>> is not Clone.
        // If this loop is a separate thread, it needs a way to access backends.
        // One way: Arc<Vec<Arc<dyn MinerBackend>>> or pass miner_control itself.
        // For now, let's assume this runs in a context that can access self.backends.
        // This implies `spawn_mining_control_loop` might not be a simple detached thread anymore
        // if it directly uses `self.backends`.
        // Let's make it a blocking task for now, managed by the main async context of `run`.
        // This is a conceptual shift from the previous detached CPU mining thread.
        
        // To keep it as a spawned thread, we need to make backends shareable.
        // This is a major design point. For scaffolding, let's assume we can iterate them.
        // This part of the code will be simplified for now and marked for proper threading review.
        
        // Placeholder: The actual iteration and calling of backends will happen
        // when a new template is received and mining_active_flag is true.
        // This function will just ensure the loop is conceptually there.
        // The real work moves to where new templates are processed.

        // For now, let's keep the structure similar to before, but it will be more of a
        // reactive loop that gets triggered when a new template is available.
        // The main async loop in `run` will drive this.
        // So, `spawn_mining_control_loop` might not be the right name anymore.
        // Let's rename it to `handle_mining_attempt` and call it when a template is ready.

        // This function becomes the core logic when a template is ready.
        // It's called by `run` when `mining_active_flag` is true.
        // This is no longer a separately spawned thread in the old way.
        // The main `run` loop will handle template updates and then trigger this.
        // So, this function will be removed and its logic integrated into `run` or a helper.

        // For the purpose of this refactoring, let's assume the main `run` loop
        // will now directly manage calling the backends when a template is ready.
        // The old `start_parallel_mining_task` is effectively being replaced by the
        // new logic within `run` that iterates over `self.backends`.

        // The following is a conceptual placeholder for the new mining loop logic,
        // which would be integrated into the main async select loop in `run`.
        // This is NOT a direct replacement for `start_parallel_mining_task` as a spawned thread.
        // It's the logic that runs when a template is available.
        
        // This function will be removed. See `run_mining_cycle` method below.
        
        // This is just to satisfy the return type for now.
        // The actual mining loop will be different.
        thread::spawn(|| {})
    }


    // New method to handle a single mining cycle with current template and backends
    async fn run_mining_cycle(&self) -> Result<()> {
        if !self.mining_active_flag.load(Ordering::Relaxed) {
            return Ok(()); // Not supposed to be mining
        }

        let template_opt = self.current_template.lock().unwrap().clone();
        if let Some(block_template) = template_opt {
            println!("[Miner] Starting new mining cycle for target: {}", block_template.header.target);

            let stop_signal = Arc::new(AtomicBool::new(false));
            // found_nonce_feedback is per-template attempt, shared by all backends for this attempt.
            let found_nonce_feedback = Arc::new(std::sync::Mutex::new(None::<u64>)); 

            for backend in &self.backends {
                if stop_signal.load(Ordering::Relaxed) {
                    break; // A backend (or this loop) already found a nonce for this template
                }
                println!("[Miner] Trying backend: {}", backend.name());
                let mining_start_time = Instant::now();

                // Each backend's mine_block is blocking or manages its own async.
                // For this scaffold, assume it's blocking.
                // We need to run this in a way that doesn't block the main async loop for too long
                // if backends are truly blocking. This might involve `tokio::task::spawn_blocking`.
                
                let template_clone = block_template.clone();
                let stop_signal_clone = stop_signal.clone();
                let feedback_clone = found_nonce_feedback.clone();
                let num_cpu_threads_clone = self.num_threads_for_cpu; // Pass relevant config

                // Making the backend call itself blocking for now as per trait design
                // In a real scenario, for true parallelism of backends, each would be spawned.
                let result = backend.mine_block(
                    &template_clone, 
                    stop_signal_clone, 
                    num_cpu_threads_clone, 
                    feedback_clone.clone()
                );
                
                let duration = mining_start_time.elapsed();
                println!("[Miner] Backend {} finished in {:?}.", backend.name(), duration);

                if let Some(mined_block) = result {
                    println!("[Miner] Backend {} found a block: {}", backend.name(), mined_block.header.hash);
                    self.mining_active_flag.store(false, Ordering::Relaxed);
                    if self.mined_block_sender.send(mined_block).is_err() {
                        eprintln!("[Miner] Failed to send mined block to submission channel.");
                    }
                    stop_signal.store(true, Ordering::Relaxed); // Ensure others stop
                    return Ok(()); // Mining cycle complete for this template
                }

                // Check feedback mechanism even if backend returned None (another thread in CPU miner might have set it)
                if let Some(nonce_val) = *feedback_clone.lock().unwrap() {
                    if stop_signal.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                        println!("[Miner] Nonce {} reported via feedback after backend {} finished.", nonce_val, backend.name());
                        let mut final_block = template_clone;
                        final_block.header.nonce = nonce_val;
                        final_block.header.hash = final_block.header.calculate_hash();
                        
                        self.mining_active_flag.store(false, Ordering::Relaxed);
                        if self.mined_block_sender.send(final_block).is_err() {
                            eprintln!("[Miner] Failed to send mined block (from feedback) to submission channel.");
                        }
                        return Ok(());
                    }
                }
            }
            // If loop finishes and no block found by any backend directly returning Some(Block)
            // or by setting feedback that this loop picked up first.
            if !stop_signal.load(Ordering::Relaxed) { // Check if stop_signal was set by a concurrent feedback
                 println!("[Miner] No backend found a nonce for the current template in this cycle.");
            }
        } else {
            println!("Currently mining. Validating current template.");
            self.validate_template().await?;
            // No template, ensure mining is off
            self.mining_active_flag.store(false, Ordering::Relaxed);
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

    async fn fetch_and_validate_template(&self) -> Result<()> {
        // This function is now responsible for fetching AND triggering a mining attempt if successful.
        let was_actively_mining = self.mining_active_flag.load(Ordering::Relaxed);
        if was_actively_mining {
             println!("Currently mining, validating existing template first.");
            // It's important that validate_template sets mining_active_flag to false if template is invalid
            self.validate_template().await?; 
        }

        // If not mining (either was idle or template became invalid), try to fetch a new one.
        if !self.mining_active_flag.load(Ordering::Relaxed) {
            println!("Fetching new block template...");
            let message = Message::FetchTemplate(self.public_key.clone());
            let mut stream_lock = self.stream.lock().await;
            message.send_async(&mut *stream_lock).await?;
            
            match Message::receive_async(&mut *stream_lock).await? {
                Message::Template(template) => {
                    println!("[Miner] Received new template with target: {}", template.header.target);
                    *self.current_template.lock().unwrap() = Some(template);
                    self.mining_active_flag.store(true, Ordering::Relaxed);
                    // Immediately attempt to mine the new template
                    self.run_mining_cycle().await?; 
                }
                _ => return Err(anyhow!("Unexpected message received when fetching template")),
            }
        }
        // If it was already mining and template was valid, run_mining_cycle is not called here again,
        // as the persistent mining_control_loop (if it were a separate thread) would be handling it.
        // With the current design where run_mining_cycle is called explicitly,
        // we might need to call it if validation passed and we want to continue.
        // However, the select loop in `run` will periodically call fetch_and_validate_template,
        // which in turn calls run_mining_cycle if a new template is fetched and mining is activated.
        // If validation passes for an existing template, the existing mining cycle (if any) continues.
        // The current `run_mining_cycle` is more of a "one-shot" attempt per call.
        // This means the main loop in `Miner::run` needs to call `run_mining_cycle` if appropriate.

        // The `run` method's select loop does not currently re-trigger `run_mining_cycle`.
        // `spawn_mining_control_loop` was removed.
        // The `run_mining_cycle` should be the primary way mining is done.
        // Let's adjust `run` to integrate this.
        Ok(())
    }

    // fetch_template and validate_template are now mostly helpers for fetch_and_validate_template
    // and don't directly trigger mining cycles.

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
        if let Some(template) = self.current_template.lock().unwrap().clone() {
            println!("[Miner] Validating current block template...");
            let message = Message::ValidateTemplate(template);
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
                        println!("[Miner] Current template is no longer valid. Stopping mining for this template.");
                        self.mining_active_flag.store(false, Ordering::Relaxed);
                        *self.current_template.lock().unwrap() = None; // Clear invalid template
                    } else {
                        println!("Current template is still valid.");
                        println!("[Miner] Current template is still valid.");
                        // Ensure mining_active_flag is true if template is valid and we intend to mine it
                        self.mining_active_flag.store(true, Ordering::Relaxed); 
                    }
                    Ok(())
                }
                _ => Err(anyhow!(
                    "Unexpected message received when validating template"
                )),
            }
                } 
                _ => Err(anyhow!("Unexpected message received when validating template")),
            }
        } else {
            // No current template to validate, perhaps try fetching one.
            println!("No current template to validate. Will attempt to fetch one.");
            self.mining.store(false, Ordering::Relaxed); // Ensure mining is stopped
            println!("[Miner] No current template to validate.");
            self.mining_active_flag.store(false, Ordering::Relaxed); // Ensure flag is off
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
        println!("[Miner] Submitting mined block: {}", block.header.hash);
        let message = Message::SubmitTemplate(block);
        let mut stream_lock = self.stream.lock().await;
        message.send_async(&mut *stream_lock).await?;
        self.mining.store(false, Ordering::Relaxed); // Stop mining until new template
        *self.current_template.lock().unwrap() = None; // Clear submitted template
        println!("Block submitted successfully.");
        println!("[Miner] Block submitted. Waiting for next template.");
        // mining_active_flag is already set to false by the mining loop/cycle that found the block.
        // Fetching a new template will re-enable it.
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
}


#[tokio::main]
async fn main() -> Result<()> {
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let public_key = PublicKey::load_from_file(&cli.public_key_file).map_err(|e| {
        anyhow!(
            "Error reading public key file {}: {}",
            cli.public_key_file,
            e
        )
        anyhow!("Error reading public key from {}: {}", cli.public_key_file, e)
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
    let num_threads = cli.threads.unwrap_or_else(num_cpus::get);
    if num_threads == 0 {
        return Err(anyhow!("Number of threads must be greater than 0."));
    }
    println!("[Miner] Using {} CPU threads for CPU backend.", num_threads);

    let miner = Miner::new(cli.address, public_key, num_threads).await?;
    miner.run().await
}
