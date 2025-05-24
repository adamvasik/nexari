//! This module defines the core functionality of the wallet.
//! It includes structures for managing keys, recipients, and configurations,
//! as well as the main `Core` struct, which orchestrates wallet operations
//! like fetching UTXOs, creating transactions, and managing balances.

use anyhow::Result;
use crossbeam_skiplist::SkipMap;
use kanal::Sender;
use lib::{
    crypto::{PrivateKey, PublicKey},
    network::Message,
    types::{Transaction, TransactionOutput},
    utils::Saveable,
};
use serde::{Deserialize, Serialize};
use std::{fs, net::TcpStream, path::PathBuf, sync::Arc};
use tokio::{net::TcpStream, sync::Mutex};
use tracing::{debug, error, info};

/// Represents a pair of public and private key file paths.
#[derive(Serialize, Deserialize, Clone)]
pub struct Key {
    pub public: PathBuf,
    pub private: PathBuf,
}

/// Holds loaded public and private keys.
#[derive(Clone)]
struct LoadedKey {
    public: PublicKey,
    private: PrivateKey,
}

/// Represents a recipient with a name and a public key file path.
#[derive(Serialize, Deserialize, Clone)]
pub struct Recipient {
    pub name: String,
    pub key: PathBuf,
}

/// Holds a loaded recipient's public key.
#[derive(Clone)]
pub struct LoadedRecipient {
    pub key: PublicKey,
}

impl Recipient {
    /// Loads the recipient's public key from the specified file path.
    ///
    /// # Returns
    ///
    /// A `Result` containing the `LoadedRecipient` or an error if loading fails.
    pub fn load(&self) -> Result<LoadedRecipient> {
        debug!("Loading recipient key from: {:?}", self.key);
        let key = PublicKey::load_from_file(&self.key)?;
        Ok(LoadedRecipient { key })
    }
}

/// Defines the type of fee calculation.
/// Configuration for transaction fees.
/// Main configuration for the wallet.
///
/// Holds paths to user's keys, contact list, default node address, and fee settings.
#[derive(Serialize, Deserialize, Clone)]
pub enum FeeType {
    Fixed,
    Percent,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FeeConfig {
    pub fee_type: FeeType,
    pub value: f64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub my_keys: Vec<Key>,
    pub contacts: Vec<Recipient>,
    pub default_node: String,
    pub fee_config: FeeConfig,
}

/// Stores and manages Unspent Transaction Outputs (UTXOs) for the wallet.
///
/// It keeps track of the user's keys and their corresponding UTXOs.
/// UTXOs are stored in a `SkipMap` for efficient concurrent access.
/// Each UTXO is associated with a boolean flag indicating if it's marked (e.g., for spending).
#[derive(Clone)]
struct UtxoStore {
    my_keys: Vec<LoadedKey>,
    utxos: Arc<SkipMap<PublicKey, Vec<(bool, TransactionOutput)>>>,
    utxos: Arc<SkipMap<PublicKey, Vec<(bool, TransactionOutput)>>>,
}

impl UtxoStore {
    /// Creates a new, empty `UtxoStore`.
    fn new() -> Self {
        UtxoStore {
            my_keys: Vec::new(),
            utxos: Arc::new(SkipMap::new()),
            utxos: Arc::new(SkipMap::new()),
        }
    }

    /// Adds a loaded key pair to the store.
    fn add_key(&mut self, key: LoadedKey) {
        debug!("Adding key to UtxoStore: {:?}", key.public);
        debug!("Adding key to UtxoStore: {:?}", key.public);
        self.my_keys.push(key);
    }
}

/// The central structure for managing wallet operations.
///
/// `Core` handles configuration, UTXO management, transaction creation,
/// and communication with the network node.
#[derive(Clone)]
pub struct Core {
    pub config: Config,
    utxos: UtxoStore,
    /// Sender for transactions to be processed by a background task.
    pub tx_sender: Sender<Transaction>,
    /// Mutex-protected TCP stream for communication with the node.
    pub stream: Mutex<TcpStream>,
}

impl Core {
    /// Creates a new `Core` instance.
    ///
    /// # Arguments
    ///
    /// * `config` - The wallet configuration.
    /// * `utxos` - The initial UTXO store.
    /// * `stream` - The TCP stream connected to the node.
    fn new(config: Config, utxos: UtxoStore, stream: TcpStream) -> Self {
        let (tx_sender, _) = kanal::bounded(10);
        Core {
            config,
            utxos,
            tx_sender,
            stream: Mutex::new(stream),
            stream: Mutex::new(stream),
        }
    }

    /// Loads the wallet core from a configuration file.
    ///
    /// This involves reading the configuration, loading user keys, and connecting to the default node.
    ///
    /// # Arguments
    ///
    /// * `config_path` - Path to the TOML configuration file.
    ///
    /// # Returns
    ///
    /// A `Result` containing the loaded `Core` instance or an error if loading fails.
    pub async fn load(config_path: PathBuf) -> Result<Self> {
        info!("Loading core from config: {:?}", config_path);
        let config: Config = toml::from_str(&fs::read_to_string(&config_path)?)?;
        let mut utxos = UtxoStore::new();
        let stream = TcpStream::connect(&config.default_node).await?;

        for key in &config.my_keys {
            debug!("Loading key pair: {:?}", key.public);
            let public = PublicKey::load_from_file(&key.public)?;
            let private = PrivateKey::load_from_file(&key.private)?;
            utxos.add_key(LoadedKey {public, private});
        }
        Ok(Core::new(config, utxos, stream))
    }

    /// Fetches UTXOs for all managed keys from the connected node.
    ///
    /// For each key, it sends a `FetchUTXOs` message and updates the local `UtxoStore`.
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or failure. Returns an error if communication
    /// with the node fails or an unexpected response is received.
    pub async fn fetch_utxos(&self) -> Result<()> {
        debug!("Fetching UTXOs from node: {}", self.config.default_node);
        for key in &self.utxos.my_keys {
            let message = Message::FetchUTXOs(key.public.clone());
            // It's important to use a fresh lock acquisition for each send/receive pair
            // to avoid deadlocks if the server expects a response before sending more data,
            // or if we are sending to a server that processes requests sequentially.
            let mut locked_stream = self.stream.lock().await;
            message.send_async(&mut *locked_stream).await?;
            if let Message::UTXOs(utxos) = Message::receive_async(&mut *locked_stream).await? {
                drop(locked_stream); // Release lock as soon as possible
                debug!("Received {} UTXOs for key: {:?}", utxos.len(), key.public);
                self.utxos
                    .utxos
                    .insert(key.public.clone(), utxos.into_iter().map(|(output, marked)| (marked, output)).collect());
            } else {
                error!("Unexpected response from node while fetching UTXOs for key: {:?}", key.public);
                return Err(anyhow::anyhow!("Unexpected response from node"));
            }
        }
        info!("UTXOs fetched successfully");
        Ok(())
    }

    /// Sends a transaction to the connected node.
    ///
    /// # Arguments
    ///
    /// * `transaction` - The transaction to be sent.
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or failure.
    pub async fn send_transaction(&self, transaction: Transaction,) -> Result<()> {
        debug!("Sending transaction to node: {}", self.config.default_node);
        let message = Message::SubmitTransaction(transaction);
        message.send_async(&mut *self.stream.lock().await).await?;
        info!("Transaction sent successfully");
        Ok(())
    }

    /// Creates a transaction and sends it asynchronously via the `tx_sender`.
    ///
    /// # Arguments
    ///
    /// * `recipient` - The name of the recipient (must be in contacts).
    /// * `amount` - The amount to send in satoshis.
    ///
    /// # Returns
    ///
    /// A `Result` indicating success or failure of queuing the transaction.
    /// Returns an error if the recipient is not found or if transaction creation fails.
    pub fn send_transaction_async(&self, recipient: &str, amount:u64) -> Result<()> {
        info!("Preparing to send {} satoshis to {}", amount, recipient);
        let recipient_key = self
            .config
            .contacts
            .iter()
            .find(|r| r.name == recipient)
            .ok_or_else(|| anyhow::anyhow!("Recipient '{}' not found in contacts", recipient))?
            .load()?
            .key;
        let transaction = self.create_transaction(&recipient_key, amount)?;
        debug!("Sending transaction asynchronously");
        self.tx_sender.send(transaction)?; // This can fail if the channel is full or disconnected
        Ok(())
    }

    /// Calculates and returns the current total balance from all UTXOs.
    ///
    /// The balance is the sum of values of all unspent transaction outputs
    /// across all managed keys.
    ///
    /// # Returns
    ///
    /// The total balance in satoshis.
    pub fn get_balance(&self) -> u64 {
        let balance = self.utxos.utxos.iter().map(|entry| {
            entry.value().iter().filter(|(marked, _)| !*marked).map(|(_, utxo)| utxo.value).sum::<u64>()
        }).sum();
        debug!("Current balance: {} satoshis", balance);
        balance
    }

    /// Creates a new transaction.
    ///
    /// This function selects appropriate UTXOs to cover the amount and fee,
    /// creates inputs and outputs, and signs the inputs.
    ///
    /// # Arguments
    ///
    /// * `recipient` - The public key of the recipient.
    /// * `amount` - The amount to send in satoshis.
    ///
    /// # Returns
    ///
    /// A `Result` containing the created `Transaction` or an error if funds are insufficient
    /// or another error occurs during creation.
    pub async fn create_transaction(&self, recipient:&PublicKey, amount: u64) -> Result<Transaction> {
        debug!("Creating transaction for {} satoshis to {:?}", amount, recipient);
        let fee = self.calculate_fee(amount);
        let total_amount = amount + fee;
        let mut inputs = Vec::new();
        let mut input_sum = 0;
        let mut selected_utxos_for_signing: Vec<(&TransactionOutput, &PrivateKey)> = Vec::new();

        // Iterate over available UTXOs to gather enough funds
        // TODO: This selection strategy is basic (first-come, first-served).
        // Future improvements could include more sophisticated selection algorithms (e.g., coin selection).
        for entry in self.utxos.utxos.iter() {
            let owner_pubkey = entry.key();
            let utxos_for_key = entry.value();
            // Attempt to find the private key corresponding to this public key
            let private_key_for_utxo = self
                .utxos
                .my_keys
                .iter()
                .find(|k| &k.public == owner_pubkey)
                .map(|loaded_key| &loaded_key.private);

            if private_key_for_utxo.is_none() {
                // This should ideally not happen if UtxoStore is managed correctly.
                error!("Private key not found for UTXO owner: {:?}", owner_pubkey);
                continue; 
            }
            let private_key = private_key_for_utxo.unwrap(); // Safe due to check above

            for (marked, utxo) in utxos_for_key.iter() {
                if *marked { // Skip UTXOs that are already marked (e.g. pending spend)
                    continue;
                }
                if input_sum < total_amount {
                    // Select this UTXO
                    inputs.push(lib::types::TransactionInput {
                        prev_transaction_output_hash: utxo.hash(),
                        // Signature is added later after all inputs are selected
                        signature: lib::crypto::Signature::placeholder(), 
                    });
                    selected_utxos_for_signing.push((utxo, private_key));
                    input_sum += utxo.value;
                } else {
                    // Already gathered enough funds
                    break; 
                }
            }
            if input_sum >= total_amount {
                break; // Exit outer loop once enough funds are gathered
            }
        }

        if input_sum < total_amount {
            error!("Insufficient funds: have {} satoshis, need {} satoshis (amount: {}, fee: {})", input_sum, total_amount, amount, fee);
            return Err(anyhow::anyhow!("Insufficient funds. Have {}, need {}", input_sum, total_amount));
        }

        // Create outputs
        let mut outputs = vec![TransactionOutput {
            value: amount,
            unique_id: uuid::Uuid::new_v4(),
            pubkey: recipient.clone(),
            pubkey: recipient.clone(),
        }];

        // Add change output if there's an excess
        if input_sum > total_amount {
            // TODO: Allow user to select change address or use a dedicated change address.
            // For now, using the public key of the first loaded key pair. This might not be optimal.
            let change_pubkey = self.utxos.my_keys.get(0).ok_or_else(|| anyhow::anyhow!("No keys available for change address"))?.public.clone();
            outputs.push(TransactionOutput {
                value: input_sum - total_amount, // Change amount
                unique_id: uuid::Uuid::new_v4(),
                pubkey: change_pubkey,
            });
        }
        
        // Sign the inputs
        // Note: This assumes all inputs are signed by keys present in `self.utxos.my_keys`.
        // And that `selected_utxos_for_signing` correctly pairs UTXOs with their private keys.
        for (i, (utxo_to_sign, private_key)) in selected_utxos_for_signing.iter().enumerate() {
            let signature = lib::crypto::Signature::sign_output(&utxo_to_sign.hash(), private_key);
            if let Some(input_to_update) = inputs.get_mut(i) {
                input_to_update.signature = signature;
            } else {
                // This case should not be reached if logic is correct.
                error!("Mismatch between selected UTXOs and inputs vector during signing.");
                return Err(anyhow::anyhow!("Internal error during transaction signing"));
            }
        }

        info!("Transaction created successfully: {} inputs, {} outputs", inputs.len(), outputs.len());
        Ok(Transaction::new(inputs, outputs))
    }
    
    /// Calculates the transaction fee based on the configured fee type and value.
    ///
    /// # Arguments
    ///
    /// * `amount` - The transaction amount in satoshis. This is used if the fee type is `Percent`.
    ///
    /// # Returns
    ///
    /// The calculated fee in satoshis.
    fn calculate_fee(&self, amount: u64) -> u64 {
        let fee = match self.config.fee_config.fee_type {
            FeeType::Fixed => self.config.fee_config.value as u64,
            FeeType::Percent => (amount as f64 * self.config.fee_config.value / 100.0).round() as u64,
        };
        debug!("Calculated fee: {} satoshis for amount {}", fee, amount);
        fee
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // generate_keypair is removed from lib::crypto, use PrivateKey::new_key() and public_key() method
    use lib::crypto::{PrivateKey, PublicKey}; 
    use std::path::PathBuf;
    use tempfile::tempdir;
    use lib::types::TransactionOutput;
    use tokio::net::TcpStream;
    use uuid::Uuid;


    fn create_dummy_config(fee_type: FeeType, value: f64) -> Config {
        Config {
            my_keys: Vec::new(),
            contacts: Vec::new(),
            default_node: String::from("127.0.0.1:8080"), // Dummy address
            fee_config: FeeConfig { fee_type, value },
        }
    }

    fn create_core_for_fee_test(fee_type: FeeType, value: f64) -> Core {
        let config = create_dummy_config(fee_type, value);
        let utxos = UtxoStore::new();
        // The stream is not used by calculate_fee, so we can use a placeholder.
        // However, Core::new expects a TcpStream. We'll create a dummy one.
        // This will likely fail to connect, but it's okay for this specific test.
        // In a real scenario with more complex tests, proper mocking or a dummy server would be needed.
        let stream = {
            // We need a runtime to connect async, but tests are not async by default.
            // For this synchronous test, we'll have to create it in a somewhat roundabout way
            // or acknowledge that a proper async setup for tests is needed for full Core instantiation.
            // For calculate_fee, this is fine as it doesn't use the stream.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener); // close the listener
             // This is synchronous std::net::TcpStream, Core expects tokio::net::TcpStream
            // This is a simplification for a sync test that doesn't use the stream.
            // For proper async tests, use #[tokio::test] and await TcpStream::connect.
            futures::executor::block_on(TcpStream::connect(addr)).expect("Failed to connect to dummy listener for test")

        };
        Core::new(config, utxos, stream)
    }

    #[test]
    fn test_calculate_fee_fixed() {
        let core = create_core_for_fee_test(FeeType::Fixed, 50.0);
        assert_eq!(core.calculate_fee(1000), 50); // Amount doesn't matter for fixed
        assert_eq!(core.calculate_fee(0), 50);    // Even for zero amount
    }

    #[test]
    fn test_calculate_fee_percent() {
        let core = create_core_for_fee_test(FeeType::Percent, 1.5); // 1.5%
        assert_eq!(core.calculate_fee(1000), 15); // 1.5% of 1000 = 15
        assert_eq!(core.calculate_fee(2000), 30); // 1.5% of 2000 = 30
        assert_eq!(core.calculate_fee(0), 0);     // 1.5% of 0 = 0
        assert_eq!(core.calculate_fee(67), 1);    // 1.5% of 67 = 1.005, rounds to 1
        assert_eq!(core.calculate_fee(33), 0);    // 1.5% of 33 = 0.495, rounds to 0
    }

    // Helper to create a Core instance with pre-defined UTXOs for balance testing
    fn create_core_for_balance_test(utxo_entries: Vec<(PublicKey, Vec<(bool, TransactionOutput)>)>) -> Core {
        let config = create_dummy_config(FeeType::Fixed, 0.0); // Fee config doesn't matter for get_balance
        let mut utxo_store = UtxoStore::new();

        for (pub_key, utxos) in utxo_entries {
            // In a real scenario, LoadedKey would involve loading/creating private keys.
            // For get_balance, we only need the public keys in the UtxoStore's utxos map.
            // The my_keys field of UtxoStore is not directly used by get_balance.
            utxo_store.utxos.insert(pub_key, utxos);
        }
        
        let stream = futures::executor::block_on(TcpStream::connect("127.0.0.1:12345"))
            .expect("Failed to connect to dummy listener for balance test. Ensure a dummy listener is available or mock TcpStream if necessary.");

        Core::new(config, utxo_store, stream)
    }
    
    fn create_dummy_utxo(value: u64, pubkey: &PublicKey) -> TransactionOutput {
        TransactionOutput {
            value,
            pubkey: pubkey.clone(),
            unique_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn test_get_balance_no_utxos() {
        let core = create_core_for_balance_test(Vec::new());
        assert_eq!(core.get_balance(), 0);
    }

    #[test]
    fn test_get_balance_single_key_multiple_utxos() {
        let key1_priv = PrivateKey::new_key();
        let pk1 = key1_priv.public_key();
        let utxos = vec![
            (false, create_dummy_utxo(100, &pk1)),
            (false, create_dummy_utxo(200, &pk1)),
        ];
        let core = create_core_for_balance_test(vec![(pk1, utxos)]);
        assert_eq!(core.get_balance(), 300);
    }

    #[test]
    fn test_get_balance_multiple_keys_multiple_utxos() {
        let key1_priv = PrivateKey::new_key();
        let pk1 = key1_priv.public_key();
        let key2_priv = PrivateKey::new_key();
        let pk2 = key2_priv.public_key();
        let utxos1 = vec![(false, create_dummy_utxo(100, &pk1))];
        let utxos2 = vec![(false, create_dummy_utxo(50, &pk2)), (false, create_dummy_utxo(25, &pk2))];
        let core = create_core_for_balance_test(vec![(pk1, utxos1), (pk2, utxos2)]);
        assert_eq!(core.get_balance(), 175);
    }

    #[test]
    fn test_get_balance_with_marked_utxos() {
        let key1_priv = PrivateKey::new_key();
        let pk1 = key1_priv.public_key();
        let utxos = vec![
            (false, create_dummy_utxo(100, &pk1)),
            (true, create_dummy_utxo(500, &pk1)), // This one is marked (spent/reserved)
            (false, create_dummy_utxo(200, &pk1)),
        ];
        let core = create_core_for_balance_test(vec![(pk1, utxos)]);
        assert_eq!(core.get_balance(), 300); // 100 + 200, ignores the 500
    }
     #[test]
    fn test_get_balance_all_marked_utxos() {
        let key1_priv = PrivateKey::new_key();
        let pk1 = key1_priv.public_key();
        let utxos = vec![
            (true, create_dummy_utxo(100, &pk1)),
            (true, create_dummy_utxo(200, &pk1)),
        ];
        let core = create_core_for_balance_test(vec![(pk1, utxos)]);
        assert_eq!(core.get_balance(), 0);
    }

    #[test]
    fn test_get_balance_mixed_keys_and_marked_status() {
        let key1_priv = PrivateKey::new_key();
        let pk1 = key1_priv.public_key();
        let key2_priv = PrivateKey::new_key();
        let pk2 = key2_priv.public_key();
        let key3_priv = PrivateKey::new_key();
        let pk3 = key3_priv.public_key();

        let utxos1 = vec![
            (false, create_dummy_utxo(10, &pk1)), // Unmarked
            (true, create_dummy_utxo(20, &pk1)),  // Marked
        ];
        let utxos2 = vec![
            (false, create_dummy_utxo(30, &pk2)), // Unmarked
            (false, create_dummy_utxo(40, &pk2)), // Unmarked
        ];
        let utxos3 = vec![
            (true, create_dummy_utxo(50, &pk3)),  // Marked
            (true, create_dummy_utxo(60, &pk3)),  // Marked
        ];
         let empty_utxos: Vec<(bool, TransactionOutput)> = Vec::new();
        let key4_priv = PrivateKey::new_key();
        let pk4 = key4_priv.public_key();


        let core = create_core_for_balance_test(vec![
            (pk1.clone(), utxos1),
            (pk2.clone(), utxos2),
            (pk3.clone(), utxos3),
            (pk4.clone(), empty_utxos), // Key with no UTXOs
        ]);
        // Expected: 10 (from pk1) + 30 + 40 (from pk2) = 80
        assert_eq!(core.get_balance(), 80);
    }

    // --- Tests for create_transaction ---

    // Helper to create a Core instance for transaction creation tests
    fn create_core_for_transaction_test(
        my_keys: Vec<LoadedKey>,
        utxo_entries: Vec<(PublicKey, Vec<(bool, TransactionOutput)>)>,
        fee_type: FeeType,
        fee_value: f64,
    ) -> Core {
        let mut config = create_dummy_config(fee_type, fee_value);
        // Add public keys of our loaded keys to config.my_keys for completeness, though not strictly used by create_transaction directly
        config.my_keys = my_keys.iter().map(|lk| Key { public: PathBuf::new(), private: PathBuf::new() /* Dummy paths */ }).collect();

        let mut utxo_store = UtxoStore::new();
        utxo_store.my_keys = my_keys; // Crucial for signing

        for (pub_key, utxos) in utxo_entries {
            utxo_store.utxos.insert(pub_key, utxos);
        }
        
        // create_transaction is async, so use #[tokio::test] for tests calling it.
        // The stream is not directly used by create_transaction logic itself, but Core::new needs it.
        let stream = futures::executor::block_on(TcpStream::connect("127.0.0.1:12346")) // Use a different port
            .expect("Failed to connect to dummy listener for transaction test.");

        Core::new(config, utxo_store, stream)
    }

    #[tokio::test]
    async fn test_create_transaction_sufficient_funds_with_change() {
        let key1_priv = PrivateKey::new_key();
        let key1_pub = key1_priv.public_key();
        let loaded_key1 = LoadedKey { public: key1_pub.clone(), private: key1_priv };

        let utxo1 = create_dummy_utxo(1000, &key1_pub); // Input UTXO
        let utxo_entries = vec![(key1_pub.clone(), vec![(false, utxo1.clone())])];
        
        let core = create_core_for_transaction_test(vec![loaded_key1.clone()], utxo_entries, FeeType::Fixed, 50.0);

        let recipient_priv = PrivateKey::new_key();
        let recipient_pub = recipient_priv.public_key();
        let amount_to_send = 600;

        let result = core.create_transaction(&recipient_pub, amount_to_send).await;
        assert!(result.is_ok());
        let tx = result.unwrap();

        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].prev_transaction_output_hash, utxo1.hash());

        assert_eq!(tx.outputs.len(), 2); // One for recipient, one for change
        assert_eq!(tx.outputs[0].value, amount_to_send);
        assert_eq!(tx.outputs[0].pubkey, recipient_pub);
        
        let expected_change = 1000 (total_input) - 600 (amount) - 50 (fee);
        assert_eq!(tx.outputs[1].value, expected_change);
        assert_eq!(tx.outputs[1].pubkey, key1_pub); // Change comes back to us
    }

    #[tokio::test]
    async fn test_create_transaction_exact_funds_no_change() {
        let key1_priv = PrivateKey::new_key();
        let key1_pub = key1_priv.public_key();
        let loaded_key1 = LoadedKey { public: key1_pub.clone(), private: key1_priv };

        let utxo1 = create_dummy_utxo(1050, &key1_pub);
        let utxo_entries = vec![(key1_pub.clone(), vec![(false, utxo1.clone())])];
        
        let core = create_core_for_transaction_test(vec![loaded_key1], utxo_entries, FeeType::Fixed, 50.0);

        let recipient_priv = PrivateKey::new_key();
        let recipient_pub = recipient_priv.public_key();
        let amount_to_send = 1000;

        let result = core.create_transaction(&recipient_pub, amount_to_send).await;
        assert!(result.is_ok());
        let tx = result.unwrap();

        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].prev_transaction_output_hash, utxo1.hash());

        assert_eq!(tx.outputs.len(), 1); // Only recipient output, no change
        assert_eq!(tx.outputs[0].value, amount_to_send);
        assert_eq!(tx.outputs[0].pubkey, recipient_pub);
    }

    #[tokio::test]
    async fn test_create_transaction_insufficient_funds() {
        let key1_priv = PrivateKey::new_key();
        let key1_pub = key1_priv.public_key();
        let loaded_key1 = LoadedKey { public: key1_pub.clone(), private: key1_priv };

        let utxo1 = create_dummy_utxo(100, &key1_pub); // Only 100 satoshis available
        let utxo_entries = vec![(key1_pub.clone(), vec![(false, utxo1.clone())])];
        
        let core = create_core_for_transaction_test(vec![loaded_key1], utxo_entries, FeeType::Fixed, 50.0);

        let recipient_priv = PrivateKey::new_key();
        let recipient_pub = recipient_priv.public_key();
        let amount_to_send = 100; // Try to send 100, but need 100 + 50 (fee) = 150

        let result = core.create_transaction(&recipient_pub, amount_to_send).await;
        assert!(result.is_err());
        let error_message = result.err().unwrap().to_string();
        assert!(error_message.contains("Insufficient funds. Have 100, need 150"));
    }
    
    #[tokio::test]
    async fn test_create_transaction_multiple_inputs() {
        let key1_priv = PrivateKey::new_key();
        let key1_pub = key1_priv.public_key();
        let loaded_key1 = LoadedKey { public: key1_pub.clone(), private: key1_priv.clone() };
        // No need for key2_pub, key2_priv if UTXOs are only for key1_pub
        // let (key2_pub, key2_priv) = generate_keypair(); 
        // let loaded_key2 = LoadedKey { public: key2_pub.clone(), private: key1_priv.clone() };
                                                                                      // A more robust test would use distinct private keys if the signing
                                                                                      // mechanism strictly maps private keys to their public counterparts during lookup.
                                                                                      // Given current UtxoStore.my_keys stores LoadedKey { public, private },
                                                                                      // the find logic in create_transaction will search for a LoadedKey
                                                                                      // matching the UTXO's public key.

        let utxo1_key1 = create_dummy_utxo(500, &key1_pub);
        let utxo2_key1 = create_dummy_utxo(300, &key1_pub);
        // For this test, let's assume key1_priv can sign for utxos associated with key1_pub
        // And we need to ensure that the LoadedKey for key1_pub (with key1_priv) is in `core.utxos.my_keys`

        let utxo_entries = vec![
            (key1_pub.clone(), vec![(false, utxo1_key1.clone()), (false, utxo2_key1.clone())]),
        ];
        
        // Ensure the private key for key1_pub is available for signing
        let core = create_core_for_transaction_test(vec![loaded_key1.clone()], utxo_entries, FeeType::Fixed, 50.0);

        let recipient_priv = PrivateKey::new_key();
        let recipient_pub = recipient_priv.public_key();
        let amount_to_send = 700; // Needs 500 + 300 = 800 input to cover 700 + 50 fee

        let result = core.create_transaction(&recipient_pub, amount_to_send).await;
        assert!(result.is_ok());
        let tx = result.unwrap();

        assert_eq!(tx.inputs.len(), 2); // Both UTXOs should be used
        // Order of inputs might vary depending on SkipMap iteration, so check hashes presense
        let input_hashes: Vec<_> = tx.inputs.iter().map(|i| i.prev_transaction_output_hash).collect();
        assert!(input_hashes.contains(&utxo1_key1.hash()));
        assert!(input_hashes.contains(&utxo2_key1.hash()));

        assert_eq!(tx.outputs.len(), 2); // Recipient and change
        let total_input = 500 + 300;
        let expected_change = total_input - amount_to_send - 50; // 800 - 700 - 50 = 50

        // Find recipient output
        let recipient_output = tx.outputs.iter().find(|o| o.pubkey == recipient_pub).unwrap();
        assert_eq!(recipient_output.value, amount_to_send);

        // Find change output
        let change_output = tx.outputs.iter().find(|o| o.pubkey == key1_pub).unwrap();
        assert_eq!(change_output.value, expected_change);
    }

    #[tokio::test]
    async fn test_create_transaction_no_keys_for_change() {
        // This test checks the scenario where create_transaction might fail if no keys are available for the change address.
        // Current implementation uses self.utxos.my_keys[0].public.clone().
        // If my_keys is empty, this would panic. Let's ensure it returns an error.

        let utxo_entries = vec![]; // No UTXOs, but that's not the point of failure here.
                                   // The failure point is when trying to get a change address.

        // Core with NO loaded keys in UtxoStore.my_keys
        let core = create_core_for_transaction_test(Vec::new(), utxo_entries, FeeType::Fixed, 50.0);
        
        // We need some UTXOs to attempt to create a transaction that would generate change.
        // Let's manually insert a UTXO into the store, but the key that owns it won't be in `my_keys`.
        // This setup is a bit artificial for `create_transaction` because it wouldn't find a private key to sign.
        // The more direct test for "no change address" is to have funds and inputs, but `my_keys` is empty.

        let (external_pk, _) = generate_keypair(); // A public key for which we don't have the private key in UtxoStore
        let dummy_utxo_val = 1000;
        let fee = 50;
        let amount_to_send = 100; // This would create change: 1000 - 100 - 50 = 850

        // Manually construct a UtxoStore where my_keys is empty, but there's a UTXO.
        // This is tricky because create_transaction needs a private key to sign inputs.
        // Let's adjust: provide a key for signing, but then test the specific change address error.
        // The error "No keys available for change address" is specifically targeted.

        let (key1_pub, key1_priv) = generate_keypair();
        // Intentionally DO NOT add key1_pub to core.utxos.my_keys for this specific test part.
        // This is to simulate the case where a change address is needed but no keys are configured for it.
        // This will likely cause a panic or an error earlier when trying to sign.

        // A better way to test "No keys available for change address":
        // 1. Create a Core with UtxoStore.my_keys = Vec::new()
        // 2. Manually populate UtxoStore.utxos with some UTXOs.
        // 3. When create_transaction is called, it will select inputs.
        // 4. If change is needed, it will try to access self.utxos.my_keys[0], which should fail.

        let mut core_no_change_keys = {
            let config = create_dummy_config(FeeType::Fixed, fee as f64);
            let mut utxo_store = UtxoStore::new(); // my_keys is empty here
            
            // Add a UTXO that can be "spent" (though signing will fail, error should be about change address first if that check is earlier)
            // Or, more realistically, the error should be "private key not found" before "no change key".
            // The current code gets change address *after* checking for sufficient funds but *before* actual signing loop.
            // So, we need sufficient funds.
            let (utxo_owner_pk, utxo_owner_priv) = generate_keypair(); // This key will own the UTXO
            let utxo_to_spend = create_dummy_utxo(dummy_utxo_val, &utxo_owner_pk);
            utxo_store.utxos.insert(utxo_owner_pk.clone(), vec![(false, utxo_to_spend.clone())]);
            
            // We still need a key in my_keys for the *input selection* part to find a private key.
            // This highlights a slight entanglement. Let's provide the key for input selection.
            utxo_store.my_keys.push(LoadedKey { public: utxo_owner_pk.clone(), private: utxo_owner_priv.clone()});


            let stream = futures::executor::block_on(TcpStream::connect("127.0.0.1:12347")).unwrap();
            Core::new(config, utxo_store, stream)
        };

        // Now, to test the "No keys available for change address" scenario,
        // we modify the core *after* construction to have an empty `my_keys` list for the change part.
        // This is a bit of a targeted test for that specific line.
        core_no_change_keys.utxos.my_keys = Vec::new(); // CRITICAL: Empty the keys list here

        let (recipient_pub, _) = generate_keypair();
        
        let result = core_no_change_keys.create_transaction(&recipient_pub, amount_to_send).await;
        assert!(result.is_err());
        // Check if the error is specifically "No keys available for change address"
        // This error is raised by .ok_or_else(|| anyhow::anyhow!("No keys available for change address"))?
        assert_eq!(result.err().unwrap().to_string(), "No keys available for change address");
    }

}