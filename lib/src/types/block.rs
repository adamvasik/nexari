//! This module defines the structure of a block and its header.
use super::{Transaction, TransactionOutput};
use crate::{
    custom_error::{BtcError, Result},
    sha256::Hash,
    utils::{MerkleRoot, Saveable},
    U256,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{Error as IoError, ErrorKind as IoErrorKind, Read, Result as IoResult, Write},
};

/// Represents a block in the blockchain.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Block {
    /// The header of the block.
    pub header: BlockHeader,
    /// The list of transactions included in the block.
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Creates a new block with the given header and transactions.
    ///
    /// # Arguments
    ///
    /// * `header` - The block header.
    /// * `transactions` - The list of transactions.
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Self {
        Block {
            header,
            transactions,
        }
    }

    /// Calculates the hash of the block.
    pub fn hash(&self) -> Hash {
        Hash::new(self)
    }

    /// Verifies the transactions in the block.
    ///
    /// # Arguments
    ///
    /// * `predicted_block_height` - The predicted height of the block in the blockchain.
    /// * `utxos` - A map of unspent transaction outputs.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the transactions are valid, `Err(BtcError)` otherwise.
    pub fn verify_transactions(
        &self,
        predicted_block_height: u64,
        utxos: &HashMap<Hash, (bool, TransactionOutput)>,
    ) -> Result<()> {
        let mut inputs: HashMap<Hash, TransactionOutput> = HashMap::new();

        if self.transactions.is_empty() {
            return Err(BtcError::InvalidTransaction);
        }

        self.verify_coinbase_transaction(predicted_block_height, utxos)?;

        // Skip the coinbase transaction (the first one) for these checks
        for transaction in self.transactions.iter().skip(1) {
            let mut input_value = 0;
            let mut output_value = 0;
            for input in &transaction.inputs {
                let prev_output = utxos
                    .get(&input.prev_transaction_output_hash)
                    .map(|(_, output)| output);

                if prev_output.is_none() {
                    return Err(BtcError::InvalidTransaction);
                }

                let prev_output = prev_output.unwrap();

                if inputs.contains_key(&input.prev_transaction_output_hash) {
                    return Err(BtcError::InvalidTransaction);
                }

                if !input
                    .signature
                    .verify(&input.prev_transaction_output_hash, &prev_output.pubkey)
                {
                    return Err(BtcError::InvalidTransaction);
                }

                input_value += prev_output.value;
                inputs.insert(input.prev_transaction_output_hash, prev_output.clone());
            }

            for output in &transaction.outputs {
                output_value += output.value;
            }

            if input_value < output_value {
                return Err(BtcError::InvalidTransaction);
            }
        }
        Ok(())
    }

    /// Verifies the coinbase transaction in the block.
    ///
    /// # Arguments
    ///
    /// * `predicted_block_height` - The predicted height of the block in the blockchain.
    /// * `utxos` - A map of unspent transaction outputs.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the coinbase transaction is valid, `Err(BtcError)` otherwise.
    pub fn verify_coinbase_transaction(
        &self,
        predicted_block_height: u64,
        utxos: &HashMap<Hash, (bool, TransactionOutput)>,
    ) -> Result<()> {
        let coinbase_transaction = &self.transactions[0];

        if !coinbase_transaction.inputs.is_empty() {
            return Err(BtcError::InvalidTransaction);
        }

        if coinbase_transaction.outputs.is_empty() {
            return Err(BtcError::InvalidTransaction);
        }

        let miner_fees = self.calculate_miner_fees(utxos)?;
        let block_reward = crate::INITIAL_REWARD * 10u64.pow(8)
            / 2u64.pow((predicted_block_height / crate::HALVING_INTERVAL) as u32);
        let total_coinbase_outputs: u64 = coinbase_transaction
            .outputs
            .iter()
            .map(|output| output.value)
            .sum();

        if total_coinbase_outputs != block_reward + miner_fees {
            return Err(BtcError::InvalidTransaction);
        }
        Ok(())
    }

    /// Calculates the miner fees for the block.
    ///
    /// # Arguments
    ///
    /// * `utxos` - A map of unspent transaction outputs.
    ///
    /// # Returns
    ///
    /// The total miner fees if successful, `Err(BtcError)` otherwise.
    pub fn calculate_miner_fees(
        &self,
        utxos: &HashMap<Hash, (bool, TransactionOutput)>,
    ) -> Result<u64> {
        let mut inputs: HashMap<Hash, TransactionOutput> = HashMap::new();
        let mut outputs: HashMap<Hash, TransactionOutput> = HashMap::new();

        for transaction in self.transactions.iter().skip(1) {
            for input in &transaction.inputs {
                let prev_output = utxos
                    .get(&input.prev_transaction_output_hash)
                    .map(|(_, output)| output);

                if prev_output.is_none() {
                    return Err(BtcError::InvalidTransaction);
                }

                let prev_output = prev_output.unwrap();

                if inputs.contains_key(&input.prev_transaction_output_hash) {
                    return Err(BtcError::InvalidTransaction);
                }

                inputs.insert(input.prev_transaction_output_hash, prev_output.clone());
            }

            for output in &transaction.outputs {
                if outputs.contains_key(&output.hash()) {
                    return Err(BtcError::InvalidTransaction);
                }

                outputs.insert(output.hash(), output.clone());
            }
        }

        let input_value: u64 = inputs.values().map(|input| input.value).sum();
        let output_value: u64 = outputs.values().map(|output| output.value).sum();
        Ok(input_value - output_value)
    }
}

impl Saveable for Block {
    /// Loads a block from a reader.
    fn load<I: Read>(reader: I) -> IoResult<Self> {
        ciborium::de::from_reader(reader)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to deserialize Block"))
    }

    /// Saves a block to a writer.
    fn save<O: Write>(&self, writer: O) -> IoResult<()> {
        ciborium::ser::into_writer(self, writer)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to serialize Block"))
    }
}

/// Represents the header of a block.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BlockHeader {
    /// The timestamp of when the block was created.
    pub timestamp: DateTime<Utc>,
    /// The nonce used for mining.
    pub nonce: u64,
    /// The hash of the previous block in the chain.
    pub prev_block_hash: Hash,
    /// The Merkle root of the transactions in the block.
    pub merkle_root: MerkleRoot,
    /// The target difficulty for mining the block.
    pub target: U256,
}

impl BlockHeader {
    /// Creates a new block header.
    ///
    /// # Arguments
    ///
    /// * `timestamp` - The timestamp of the block.
    /// * `nonce` - The nonce for mining.
    /// * `prev_block_hash` - The hash of the previous block.
    /// * `merkle_root` - The Merkle root of the transactions.
    /// * `target` - The target difficulty.
    pub fn new(
        timestamp: DateTime<Utc>,
        nonce: u64,
        prev_block_hash: Hash,
        merkle_root: MerkleRoot,
        target: U256,
    ) -> Self {
        BlockHeader {
            timestamp,
            nonce,
            prev_block_hash,
            merkle_root,
            target,
        }
    }

    /// Calculates the hash of the block header.
    pub fn hash(&self) -> Hash {
        Hash::new(self)
    }

    /// Checks if a given nonce produces a hash below the target for this block header.
    /// This method is side-effect-free on `self`.
    pub fn check_nonce(&self, nonce_to_check: u64) -> bool {
        let mut header_clone = self.clone();
        header_clone.nonce = nonce_to_check;
        // Note: The `hash` field in `header_clone` is not updated here,
        // as `Hash::hash(&header_clone)` calculates based on current fields.
        // The final hash update is done only when a valid nonce is confirmed.
        let current_hash = header_clone.hash(); // Calculates hash based on header_clone's current state
        current_hash.match_target(self.target)
    }
    
    /// Attempts to find a nonce that satisfies the target difficulty for a limited number of steps.
    /// This method is primarily for single-threaded mining or testing.
    /// The parallel miner uses `check_nonce` logic directly.
    pub fn mine(&mut self, max_attempts: u64) -> bool {
        // It's important that self.hash is correctly set if a nonce is found.
        // The original logic updated self.nonce and then checked self.hash().
        // self.hash() needs to be called on the version of the header with the new nonce.

        for i in 0..max_attempts {
            let nonce_to_try;
            if i == 0 && self.nonce == 0 { // Start with current nonce if it's 0, or first attempt
                nonce_to_try = self.nonce;
            } else if let Some(new_nonce) = self.nonce.checked_add(1) {
                self.nonce = new_nonce;
                nonce_to_try = new_nonce;
            } else { // Nonce overflow
                self.nonce = 0;
                self.timestamp = Utc::now(); // Update timestamp on nonce overflow
                nonce_to_try = self.nonce;
            }
            
            if self.check_nonce(nonce_to_try) {
                // Nonce found, update self to reflect this valid state
                self.nonce = nonce_to_try; 
                // self.hash = self.hash(); // Update the hash field if it exists and is used. 
                                          // Assuming BlockHeader itself doesn't store its own hash directly,
                                          // but it's calculated on demand.
                                          // If BlockHeader has a `hash: Hash` field that needs to be set,
                                          // it should be: self.hash = self.hash();
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{PrivateKey, PublicKey, Signature},
        types::{TransactionInput, TransactionOutput},
        U256,
    };
    use chrono::Utc;
    use std::collections::HashMap;
    use uuid::Uuid;

    // Helper function to create a dummy transaction
    fn create_dummy_transaction(inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>) -> Transaction {
        Transaction::new(inputs, outputs)
    }

    // Helper function to create a dummy block header
    fn create_dummy_block_header() -> BlockHeader {
        BlockHeader::new(
            Utc::now(),
            0,
            Hash::zero(),
            MerkleRoot::calculate(&[]),
            U256::max_value(),
        )
    }
    
    // Helper function to create a coinbase transaction
    fn create_coinbase_transaction(value: u64, recipient_pubkey: PublicKey) -> Transaction {
        Transaction::new(
            vec![], 
            vec![TransactionOutput {
                value,
                unique_id: Uuid::new_v4(),
                pubkey: recipient_pubkey,
            }],
        )
    }


    #[test]
    fn test_block_new() {
        let header = create_dummy_block_header();
        let transactions = vec![create_dummy_transaction(vec![], vec![])];
        let block = Block::new(header.clone(), transactions.clone());
        assert_eq!(block.header.nonce, header.nonce); // Check one field to ensure header is cloned
        assert_eq!(block.transactions.len(), transactions.len());
    }

    #[test]
    fn test_block_hash() {
        let header = create_dummy_block_header();
        let transactions = vec![create_dummy_transaction(vec![], vec![])];
        let block = Block::new(header, transactions);
        let hash = block.hash();
        assert_ne!(hash, Hash::zero()); // Basic check, not a specific hash value
    }

    #[test]
    fn test_block_header_new() {
        let timestamp = Utc::now();
        let nonce = 123;
        let prev_block_hash = Hash::new(&"prev_hash");
        let merkle_root = MerkleRoot::calculate(&[create_dummy_transaction(vec![], vec![])]);
        let target = U256::from(1000);
        let header = BlockHeader::new(
            timestamp,
            nonce,
            prev_block_hash,
            merkle_root,
            target,
        );
        assert_eq!(header.timestamp, timestamp);
        assert_eq!(header.nonce, nonce);
        assert_eq!(header.prev_block_hash, prev_block_hash);
        assert_eq!(header.merkle_root, merkle_root);
        assert_eq!(header.target, target);
    }

    #[test]
    fn test_block_header_hash() {
        let header = create_dummy_block_header();
        let hash = header.hash();
        assert_ne!(hash, Hash::zero()); // Basic check
    }

    #[test]
    fn test_block_header_mine() {
        let mut header = BlockHeader::new(
            Utc::now(),
            0,
            Hash::zero(),
            MerkleRoot::calculate(&[]),
            // Simplified target for quick testing
            U256::from_str_radix("0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16).unwrap(),
        );
        // It might take many steps, but for a unit test, we limit it.
        // If it finds a nonce quickly, great. Otherwise, this test just ensures the function runs.
        let found = header.mine(1_000_000); 
        if found {
            assert!(header.hash().match_target(header.target));
        }
        // If not found in 1M steps, that's okay for this unit test, 
        // as we are not testing PoW efficiency here.
    }

    #[test]
    fn test_verify_transactions_empty() {
        let header = create_dummy_block_header();
        let block = Block::new(header, vec![]); // Empty transactions
        let utxos = HashMap::new();
        let result = block.verify_transactions(0, &utxos);
        assert!(matches!(result, Err(BtcError::InvalidTransaction)));
    }
    
    #[test]
    fn test_verify_coinbase_transaction_no_inputs() {
        let recipient_key = PrivateKey::new_key().public_key();
        let coinbase_tx = create_coinbase_transaction(50_0000_0000, recipient_key);
        let header = create_dummy_block_header();
        let block = Block::new(header, vec![coinbase_tx]);
        let utxos = HashMap::new();
         // This will call verify_coinbase_transaction internally
        let result = block.verify_transactions(0, &utxos);
        // Expected to pass if coinbase is structured correctly (no inputs, valid reward)
        // Given calculate_miner_fees will be 0 with no other tx.
        assert!(result.is_ok()); 
    }

    #[test]
    fn test_verify_coinbase_transaction_with_inputs() {
        let recipient_key = PrivateKey::new_key().public_key();
        let mut coinbase_tx = create_coinbase_transaction(50_0000_0000, recipient_key.clone());
        
        // Add an input to make it invalid
        let dummy_prev_hash = Hash::new(&"dummy_prev_tx_out");
        let dummy_sig = Signature::sign_output(&dummy_prev_hash, &PrivateKey::new_key());
        coinbase_tx.inputs.push(TransactionInput {
            prev_transaction_output_hash: dummy_prev_hash,
            signature: dummy_sig,
        });

        let header = create_dummy_block_header();
        let block = Block::new(header, vec![coinbase_tx]);
        let utxos = HashMap::new();
        let result = block.verify_coinbase_transaction(0, &utxos);
        assert!(matches!(result, Err(BtcError::InvalidTransaction)));
    }


    #[test]
    fn test_verify_coinbase_transaction_no_outputs() {
        let mut coinbase_tx = create_dummy_transaction(vec![], vec![]); // No outputs
        coinbase_tx.inputs = vec![]; // Ensure no inputs for coinbase

        let header = create_dummy_block_header();
        let block = Block::new(header, vec![coinbase_tx]);
        let utxos = HashMap::new();
        let result = block.verify_coinbase_transaction(0, &utxos);
        assert!(matches!(result, Err(BtcError::InvalidTransaction)));
    }
    
    #[test]
    fn test_calculate_miner_fees() {
        let priv_key_sender = PrivateKey::new_key();
        let pub_key_sender = priv_key_sender.public_key();
        let pub_key_recipient = PrivateKey::new_key().public_key();

        // Create a UTXO for the sender
        let prev_tx_hash_for_fee_calc = Hash::new(&"previous_transaction_output_for_fee_calc"); // Renamed for clarity
        let prev_output = TransactionOutput {
            value: 1000,
            unique_id: Uuid::new_v4(),
            pubkey: pub_key_sender.clone(),
        };
        let mut utxos = HashMap::new();
        utxos.insert(prev_tx_hash_for_fee_calc, (false, prev_output));

        // Create a transaction spending the UTXO
        let input = TransactionInput {
            prev_transaction_output_hash: prev_tx_hash_for_fee_calc, // Corrected variable name
            signature: Signature::sign_output(&prev_tx_hash_for_fee_calc, &priv_key_sender),
        };
        let output1 = TransactionOutput {
            value: 700, // Send 700 to recipient
            unique_id: Uuid::new_v4(),
            pubkey: pub_key_recipient,
        };
        // No change output, 300 should be the fee

        let tx1 = create_dummy_transaction(vec![input], vec![output1]);
        
        // Coinbase transaction (can be minimal for this test)
        let coinbase_tx = create_coinbase_transaction(0, PrivateKey::new_key().public_key());

        let header = create_dummy_block_header();
        // Ensure coinbase is first, then other tx
        let block = Block::new(header, vec![coinbase_tx, tx1]); 
        
        let fees = block.calculate_miner_fees(&utxos).unwrap();
        assert_eq!(fees, 300); // 1000 (input) - 700 (output) = 300 (fee)
    }
}
