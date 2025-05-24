use super::{Transaction, TransactionOutput};
use crate::{
    custom_error::{BtcError, Result},
    sha256::Hash,
    utils::{MerkleRoot, Saveable},
    U256,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io::{Error as IoError, ErrorKind as IoErrorKind, Read, Result as IoResult, Write},};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn new(header: BlockHeader, transactions: Vec<Transaction>) -> Self {
        Block {
            header: header,
            transactions: transactions,
        }
    }

    pub fn hash(&self) -> Hash {
        Hash::hash(self)
    }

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

        for transaction in &self.transactions {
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

    pub fn verify_coinbase_transaction(
        &self,
        predicted_block_height: u64,
        utxos: &HashMap<Hash, (bool, TransactionOutput)>,
    ) -> Result<()> {
        let coinbase_transaction = &self.transactions[0];

        if coinbase_transaction.inputs.len() != 0 {
            return Err(BtcError::InvalidTransaction);
        }

        if coinbase_transaction.outputs.len() == 0 {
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
    fn load<I: Read>(reader: I) -> IoResult<Self> {
        ciborium::de::from_reader(reader)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to deserialize Block"))
    }

    fn save<O: Write>(&self, writer: O) -> IoResult<()> {
        ciborium::ser::into_writer(self, writer)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to serialize Block"))
    }

    
}


#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BlockHeader {
    pub timestamp: DateTime<Utc>,
    pub nonce: u64,
    pub prev_block_hash: Hash,
    pub merkle_root: MerkleRoot,
    pub target: U256,
}

impl BlockHeader {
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

    pub fn hash(&self) -> Hash {
        Hash::hash(self)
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
