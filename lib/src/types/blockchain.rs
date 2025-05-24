//! This module defines the structure and functionality of the blockchain.
use super::{Block, Transaction, TransactionOutput};
use crate::{
    custom_error::{BtcError, Result},
    sha256::Hash,
    utils::{MerkleRoot, Saveable},
    U256,
};
use bigdecimal::BigDecimal;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::{
    collections::{HashMap, HashSet},
    io::{Error as IoError, ErrorKind as IoErrorKind, Read, Result as IoResult, Write},
};

/// Represents the blockchain, containing blocks, UTXOs, and the mempool.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Blockchain {
    /// A map of Unspent Transaction Outputs (UTXOs).
    /// The boolean indicates if the UTXO is marked (e.g., spent in the mempool).
    utxos: HashMap<Hash, (bool, TransactionOutput)>,
    /// The current target difficulty for mining.
    target: U256,
    /// The list of blocks in the blockchain.
    blocks: Vec<Block>,
    /// The mempool, containing transactions waiting to be mined.
    /// This field is not serialized.
    #[serde(default, skip_serializing)]
    mempool: Vec<(DateTime<Utc>, Transaction)>,
}

impl Default for Blockchain {
    fn default() -> Self {
        Self::new()
    }
}

impl Blockchain {
    /// Creates a new, empty blockchain.
    pub fn new() -> Self {
        Blockchain {
            utxos: HashMap::new(),
            blocks: vec![],
            target: crate::MIN_TARGET,
            mempool: vec![],
        }
    }

    /// Returns a reference to the UTXO set.
    pub fn utxos(&self) -> &HashMap<Hash, (bool, TransactionOutput)> {
        &self.utxos
    }

    /// Returns the current target difficulty.
    pub fn target(&self) -> U256 {
        self.target
    }

    /// Returns an iterator over the blocks in the blockchain.
    pub fn blocks(&self) -> impl Iterator<Item = &Block> {
        self.blocks.iter()
    }

    /// Returns the current block height (number of blocks in the chain).
    pub fn block_height(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Returns a reference to the mempool.
    pub fn mempool(&self) -> &[(DateTime<Utc>, Transaction)] {
        &self.mempool
    }

    /// Adds a transaction to the mempool.
    ///
    /// # Arguments
    ///
    /// * `transaction` - The transaction to add.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the transaction is valid and added to the mempool, `Err(BtcError)` otherwise.
    pub fn add_to_mempool(&mut self, transaction: Transaction) -> Result<()> {
        let mut known_inputs = HashSet::new();

        for input in &transaction.inputs {
            if !self.utxos.contains_key(&input.prev_transaction_output_hash) {
                return Err(BtcError::InvalidTransaction);
            }

            if known_inputs.contains(&input.prev_transaction_output_hash) {
                return Err(BtcError::InvalidTransaction);
            }
            known_inputs.insert(input.prev_transaction_output_hash);
        }

        // check if any of the utxos have the bool mark set to true
        // and if so, find the transaction that references them
        // in mempool, remove it, and set all the utxos it references
        // to false
        for input in &transaction.inputs {
            if let Some((true, _)) = self.utxos.get(&input.prev_transaction_output_hash) {
                // find the transaction that references the UTXO
                // we are trying to reference
                let referencing_transaction =
                    self.mempool
                        .iter()
                        .enumerate()
                        .find(|(_, (_, transaction))| {
                            transaction
                                .outputs
                                .iter()
                                .any(|output| output.hash() == input.prev_transaction_output_hash)
                        });

                // If we have found one, unmark all of its UTXOs
                if let Some((idx, (_, referencing_transaction))) = referencing_transaction {
                    for input_ref in &referencing_transaction.inputs {
                        // set all utxos from this transaction to
                        self.utxos
                            .entry(input_ref.prev_transaction_output_hash)
                            .and_modify(|(marked, _)| {
                                *marked = false;
                            });
                    }
                    // remove the transaction from the mempool
                    self.mempool.remove(idx);
                } else {
                    // if, somehow, there is no matching transaction,
                    // set this utxo to false
                    self.utxos
                        .entry(input.prev_transaction_output_hash)
                        .and_modify(|(marked, _)| {
                            *marked = false;
                        });
                }
            }
        }

        let all_inputs = transaction
            .inputs
            .iter()
            .map(|input| {
                self.utxos
                    .get(&input.prev_transaction_output_hash)
                    .expect("BUG: impossible")
                    .1
                    .value
            })
            .sum::<u64>();
        let all_outputs: u64 = transaction.outputs.iter().map(|output| output.value).sum();

        if all_inputs < all_outputs {
            return Err(BtcError::InvalidTransaction);
        }

        // Mark the UTXOS as used
        for input in &transaction.inputs {
            self.utxos
                .entry(input.prev_transaction_output_hash)
                .and_modify(|(marked, _)| *marked = true);
        }

        self.mempool.push((Utc::now(), transaction));

        self.mempool.sort_by_key(|(_, tx_in_mempool)| {
            let all_inputs_val = tx_in_mempool
                .inputs
                .iter()
                .map(|input| {
                    self.utxos
                        .get(&input.prev_transaction_output_hash)
                        .expect("BUG: impossible")
                        .1
                        .value
                })
                .sum::<u64>();
            let all_outputs_val: u64 = tx_in_mempool
                .outputs
                .iter()
                .map(|output| output.value)
                .sum();

            
            all_inputs_val - all_outputs_val
        });

        Ok(())
    }

    /// Removes old transactions from the mempool.
    pub fn cleanup_mempool(&mut self) {
        let now = Utc::now();
        let mut utxo_hashes_to_unmark: Vec<Hash> = vec![];
        self.mempool.retain(|(timestamp, transaction)| {
            if now - *timestamp
                > chrono::Duration::seconds(crate::MAX_MEMPOOL_TRANSACTION_AGE as i64)
            {
                utxo_hashes_to_unmark.extend(
                    transaction
                        .inputs
                        .iter()
                        .map(|input| input.prev_transaction_output_hash),
                );
                false
            } else {
                true
            }
        });

        // unmark all the UTXOs
        for hash in utxo_hashes_to_unmark {
            self.utxos.entry(hash).and_modify(|(marked, _)| {
                *marked = false;
            });
        }
    }

    /// Rebuilds the UTXO set from the blocks in the blockchain.
    /// This is useful when loading a blockchain from storage.
    pub fn rebuild_utxos(&mut self) {
        for block in &self.blocks {
            for transaction in &block.transactions {
                for input in &transaction.inputs {
                    self.utxos.remove(&input.prev_transaction_output_hash);
                }
                for output in transaction.outputs.iter() {
                    self.utxos
                        .insert(transaction.hash(), (false, output.clone()));
                }
            }
        }
    }

    /// Adds a block to the blockchain.
    ///
    /// # Arguments
    ///
    /// * `block` - The block to add.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the block is valid and added to the blockchain, `Err(BtcError)` otherwise.
    pub fn add_block(&mut self, block: Block) -> Result<()> {
        if self.blocks.is_empty() {
            if block.header.prev_block_hash != Hash::zero() {
                return Err(BtcError::InvalidBlock);
            }
        } else {
            let last_block = self.blocks.last().unwrap();

            if block.header.prev_block_hash != last_block.hash() {
                return Err(BtcError::InvalidBlock);
            }

            if !block.header.hash().match_target(block.header.target) {
                return Err(BtcError::InvalidBlock);
            }

            let calculated_merkle_root = MerkleRoot::calculate(&block.transactions);

            if calculated_merkle_root != block.header.merkle_root {
                return Err(BtcError::InvalidMerkleRoot);
            }

            // Removed strict timestamp equality check:
            // if block.header.timestamp != last_block.header.timestamp {
            //     return Err(BtcError::InvalidBlock);
            // }

            block.verify_transactions(self.block_height(), &self.utxos)?;
        }

        let block_transactions: HashSet<_> =
            block.transactions.iter().map(|tx| tx.hash()).collect();
        self.mempool
            .retain(|(_, tx)| !block_transactions.contains(&tx.hash()));

        self.blocks.push(block);
        self.try_adjust_target();
        Ok(())
    }

    /// Adjusts the target difficulty if necessary.
    /// The target is adjusted every `DIFFICULTY_UPDATE_INTERVAL` blocks.
    pub fn try_adjust_target(&mut self) {
        if self.blocks.is_empty() {
            return;
        }

        if self.blocks.len() % crate::DIFFICULTY_UPDATE_INTERVAL as usize != 0 {
            return;
        }

        // crate::DIFFICULTY_UPDATE_INTERVAL blocks
        // with chrono
        let start_time = self.blocks
            [self.blocks.len() - crate::DIFFICULTY_UPDATE_INTERVAL as usize]
            .header
            .timestamp;
        let end_time = self.blocks.last().unwrap().header.timestamp;
        let time_diff = end_time - start_time;
        // convert time_diff to seconds
        let time_diff_seconds = time_diff.num_seconds();
        // calculate the ideal number of seconds
        let target_seconds = crate::IDEAL_BLOCK_TIME * crate::DIFFICULTY_UPDATE_INTERVAL;
        // multiply the current target by actual time divided by ideal time
        let new_target_decimal = BigDecimal::from_str(&self.target.to_string())
            .expect("BUG: failed to parse self.target into BigDecimal")
            * (BigDecimal::from(time_diff_seconds) / BigDecimal::from(target_seconds));

        let new_target_str = new_target_decimal
            .to_string()
            .split(".")
            .next()
            .expect("BUG: Expected a decimal point")
            .to_owned();
        // clamp new_target to be within the range of
        // 4 * self.target and self.target / 4
        let new_target = U256::from_str_radix(&new_target_str, 10).expect("BUG: impossible");

        let new_target_clamped = if new_target < self.target / 4 {
            self.target / 4
        } else if new_target > self.target * 4 {
            self.target * 4
        } else {
            new_target
        };
        // if the new target is more than the minimum target,
        // set it to the minimum target
        self.target = new_target_clamped.min(crate::MIN_TARGET);
    }

    /// Calculates the current block reward based on the block height and halving interval.
    pub fn calculate_block_reward(&self) -> u64 {
        let block_height = self.block_height();
        let halvings = block_height / crate::HALVING_INTERVAL;
        (crate::INITIAL_REWARD * 10u64.pow(8)) >> halvings
    }

    /// Adds a UTXO directly to the set. Intended for test setup.
    #[cfg(test)] // Or pub(crate) if preferred for wider internal use by crate items
    pub fn add_utxo_for_test(&mut self, hash: Hash, output: TransactionOutput, marked_as_spent_in_mempool: bool) {
        self.utxos.insert(hash, (marked_as_spent_in_mempool, output));
    }
}

impl Saveable for Blockchain {
    /// Loads a blockchain from a reader.
    fn load<I: Read>(reader: I) -> IoResult<Self> {
        ciborium::de::from_reader(reader)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to deserialize Blockchain"))
    }

    /// Saves a blockchain to a writer.
    fn save<O: Write>(&self, writer: O) -> IoResult<()> {
        ciborium::ser::into_writer(self, writer)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to serialize Blockchain"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{PrivateKey, PublicKey, Signature},
        types::{BlockHeader, TransactionInput, TransactionOutput},
        U256, INITIAL_REWARD, HALVING_INTERVAL, DIFFICULTY_UPDATE_INTERVAL, IDEAL_BLOCK_TIME, MAX_MEMPOOL_TRANSACTION_AGE
    };
    use chrono::{Duration, Utc};
    use uuid::Uuid;

    // Helper to create a dummy coinbase transaction
    fn create_coinbase_tx(recipient_pk: PublicKey, block_reward: u64) -> Transaction {
        Transaction::new(
            vec![],
            vec![TransactionOutput {
                value: block_reward,
                unique_id: Uuid::new_v4(),
                pubkey: recipient_pk,
            }],
        )
    }

    // Helper to create a simple block
    fn create_simple_block(prev_hash: Hash, target: U256, transactions: Vec<Transaction>, timestamp: DateTime<Utc>) -> Block {
        let merkle_root = MerkleRoot::calculate(&transactions);
        let mut header = BlockHeader::new(timestamp, 0, prev_hash, merkle_root, target);
        header.mine(1_000_000); // Mine with a limit for testing
        Block::new(header, transactions)
    }
    
    // Helper to create a dummy transaction for mempool tests
    fn create_dummy_spend_tx(
        input_utxo_hash: Hash,
        input_utxo_value: u64,
        sender_priv_key: &PrivateKey,
        recipient_pk: PublicKey,
        spend_value: u64,
    ) -> Transaction {
        let sender_pub_key = sender_priv_key.public_key();
        let signature = Signature::sign_output(&input_utxo_hash, sender_priv_key);
        let input = TransactionInput {
            prev_transaction_output_hash: input_utxo_hash,
            signature,
        };
        let output = TransactionOutput {
            value: spend_value,
            unique_id: Uuid::new_v4(),
            pubkey: recipient_pk,
        };
        let mut outputs = vec![output];
        if input_utxo_value > spend_value { // Add change output
            outputs.push(TransactionOutput{
                value: input_utxo_value - spend_value,
                unique_id: Uuid::new_v4(),
                pubkey: sender_pub_key,
            });
        }
        Transaction::new(vec![input], outputs)
    }


    #[test]
    fn test_blockchain_new() {
        let bc = Blockchain::new();
        assert_eq!(bc.block_height(), 0);
        assert_eq!(bc.target(), crate::MIN_TARGET);
        assert!(bc.utxos().is_empty());
        assert!(bc.mempool().is_empty());
    }

    #[test]
    fn test_add_block_genesis() {
        let mut bc = Blockchain::new();
        let miner_pk = PrivateKey::new_key().public_key();
        let reward = bc.calculate_block_reward();
        let coinbase_tx = create_coinbase_tx(miner_pk, reward);
        let genesis_block = create_simple_block(Hash::zero(), bc.target(), vec![coinbase_tx], Utc::now());
        
        let result = bc.add_block(genesis_block.clone());
        assert!(result.is_ok(), "Failed to add genesis block: {:?}", result.err());
        assert_eq!(bc.block_height(), 1);
        assert_eq!(bc.blocks().next().unwrap().hash(), genesis_block.hash());
    }

    #[test]
    fn test_add_block_valid_second() {
        let mut bc = Blockchain::new();
        let miner_pk = PrivateKey::new_key().public_key();
        
        // Add Genesis Block
        let reward1 = bc.calculate_block_reward();
        let coinbase_tx1 = create_coinbase_tx(miner_pk.clone(), reward1);
        let t1 = Utc::now();
        let genesis_block = create_simple_block(Hash::zero(), bc.target(), vec![coinbase_tx1], t1);
        bc.add_block(genesis_block.clone()).unwrap();

        // Add Second Block
        let reward2 = bc.calculate_block_reward();
        let coinbase_tx2 = create_coinbase_tx(miner_pk, reward2);
        // Ensure timestamp is the same for this test, as per current add_block logic
        let block2 = create_simple_block(genesis_block.hash(), bc.target(), vec![coinbase_tx2], t1); 
        let result = bc.add_block(block2.clone());
        assert!(result.is_ok(), "Failed to add second block: {:?}", result.err());
        assert_eq!(bc.block_height(), 2);
    }
    
    #[test]
    fn test_add_block_invalid_prev_hash() {
        let mut bc = Blockchain::new();
        let miner_pk = PrivateKey::new_key().public_key();
        let reward = bc.calculate_block_reward();
        let coinbase_tx = create_coinbase_tx(miner_pk, reward);
        let genesis_block = create_simple_block(Hash::zero(), bc.target(), vec![coinbase_tx.clone()], Utc::now());
        bc.add_block(genesis_block).unwrap();

        let invalid_prev_hash = Hash::new(&"some_random_hash");
        let block2 = create_simple_block(invalid_prev_hash, bc.target(), vec![coinbase_tx], Utc::now());
        let result = bc.add_block(block2);
        assert!(matches!(result, Err(BtcError::InvalidBlock)));
    }

    #[test]
    fn test_add_block_invalid_target() {
        let mut bc = Blockchain::new();
        let miner_pk = PrivateKey::new_key().public_key();
        let reward = bc.calculate_block_reward();
        let coinbase_tx = create_coinbase_tx(miner_pk, reward);
        let t = Utc::now();
        let genesis_block = create_simple_block(Hash::zero(), bc.target(), vec![coinbase_tx.clone()], t);
        bc.add_block(genesis_block.clone()).unwrap();

        let mut block2_header = BlockHeader::new(
            t, // Same timestamp
            0, 
            genesis_block.hash(), 
            MerkleRoot::calculate(&[coinbase_tx.clone()]), 
            bc.target() // Correct target initially
        );
        // Manually set a nonce that *doesn't* meet the target (highly probable for nonce=0 and real target)
        block2_header.nonce = 0; 
        // To ensure it *really* doesn't meet target, we can make target harder
        block2_header.target = U256::zero(); // Impossible target

        let block2 = Block::new(block2_header, vec![coinbase_tx]);
        
        let result = bc.add_block(block2);
        assert!(matches!(result, Err(BtcError::InvalidBlock)));
    }


    #[test]
    fn test_add_to_mempool_valid() {
        let mut bc = Blockchain::new();
        let sender_priv_key = PrivateKey::new_key();
        let sender_pub_key = sender_priv_key.public_key();
        let recipient_pk = PrivateKey::new_key().public_key();

        // Create a UTXO for the sender (e.g., from a coinbase tx in a previous block)
        let prev_tx_output_hash = Hash::new(&"initial_utxo");
        let utxo_value = 1000;
        let initial_utxo = TransactionOutput {
            value: utxo_value,
            unique_id: Uuid::new_v4(),
            pubkey: sender_pub_key,
        };
        bc.utxos.insert(prev_tx_output_hash, (false, initial_utxo));

        let spend_tx = create_dummy_spend_tx(prev_tx_output_hash, utxo_value, &sender_priv_key, recipient_pk, 500);
        let result = bc.add_to_mempool(spend_tx);
        assert!(result.is_ok(), "Failed to add valid tx to mempool: {:?}", result.err());
        assert_eq!(bc.mempool().len(), 1);
        assert!(bc.utxos.get(&prev_tx_output_hash).unwrap().0, "UTXO not marked as spent in mempool");
    }

    #[test]
    fn test_add_to_mempool_invalid_input_utxo_does_not_exist() {
        let mut bc = Blockchain::new();
        let sender_priv_key = PrivateKey::new_key();
        let recipient_pk = PrivateKey::new_key().public_key();
        
        let non_existent_utxo_hash = Hash::new(&"non_existent_utxo");
        let spend_tx = create_dummy_spend_tx(non_existent_utxo_hash, 1000, &sender_priv_key, recipient_pk, 500);
        let result = bc.add_to_mempool(spend_tx);
        assert!(matches!(result, Err(BtcError::InvalidTransaction)));
        assert!(bc.mempool().is_empty());
    }
    
    #[test]
    fn test_cleanup_mempool() {
        let mut bc = Blockchain::new();
        let sender_priv_key = PrivateKey::new_key();
        let recipient_pk = PrivateKey::new_key().public_key();
        let prev_tx_output_hash = Hash::new(&"utxo_for_cleanup");
        let initial_utxo = TransactionOutput { value: 1000, unique_id: Uuid::new_v4(), pubkey: sender_priv_key.public_key() };
        bc.utxos.insert(prev_tx_output_hash, (false, initial_utxo));

        let old_tx_time = Utc::now() - Duration::seconds((MAX_MEMPOOL_TRANSACTION_AGE + 60) as i64);
        let old_tx = create_dummy_spend_tx(prev_tx_output_hash, 1000, &sender_priv_key, recipient_pk.clone(), 100);
        
        // Manually add to mempool with old timestamp
        bc.utxos.entry(prev_tx_output_hash).and_modify(|(marked, _)| *marked = true); // Mark as spent
        bc.mempool.push((old_tx_time, old_tx));

        let new_tx_utxo_hash = Hash::new(&"utxo_for_new_tx");
        let new_utxo = TransactionOutput { value: 2000, unique_id: Uuid::new_v4(), pubkey: sender_priv_key.public_key() };
        bc.utxos.insert(new_tx_utxo_hash, (false, new_utxo));
        let new_tx = create_dummy_spend_tx(new_tx_utxo_hash, 2000, &sender_priv_key, recipient_pk, 200);
        bc.add_to_mempool(new_tx).unwrap(); // Add normally

        assert_eq!(bc.mempool.len(), 2);
        bc.cleanup_mempool();
        assert_eq!(bc.mempool.len(), 1, "Old transaction not removed");
        assert!(!bc.utxos.get(&prev_tx_output_hash).unwrap().0, "UTXO for old tx not unmarked");
        assert!(bc.utxos.get(&new_tx_utxo_hash).unwrap().0, "UTXO for new tx was incorrectly unmarked");
    }

    #[test]
    fn test_rebuild_utxos() {
        let mut bc = Blockchain::new();
        let miner1_pk = PrivateKey::new_key().public_key();
        let miner2_pk = PrivateKey::new_key().public_key();

        // Block 1: Coinbase for miner1
        let reward1 = bc.calculate_block_reward();
        let coinbase_tx1 = create_coinbase_tx(miner1_pk.clone(), reward1);
        let coinbase_tx1_hash = coinbase_tx1.hash(); // Hash of the transaction, not the output
        let block1_ts = Utc::now();
        let block1 = create_simple_block(Hash::zero(), bc.target(), vec![coinbase_tx1], block1_ts);
        bc.add_block(block1).unwrap();
        
        // Before rebuild, UTXOs are populated by add_block. Clear them to test rebuild.
        bc.utxos.clear();
        assert!(bc.utxos.is_empty());

        bc.rebuild_utxos();
        assert_eq!(bc.utxos.len(), 1);
        assert!(bc.utxos.contains_key(&coinbase_tx1_hash)); // Coinbase output is identified by tx hash
        assert_eq!(bc.utxos.get(&coinbase_tx1_hash).unwrap().1.value, reward1);

        // Block 2: Coinbase for miner2
        let reward2 = bc.calculate_block_reward();
        let coinbase_tx2 = create_coinbase_tx(miner2_pk.clone(), reward2);
        let coinbase_tx2_hash = coinbase_tx2.hash();
        let block2 = create_simple_block(bc.blocks[0].hash(), bc.target(), vec![coinbase_tx2], block1_ts);
        
        // Temporarily add block2 to a separate chain to avoid altering main bc's UTXOs yet
        let mut temp_bc = bc.clone();
        temp_bc.blocks.push(block2); // Manually add to blocks list for rebuild logic
        temp_bc.utxos.clear();
        temp_bc.rebuild_utxos();
        
        assert_eq!(temp_bc.utxos.len(), 2);
        assert!(temp_bc.utxos.contains_key(&coinbase_tx1_hash));
        assert!(temp_bc.utxos.contains_key(&coinbase_tx2_hash));
    }


    #[test]
    fn test_calculate_block_reward() {
        let bc = Blockchain::new();
        assert_eq!(bc.calculate_block_reward(), INITIAL_REWARD * 10u64.pow(8));
        
        // Simulate HALVING_INTERVAL blocks
        let mut bc_halved = Blockchain::new();
        for _i in 0..HALVING_INTERVAL {
            // Add minimal blocks to advance height
             bc_halved.blocks.push(Block { 
                header: BlockHeader::new(Utc::now(), 0, Hash::zero(), MerkleRoot::calculate(&[]), U256::max_value()), 
                transactions: vec![]
            });
        }
        assert_eq!(bc_halved.calculate_block_reward(), (INITIAL_REWARD * 10u64.pow(8)) / 2);
    }

    #[test]
    fn test_try_adjust_target() {
        let mut bc = Blockchain::new();
        let original_target = bc.target();
        let miner_pk = PrivateKey::new_key().public_key();

        // Add just under DIFFICULTY_UPDATE_INTERVAL blocks
        for i in 0..(DIFFICULTY_UPDATE_INTERVAL -1) {
            let reward = bc.calculate_block_reward();
            let coinbase_tx = create_coinbase_tx(miner_pk.clone(), reward);
            let prev_hash = if bc.blocks.is_empty() { Hash::zero() } else { bc.blocks.last().unwrap().hash() };
            // Ensure distinct timestamps for time difference calculation, make them half of ideal time
            let block_time = Utc::now() + Duration::seconds(i as i64 * (IDEAL_BLOCK_TIME as i64 / 2));
            let block = create_simple_block(prev_hash, bc.target(), vec![coinbase_tx], block_time);
            bc.add_block(block).unwrap();
            assert_eq!(bc.target(), original_target, "Target changed prematurely at block {}", i+1);
        }
        
        // Add the block that triggers adjustment
        let reward = bc.calculate_block_reward();
        let coinbase_tx = create_coinbase_tx(miner_pk.clone(), reward);
        let prev_hash = bc.blocks.last().unwrap().hash();
        // Make the last block's time increment also small
        let final_block_time = bc.blocks.last().unwrap().header.timestamp + Duration::seconds(IDEAL_BLOCK_TIME as i64 / 4);
        let block = create_simple_block(prev_hash, bc.target(), vec![coinbase_tx], final_block_time);
        
        let old_target_before_final_add = bc.target();
        bc.add_block(block).unwrap();
        
        assert_ne!(bc.target(), old_target_before_final_add, "Target did not change after DIFFICULTY_UPDATE_INTERVAL blocks");
        // Specific change depends on exact timing, but it should be different.
        // In this case, actual time was faster, so target should decrease (become harder)
        assert!(bc.target() < old_target_before_final_add || bc.target() == crate::MIN_TARGET, "Target did not decrease as expected");
    }
}
