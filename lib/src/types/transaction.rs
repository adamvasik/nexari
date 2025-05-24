//! This module defines the structure of transactions, inputs, and outputs.
use crate::{
    crypto::{PublicKey, Signature},
    sha256::Hash,
    utils::Saveable,
};
use serde::{Deserialize, Serialize};
use std::io::{Error as IoError, ErrorKind as IoErrorKind, Read, Result as IoResult, Write};
use uuid::Uuid;

/// Represents a transaction, containing inputs and outputs.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Transaction {
    /// A list of transaction inputs.
    pub inputs: Vec<TransactionInput>,
    /// A list of transaction outputs.
    pub outputs: Vec<TransactionOutput>,
}

/// Represents a transaction input, which references a previous transaction output.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TransactionInput {
    /// The hash of the previous transaction output being spent.
    pub prev_transaction_output_hash: Hash,
    /// The signature verifying the ownership of the previous output.
    pub signature: Signature,
}

/// Represents a transaction output, which specifies a value and a public key.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TransactionOutput {
    /// The value of the output in Satoshis.
    pub value: u64,
    /// A unique identifier for the output.
    pub unique_id: Uuid,
    /// The public key of the recipient.
    pub pubkey: PublicKey,
}

impl TransactionOutput {
    /// Calculates the hash of the transaction output.
    pub fn hash(&self) -> Hash {
        Hash::new(self)
    }
}

impl Transaction {
    /// Creates a new transaction with the given inputs and outputs.
    ///
    /// # Arguments
    ///
    /// * `inputs` - A list of transaction inputs.
    /// * `outputs` - A list of transaction outputs.
    pub fn new(inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>) -> Self {
        Transaction {
            inputs,
            outputs,
        }
    }

    /// Calculates the hash of the transaction.
    pub fn hash(&self) -> Hash {
        Hash::new(self)
    }
}

impl Saveable for Transaction {
    /// Loads a transaction from a reader.
    fn load<I: Read>(reader: I) -> IoResult<Self> {
        ciborium::de::from_reader(reader).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidData,
                "Failed to deserialize Transaction",
            )
        })
    }
    /// Saves a transaction to a writer.
    fn save<O: Write>(&self, writer: O) -> IoResult<()> {
        ciborium::ser::into_writer(self, writer)
            .map_err(|_| IoError::new(IoErrorKind::InvalidData, "Failed to serialize Transaction"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PrivateKey; // For creating dummy signatures/keys if needed

    // Helper function to create a dummy TransactionInput
    fn create_dummy_transaction_input() -> TransactionInput {
        let prev_hash = Hash::new(&"dummy_prev_tx_out");
        // In a real scenario, this signature would be valid. For unit testing structure, it's often okay
        // to use a placeholder if the signature logic itself is tested elsewhere (e.g., in crypto.rs tests).
        // However, if tx verification logic using this signature is tested here, a valid one is needed.
        // For now, assuming structure test:
        let dummy_priv_key = PrivateKey::new_key();
        let signature = Signature::sign_output(&prev_hash, &dummy_priv_key);

        TransactionInput {
            prev_transaction_output_hash: prev_hash,
            signature,
        }
    }

    // Helper function to create a dummy TransactionOutput
    fn create_dummy_transaction_output() -> TransactionOutput {
        let dummy_pub_key = PrivateKey::new_key().public_key();
        TransactionOutput {
            value: 100,
            unique_id: Uuid::new_v4(),
            pubkey: dummy_pub_key,
        }
    }

    #[test]
    fn test_transaction_new() {
        let input = create_dummy_transaction_input();
        let output = create_dummy_transaction_output();
        let transaction = Transaction::new(vec![input.clone()], vec![output.clone()]);

        assert_eq!(transaction.inputs.len(), 1);
        assert_eq!(transaction.outputs.len(), 1);
        // Compare a field to ensure clone worked, e.g., prev_transaction_output_hash for input
        assert_eq!(transaction.inputs[0].prev_transaction_output_hash, input.prev_transaction_output_hash);
        assert_eq!(transaction.outputs[0].value, output.value);
    }

    #[test]
    fn test_transaction_hash() {
        let input = create_dummy_transaction_input();
        let output = create_dummy_transaction_output();
        let transaction = Transaction::new(vec![input], vec![output]);
        let hash = transaction.hash();
        assert_ne!(hash, Hash::zero()); // Basic check
    }

    #[test]
    fn test_transaction_output_hash() {
        let output = create_dummy_transaction_output();
        let hash = output.hash();
        assert_ne!(hash, Hash::zero()); // Basic check
    }

    #[test]
    fn test_save_load_transaction() {
        let input = create_dummy_transaction_input();
        let output = create_dummy_transaction_output();
        let transaction = Transaction::new(vec![input], vec![output]);

        let mut buffer = Vec::new();
        transaction.save(&mut buffer).unwrap();

        let loaded_transaction = Transaction::load(&buffer[..]).unwrap();
        assert_eq!(transaction.inputs.len(), loaded_transaction.inputs.len());
        assert_eq!(transaction.outputs.len(), loaded_transaction.outputs.len());
        // For a more thorough check, compare hashes or individual fields
        assert_eq!(transaction.hash(), loaded_transaction.hash());
    }
}
