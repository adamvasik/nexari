//! This module defines the network messages used for communication between nodes.
use crate::{
    crypto::PublicKey,
    types::{Block, Transaction, TransactionOutput},
};
use serde::{Deserialize, Serialize};
use std::io::{Error as IoError, Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Enum representing the different types of messages that can be sent between nodes.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub enum Message {
    /// Request to fetch all UTXOs (Unspent Transaction Outputs) belonging to a public key.
    FetchUTXOs(PublicKey),
    /// Response containing the UTXOs belonging to a public key.
    /// The boolean indicates if the UTXO is marked (e.g., spent).
    UTXOs(Vec<(TransactionOutput, bool)>),
    /// Request to submit a new transaction to the network.
    SubmitTransaction(Transaction),
    /// Notification of a new transaction broadcast to other nodes.
    NewTransaction(Transaction),
    /// Request for the node to prepare an optimal block template.
    /// The coinbase transaction will pay to the specified public key.
    FetchTemplate(PublicKey),
    /// Response containing the block template.
    Template(Block),
    /// Request to validate a block template.
    /// This prevents mining an invalid block (e.g., if a new block was found or transactions were removed from the mempool).
    ValidateTemplate(Block),
    /// Response indicating whether the block template is valid.
    TemplateValidity(bool),
    /// Request to submit a mined block to the node.
    SubmitTemplate(Block),
    /// Request for a node to report all other nodes it knows about.
    DiscoverNodes,
    /// Response containing a list of known node addresses.
    NodeList(Vec<String>),
    /// Request to a node for the height difference of its blockchain compared to the local blockchain.
    AskDifference(u32),
    /// Response indicating the height difference.
    Difference(i32),
    /// Request for a node to send a block with a specific height.
    FetchBlock(usize),
    /// Notification of a new block broadcast to other nodes.
    NewBlock(Block),
}

impl Message {
    /// Encodes the message into a byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, ciborium::ser::Error<IoError>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes)?;
        Ok(bytes)
    }

    /// Decodes a message from a byte slice.
    pub fn decode(data: &[u8]) -> Result<Self, ciborium::de::Error<IoError>> {
        ciborium::from_reader(data)
    }

    /// Sends the message over a synchronous write stream.
    /// The message is prefixed with its length.
    pub fn send(&self, stream: &mut impl Write) -> Result<(), ciborium::ser::Error<IoError>> {
        let bytes = self.encode()?;
        let len = bytes.len() as u64;
        stream.write_all(&len.to_be_bytes())?;
        stream.write_all(&bytes)?;
        Ok(())
    }

    /// Receives a message from a synchronous read stream.
    /// The message is expected to be prefixed with its length.
    pub fn receive(stream: &mut impl Read) -> Result<Self, ciborium::de::Error<IoError>> {
        let mut len_bytes = [0u8; 8];
        stream.read_exact(&mut len_bytes)?;
        let len = u64::from_be_bytes(len_bytes) as usize;
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data)?;
        Self::decode(&data)
    }

    /// Sends the message over an asynchronous write stream.
    /// The message is prefixed with its length.
    pub async fn send_async(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), ciborium::ser::Error<IoError>> {
        let bytes = self.encode()?;
        let len = bytes.len() as u64;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&bytes).await?;
        Ok(())
    }

    /// Receives a message from an asynchronous read stream.
    /// The message is expected to be prefixed with its length.
    pub async fn receive_async(
        stream: &mut (impl AsyncRead + Unpin),
    ) -> Result<Self, ciborium::de::Error<IoError>> {
        let mut len_bytes = [0u8; 8];
        stream.read_exact(&mut len_bytes).await?;
        let len = u64::from_be_bytes(len_bytes) as usize;
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).await?;
        Self::decode(&data)
    }
}
