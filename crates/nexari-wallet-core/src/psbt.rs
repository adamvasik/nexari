//! Partially Signed Nexari Transactions (`PSBT`) supporting offline & multi-party signing.

use crate::error::WalletError;
use crate::hd::ExtendedKey;
use nexari_primitives::codec::{CodecError, Decode, Encode, decode_vec, encode_vec};
use nexari_primitives::{MAX_TX_INPUTS, Transaction, TxOut, Witness};
use nexari_script::{
    SighashType, p2tr_key_path_commitment, sign_p2tr_key_path, verify_input_spend,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// 8-byte magic header prefixing binary `PSBT` payloads.
pub const PSBT_MAGIC: [u8; 8] = *b"NXPSBT\x01\x00";

const MAX_DERIVATION_DEPTH: usize = 16;

/// Per-input metadata carried inside a [`Psbt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsbtInput {
    /// UTXO output being spent by this input.
    pub spent_output: TxOut,
    /// Optional hardened `SLIP-10` derivation path owning this input.
    pub derivation_path: Option<Vec<u32>>,
    /// Requested `SigHash` mode.
    pub sighash_type: SighashType,
    /// Partial or completed unlocking witness stack for this input.
    pub partial_witness: Option<Witness>,
}

impl Encode for PsbtInput {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.spent_output.encode(writer)?;
        match &self.derivation_path {
            None => 0u8.encode(writer)?,
            Some(path) => {
                1u8.encode(writer)?;
                encode_vec(path, MAX_DERIVATION_DEPTH, writer)?;
            }
        }
        self.sighash_type.to_byte().encode(writer)?;
        self.partial_witness.encode(writer)?;
        Ok(())
    }
}

impl Decode for PsbtInput {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let spent_output = TxOut::decode(reader)?;
        let path_tag = u8::decode(reader)?;
        let derivation_path = match path_tag {
            0 => None,
            1 => Some(decode_vec(MAX_DERIVATION_DEPTH, reader)?),
            other => return Err(CodecError::InvalidEnumTag(other)),
        };
        let sh_byte = u8::decode(reader)?;
        let sighash_type =
            SighashType::from_byte(sh_byte).map_err(|_| CodecError::InvalidEnumTag(sh_byte))?;
        let partial_witness = Option::<Witness>::decode(reader)?;
        Ok(Self {
            spent_output,
            derivation_path,
            sighash_type,
            partial_witness,
        })
    }
}

/// Unsigned or partially signed transaction envelope for air-gapped & multi-party signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Psbt {
    /// Unsigned transaction template (its `witnesses` vector is populated on [`Psbt::finalize`]).
    pub tx: Transaction,
    /// Per-input UTXO metadata and partial witnesses (1:1 with `tx.inputs`).
    pub inputs: Vec<PsbtInput>,
}

impl Psbt {
    /// Creates a new [`Psbt`] after validating 1:1 input alignment.
    pub fn new(tx: Transaction, inputs: Vec<PsbtInput>) -> Result<Self, WalletError> {
        if tx.inputs.len() != inputs.len() {
            return Err(WalletError::Psbt(format!(
                "tx inputs ({}) != psbt metadata ({})",
                tx.inputs.len(),
                inputs.len()
            )));
        }
        Ok(Self { tx, inputs })
    }

    /// Serializes this [`Psbt`] into canonical hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.encode_to_vec())
    }

    /// Decodes a canonical hex [`Psbt`].
    pub fn from_hex(hex_str: &str) -> Result<Self, WalletError> {
        let bytes = hex::decode(hex_str.trim()).map_err(|e| WalletError::Psbt(e.to_string()))?;
        Ok(Self::decode_exact(&bytes)?)
    }

    /// Signs every matching input whose `derivation_path` key derives the input's commitment.
    pub fn sign_with_seed(&mut self, seed: &[u8]) -> Result<usize, WalletError> {
        let master = ExtendedKey::master_from_seed(seed)?;
        let spent_outputs: Vec<TxOut> =
            self.inputs.iter().map(|i| i.spent_output.clone()).collect();
        let mut signed_count = 0usize;

        for (idx, inp) in self.inputs.iter_mut().enumerate() {
            let Some(path) = &inp.derivation_path else {
                continue;
            };
            let derived = master.derive_path(path)?;
            let pub_key = derived.public_key();
            if p2tr_key_path_commitment(&pub_key, None) != inp.spent_output.script_commitment {
                continue;
            }
            let sk = derived.to_secret_key();
            let witness =
                sign_p2tr_key_path(&self.tx, idx, &spent_outputs, &sk, None, inp.sighash_type)?;
            inp.partial_witness = Some(witness);
            signed_count += 1;
        }
        Ok(signed_count)
    }

    /// Combines witnesses from `other` into `self` for matching input counts and txid.
    pub fn combine(&mut self, other: &Self) -> Result<(), WalletError> {
        if self.tx.txid() != other.tx.txid() || self.inputs.len() != other.inputs.len() {
            return Err(WalletError::Psbt(
                "cannot combine PSBTs with differing unsigned transactions".to_owned(),
            ));
        }
        for (dst, src) in self.inputs.iter_mut().zip(other.inputs.iter()) {
            if dst.partial_witness.is_none() && src.partial_witness.is_some() {
                dst.partial_witness.clone_from(&src.partial_witness);
            }
        }
        Ok(())
    }

    /// Finalizes witnesses onto the transaction and verifies every input against `NexScript` / Taproot.
    pub fn finalize(
        &self,
        block_height: u64,
        block_timestamp: u64,
    ) -> Result<Transaction, WalletError> {
        let mut witnesses = Vec::with_capacity(self.inputs.len());
        let mut spent_outputs = Vec::with_capacity(self.inputs.len());
        for (idx, inp) in self.inputs.iter().enumerate() {
            let w = inp
                .partial_witness
                .clone()
                .ok_or_else(|| WalletError::Psbt(format!("missing witness for input {idx}")))?;
            witnesses.push(w);
            spent_outputs.push(inp.spent_output.clone());
        }
        let mut signed_tx = self.tx.clone();
        signed_tx.witnesses = witnesses;

        for idx in 0..signed_tx.inputs.len() {
            verify_input_spend(
                &signed_tx,
                idx,
                &spent_outputs,
                block_height,
                block_timestamp,
            )?;
        }
        Ok(signed_tx)
    }
}

impl Encode for Psbt {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(&PSBT_MAGIC)?;
        1u8.encode(writer)?;
        self.tx.encode(writer)?;
        encode_vec(&self.inputs, MAX_TX_INPUTS, writer)?;
        Ok(())
    }
}

impl Decode for Psbt {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)?;
        if magic != PSBT_MAGIC {
            return Err(CodecError::Io("invalid PSBT magic header".to_owned()));
        }
        let ver = u8::decode(reader)?;
        if ver != 1 {
            return Err(CodecError::InvalidEnumTag(ver));
        }
        let tx = Transaction::decode(reader)?;
        let inputs: Vec<PsbtInput> = decode_vec(MAX_TX_INPUTS, reader)?;
        if inputs.len() != tx.inputs.len() {
            return Err(CodecError::Io("PSBT input count mismatch".to_owned()));
        }
        Ok(Self { tx, inputs })
    }
}

#[cfg(test)]
mod tests {
    use super::{Psbt, PsbtInput};
    use crate::hd::{ExtendedKey, receive_path};
    use nexari_primitives::{Amount, Hash256, OutPoint, Transaction, TxIn, TxOut};
    use nexari_script::{SighashType, p2tr_key_path_commitment};

    #[test]
    fn multiparty_psbt_sign_combine_and_finalize() {
        let seed_a = [0x11u8; 64];
        let seed_b = [0x22u8; 64];
        let path_a = receive_path(0, 0).to_vec();
        let path_b = receive_path(0, 1).to_vec();

        let key_a = ExtendedKey::master_from_seed(&seed_a)
            .expect("master a")
            .derive_path(&path_a)
            .expect("key a");
        let key_b = ExtendedKey::master_from_seed(&seed_b)
            .expect("master b")
            .derive_path(&path_b)
            .expect("key b");

        let commit_a = p2tr_key_path_commitment(&key_a.public_key(), None);
        let commit_b = p2tr_key_path_commitment(&key_b.public_key(), None);

        let tx = Transaction {
            version: 1,
            inputs: vec![
                TxIn {
                    prevout: OutPoint {
                        txid: Hash256([0xAAu8; 32]),
                        vout: 0,
                    },
                    sequence: u32::MAX,
                },
                TxIn {
                    prevout: OutPoint {
                        txid: Hash256([0xBBu8; 32]),
                        vout: 1,
                    },
                    sequence: u32::MAX,
                },
            ],
            outputs: vec![TxOut {
                value: Amount::from_nexa(1_900_000),
                script_commitment: commit_a,
                assets: Vec::new(),
                datum_hash: None,
            }],
            lock_time: 0,
            witnesses: Vec::new(),
        };

        let base_psbt = Psbt::new(
            tx,
            vec![
                PsbtInput {
                    spent_output: TxOut {
                        value: Amount::from_nexa(1_000_000),
                        script_commitment: commit_a,
                        assets: Vec::new(),
                        datum_hash: None,
                    },
                    derivation_path: Some(path_a),
                    sighash_type: SighashType::All,
                    partial_witness: None,
                },
                PsbtInput {
                    spent_output: TxOut {
                        value: Amount::from_nexa(1_000_000),
                        script_commitment: commit_b,
                        assets: Vec::new(),
                        datum_hash: None,
                    },
                    derivation_path: Some(path_b),
                    sighash_type: SighashType::All,
                    partial_witness: None,
                },
            ],
        )
        .expect("new psbt");

        let mut psbt_a = Psbt::from_hex(&base_psbt.to_hex()).expect("hex roundtrip");
        assert_eq!(psbt_a.sign_with_seed(&seed_a).expect("sign a"), 1);

        let mut psbt_b = Psbt::from_hex(&base_psbt.to_hex()).expect("hex roundtrip");
        assert_eq!(psbt_b.sign_with_seed(&seed_b).expect("sign b"), 1);

        // Incomplete individually
        assert!(psbt_a.finalize(10, 1_735_690_000).is_err());

        // Combine -> finalize succeeds
        psbt_a.combine(&psbt_b).expect("combine");
        let signed = psbt_a.finalize(10, 1_735_690_000).expect("finalize");
        assert_eq!(signed.witnesses.len(), 2);
    }
}
