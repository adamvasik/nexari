//! Domain-separated `SigHash` computation for `NexScript` inputs (NIP-003 / NIP-004).

use crate::vm::ScriptError;
use nexari_primitives::codec::Encode;
use nexari_primitives::{Hash256, HashDomain, Transaction, TxOut};
use serde::{Deserialize, Serialize};

/// `SigHash` commitment modes for input signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SighashType {
    /// Sign all inputs and all outputs.
    All = 0x01,
    /// Sign all inputs and no outputs.
    None = 0x02,
    /// Sign all inputs and the single output matching `input_index`.
    Single = 0x03,
    /// Sign only the current input and all outputs.
    AllAnyoneCanPay = 0x81,
    /// Sign only the current input and no outputs.
    NoneAnyoneCanPay = 0x82,
    /// Sign only the current input and the single output matching `input_index`.
    SingleAnyoneCanPay = 0x83,
}

impl SighashType {
    /// Parses a trailing 1-byte sighash flag into a [`SighashType`].
    pub const fn from_byte(byte: u8) -> Result<Self, ScriptError> {
        match byte {
            0x01 => Ok(Self::All),
            0x02 => Ok(Self::None),
            0x03 => Ok(Self::Single),
            0x81 => Ok(Self::AllAnyoneCanPay),
            0x82 => Ok(Self::NoneAnyoneCanPay),
            0x83 => Ok(Self::SingleAnyoneCanPay),
            _ => Err(ScriptError::InvalidSighashType),
        }
    }

    /// Returns the raw byte representation of this sighash flag.
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// Returns `true` if `ANYONECANPAY` (`0x80`) is set.
    pub const fn is_anyone_can_pay(self) -> bool {
        (self as u8 & 0x80) != 0
    }

    /// Returns the base output mode (`0x01` All, `0x02` None, `0x03` Single).
    pub const fn base_mode(self) -> u8 {
        self as u8 & 0x7F
    }
}

/// Computes the domain-separated `BLAKE3` signature digest for `tx.inputs[input_index]`.
pub fn compute_sighash(
    tx: &Transaction,
    input_index: usize,
    spent_outputs: &[TxOut],
    active_code_hash: Hash256,
    sighash_type: SighashType,
) -> Result<Hash256, ScriptError> {
    if input_index >= tx.inputs.len() || spent_outputs.len() != tx.inputs.len() {
        return Err(ScriptError::IntrospectionIndexOutOfBounds);
    }

    let prevouts_hash = if sighash_type.is_anyone_can_pay() {
        Hash256::ZERO
    } else {
        let mut buf = Vec::new();
        for inp in &tx.inputs {
            inp.prevout
                .encode(&mut buf)
                .map_err(|_| ScriptError::InvalidWitness)?;
        }
        Hash256::domain_hash(HashDomain::SigHash, &buf)
    };

    let spent_outputs_hash = if sighash_type.is_anyone_can_pay() {
        Hash256::ZERO
    } else {
        let mut buf = Vec::new();
        for out in spent_outputs {
            out.encode(&mut buf)
                .map_err(|_| ScriptError::InvalidWitness)?;
        }
        Hash256::domain_hash(HashDomain::SigHash, &buf)
    };

    let sequences_hash = if sighash_type.is_anyone_can_pay() || sighash_type.base_mode() != 0x01 {
        Hash256::ZERO
    } else {
        let mut buf = Vec::new();
        for inp in &tx.inputs {
            inp.sequence
                .encode(&mut buf)
                .map_err(|_| ScriptError::InvalidWitness)?;
        }
        Hash256::domain_hash(HashDomain::SigHash, &buf)
    };

    let outputs_hash = match sighash_type.base_mode() {
        0x01 => {
            let mut buf = Vec::new();
            for out in &tx.outputs {
                out.encode(&mut buf)
                    .map_err(|_| ScriptError::InvalidWitness)?;
            }
            Hash256::domain_hash(HashDomain::SigHash, &buf)
        }
        0x03 => {
            if let Some(out) = tx.outputs.get(input_index) {
                Hash256::domain_hash_encodable(HashDomain::SigHash, out)
            } else {
                Hash256::ZERO
            }
        }
        _ => Hash256::ZERO,
    };

    let mut preimage = Vec::with_capacity(256);
    sighash_type
        .to_byte()
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    tx.version
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    tx.lock_time
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    u32::try_from(input_index)
        .map_err(|_| ScriptError::IntrospectionIndexOutOfBounds)?
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    active_code_hash
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    prevouts_hash
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    spent_outputs_hash
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    sequences_hash
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    outputs_hash
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;

    tx.inputs[input_index]
        .prevout
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    spent_outputs[input_index]
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;
    tx.inputs[input_index]
        .sequence
        .encode(&mut preimage)
        .map_err(|_| ScriptError::InvalidWitness)?;

    Ok(Hash256::domain_hash(HashDomain::SigHash, &preimage))
}
