//! `NexScript v1` opcodes and deterministic Compute Unit (`CU`) costs (NIP-004).

/// Compute Unit cost for a direct 1..=75 byte push opcode.
pub const DIRECT_PUSH_CU: u64 = 1;

/// Compute Unit cost for a Taproot key-path spend (`Ed25519` verify + commitment check).
pub const KEY_PATH_SPEND_CU: u64 = 550;

/// Core `NexScript v1` opcodes (NIP-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    /// Push empty byte slice (`false`).
    Op0 = 0x00,
    /// Push 1-byte-length-prefixed data.
    OpPushData1 = 0x4c,
    /// Push 2-byte-length-prefixed data.
    OpPushData2 = 0x4d,
    /// Push 4-byte-length-prefixed data.
    OpPushData4 = 0x4e,
    /// Push signed integer `-1`.
    Op1Negate = 0x4f,
    /// Push integer `1` (`true`).
    Op1 = 0x51,
    /// Push integer `2`.
    Op2 = 0x52,
    /// Push integer `3`.
    Op3 = 0x53,
    /// Push integer `4`.
    Op4 = 0x54,
    /// Push integer `5`.
    Op5 = 0x55,
    /// Push integer `6`.
    Op6 = 0x56,
    /// Push integer `7`.
    Op7 = 0x57,
    /// Push integer `8`.
    Op8 = 0x58,
    /// Push integer `9`.
    Op9 = 0x59,
    /// Push integer `10`.
    Op10 = 0x5a,
    /// Push integer `11`.
    Op11 = 0x5b,
    /// Push integer `12`.
    Op12 = 0x5c,
    /// Push integer `13`.
    Op13 = 0x5d,
    /// Push integer `14`.
    Op14 = 0x5e,
    /// Push integer `15`.
    Op15 = 0x5f,
    /// Push integer `16`.
    Op16 = 0x60,
    /// No operation.
    OpNop = 0x61,
    /// Execute following block if top stack item is truthy.
    OpIf = 0x63,
    /// Execute following block if top stack item is falsy.
    OpNotIf = 0x64,
    /// Alternate branch for `OP_IF` / `OP_NOTIF`.
    OpElse = 0x67,
    /// Close `OP_IF` / `OP_NOTIF` block.
    OpEndIf = 0x68,
    /// Pop top item and fail unless truthy.
    OpVerify = 0x69,
    /// Provably unspendable return opcode.
    OpReturn = 0x6a,
    /// Move top main-stack item to alt-stack.
    OpToAltStack = 0x6b,
    /// Move top alt-stack item to main-stack.
    OpFromAltStack = 0x6c,
    /// Duplicate top two stack items.
    Op2Dup = 0x6e,
    /// Drop top stack item.
    OpDrop = 0x75,
    /// Duplicate top stack item.
    OpDup = 0x76,
    /// Copy second-from-top stack item to top.
    OpOver = 0x78,
    /// Rotate top three stack items (`[a, b, c] -> [b, c, a]`).
    OpRot = 0x7b,
    /// Swap top two stack items.
    OpSwap = 0x7c,
    /// Push byte length of top stack item without popping it.
    OpSize = 0x82,
    /// Pop top two items and push `[1]` if equal else `[]`.
    OpEqual = 0x87,
    /// `OP_EQUAL` followed by `OP_VERIFY`.
    OpEqualVerify = 0x88,
    /// Logical boolean negation (`1` if falsy else `0`).
    OpNot = 0x91,
    /// Checked 64-bit signed integer addition.
    OpAdd = 0x93,
    /// Checked 64-bit signed integer subtraction (`a - b`).
    OpSub = 0x94,
    /// Boolean AND of two script numbers.
    OpBoolAnd = 0x9a,
    /// Boolean OR of two script numbers.
    OpBoolOr = 0x9b,
    /// Numeric equality (`[1]` if `a == b` else `[]`).
    OpNumEqual = 0x9c,
    /// `OP_NUM_EQUAL` followed by `OP_VERIFY`.
    OpNumEqualVerify = 0x9d,
    /// Numeric less-than (`a < b`).
    OpLessThan = 0x9f,
    /// Numeric greater-than (`a > b`).
    OpGreaterThan = 0xa0,
    /// Numeric less-than-or-equal (`a <= b`).
    OpLessThanOrEqual = 0xa1,
    /// Numeric greater-than-or-equal (`a >= b`).
    OpGreaterThanOrEqual = 0xa2,
    /// Pop top item and push `BLAKE3` digest.
    OpBlake3 = 0xa6,
    /// Pop top item and push `SHA-256` digest.
    OpSha256 = 0xa8,
    /// Pop top item and push `RIPEMD160(SHA256(x))`.
    OpHash160 = 0xa9,
    /// Verify `Ed25519` signature over `SigHash`.
    OpCheckSig = 0xac,
    /// `OP_CHECKSIG` followed by `OP_VERIFY`.
    OpCheckSigVerify = 0xad,
    /// `m-of-n` ordered threshold `Ed25519` signature verification.
    OpCheckMultiSig = 0xae,
    /// `OP_CHECKMULTISIG` followed by `OP_VERIFY`.
    OpCheckMultiSigVerify = 0xaf,
    /// Absolute locktime check (`CLTV`).
    OpCheckLockTimeVerify = 0xb1,
    /// Relative locktime check (`CSV`).
    OpCheckSequenceVerify = 0xb2,
    /// Push current input index.
    OpInputIndex = 0xbc,
    /// Push transaction input count.
    OpInputCount = 0xbd,
    /// Push transaction version.
    OpTxVersion = 0xbe,
    /// Push transaction `lock_time`.
    OpTxLockTime = 0xbf,
    /// Introspect `spent_outputs[idx].value`.
    OpInputValue = 0xc0,
    /// Introspect `tx.outputs[idx].value`.
    OpOutputValue = 0xc1,
    /// Introspect `tx.outputs[idx].script_commitment`.
    OpOutputScriptHash = 0xc2,
    /// Push hash of currently executing script leaf.
    OpActiveBytecode = 0xc3,
    /// Push transaction output count.
    OpOutputCount = 0xc4,
    /// Introspect `spent_outputs[idx].script_commitment`.
    OpInputScriptHash = 0xc5,
    /// Introspect `tx.outputs[idx].assets.len()`.
    OpOutputAssetCount = 0xc6,
    /// Introspect `tx.outputs[out_idx].assets[asset_idx].asset_id`.
    OpOutputAssetId = 0xc7,
    /// Introspect `tx.outputs[out_idx].assets[asset_idx].amount`.
    OpOutputAssetAmount = 0xc8,
}

impl Opcode {
    /// Parses a raw bytecode byte into an [`Opcode`].
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Op0),
            0x4c => Some(Self::OpPushData1),
            0x4d => Some(Self::OpPushData2),
            0x4e => Some(Self::OpPushData4),
            0x4f => Some(Self::Op1Negate),
            0x51 => Some(Self::Op1),
            0x52 => Some(Self::Op2),
            0x53 => Some(Self::Op3),
            0x54 => Some(Self::Op4),
            0x55 => Some(Self::Op5),
            0x56 => Some(Self::Op6),
            0x57 => Some(Self::Op7),
            0x58 => Some(Self::Op8),
            0x59 => Some(Self::Op9),
            0x5a => Some(Self::Op10),
            0x5b => Some(Self::Op11),
            0x5c => Some(Self::Op12),
            0x5d => Some(Self::Op13),
            0x5e => Some(Self::Op14),
            0x5f => Some(Self::Op15),
            0x60 => Some(Self::Op16),
            0x61 => Some(Self::OpNop),
            0x63 => Some(Self::OpIf),
            0x64 => Some(Self::OpNotIf),
            0x67 => Some(Self::OpElse),
            0x68 => Some(Self::OpEndIf),
            0x69 => Some(Self::OpVerify),
            0x6a => Some(Self::OpReturn),
            0x6b => Some(Self::OpToAltStack),
            0x6c => Some(Self::OpFromAltStack),
            0x6e => Some(Self::Op2Dup),
            0x75 => Some(Self::OpDrop),
            0x76 => Some(Self::OpDup),
            0x78 => Some(Self::OpOver),
            0x7b => Some(Self::OpRot),
            0x7c => Some(Self::OpSwap),
            0x82 => Some(Self::OpSize),
            0x87 => Some(Self::OpEqual),
            0x88 => Some(Self::OpEqualVerify),
            0x91 => Some(Self::OpNot),
            0x93 => Some(Self::OpAdd),
            0x94 => Some(Self::OpSub),
            0x9a => Some(Self::OpBoolAnd),
            0x9b => Some(Self::OpBoolOr),
            0x9c => Some(Self::OpNumEqual),
            0x9d => Some(Self::OpNumEqualVerify),
            0x9f => Some(Self::OpLessThan),
            0xa0 => Some(Self::OpGreaterThan),
            0xa1 => Some(Self::OpLessThanOrEqual),
            0xa2 => Some(Self::OpGreaterThanOrEqual),
            0xa6 => Some(Self::OpBlake3),
            0xa8 => Some(Self::OpSha256),
            0xa9 => Some(Self::OpHash160),
            0xac => Some(Self::OpCheckSig),
            0xad => Some(Self::OpCheckSigVerify),
            0xae => Some(Self::OpCheckMultiSig),
            0xaf => Some(Self::OpCheckMultiSigVerify),
            0xb1 => Some(Self::OpCheckLockTimeVerify),
            0xb2 => Some(Self::OpCheckSequenceVerify),
            0xbc => Some(Self::OpInputIndex),
            0xbd => Some(Self::OpInputCount),
            0xbe => Some(Self::OpTxVersion),
            0xbf => Some(Self::OpTxLockTime),
            0xc0 => Some(Self::OpInputValue),
            0xc1 => Some(Self::OpOutputValue),
            0xc2 => Some(Self::OpOutputScriptHash),
            0xc3 => Some(Self::OpActiveBytecode),
            0xc4 => Some(Self::OpOutputCount),
            0xc5 => Some(Self::OpInputScriptHash),
            0xc6 => Some(Self::OpOutputAssetCount),
            0xc7 => Some(Self::OpOutputAssetId),
            0xc8 => Some(Self::OpOutputAssetAmount),
            _ => None,
        }
    }

    /// Returns the deterministic Compute Unit (`CU`) base cost of this opcode.
    pub const fn base_cost(self) -> u64 {
        match self {
            Self::Op0
            | Self::Op1Negate
            | Self::Op1
            | Self::Op2
            | Self::Op3
            | Self::Op4
            | Self::Op5
            | Self::Op6
            | Self::Op7
            | Self::Op8
            | Self::Op9
            | Self::Op10
            | Self::Op11
            | Self::Op12
            | Self::Op13
            | Self::Op14
            | Self::Op15
            | Self::Op16 => 1,
            Self::OpPushData1
            | Self::OpPushData2
            | Self::OpPushData4
            | Self::OpNop
            | Self::OpIf
            | Self::OpNotIf
            | Self::OpElse
            | Self::OpEndIf
            | Self::OpVerify
            | Self::OpReturn
            | Self::OpToAltStack
            | Self::OpFromAltStack
            | Self::Op2Dup
            | Self::OpDrop
            | Self::OpDup
            | Self::OpOver
            | Self::OpRot
            | Self::OpSwap
            | Self::OpSize => 2,
            Self::OpEqual
            | Self::OpEqualVerify
            | Self::OpNot
            | Self::OpAdd
            | Self::OpSub
            | Self::OpBoolAnd
            | Self::OpBoolOr
            | Self::OpNumEqual
            | Self::OpNumEqualVerify
            | Self::OpLessThan
            | Self::OpGreaterThan
            | Self::OpLessThanOrEqual
            | Self::OpGreaterThanOrEqual => 4,
            Self::OpCheckLockTimeVerify | Self::OpCheckSequenceVerify => 5,
            Self::OpInputIndex
            | Self::OpInputCount
            | Self::OpTxVersion
            | Self::OpTxLockTime
            | Self::OpInputValue
            | Self::OpOutputValue
            | Self::OpOutputCount
            | Self::OpOutputAssetCount
            | Self::OpOutputAssetId
            | Self::OpOutputAssetAmount => 10,
            Self::OpOutputScriptHash | Self::OpActiveBytecode | Self::OpInputScriptHash => 15,
            Self::OpBlake3 | Self::OpSha256 | Self::OpHash160 => 20,
            Self::OpCheckSig
            | Self::OpCheckSigVerify
            | Self::OpCheckMultiSig
            | Self::OpCheckMultiSigVerify => 500,
        }
    }
}
