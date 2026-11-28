//! Metered `NexScript v1` stack VM interpreter (NIP-004).

use crate::builder::{decode_script_num, encode_script_num};
use crate::debugger::DebugStep;
use crate::opcode::{DIRECT_PUSH_CU, Opcode};
use crate::sighash::{SighashType, compute_sighash};
use nexari_crypto::{
    Ed25519Scheme, PublicKeyBytes, SignatureBytes, SignatureScheme, hash160, sha256,
};
use nexari_primitives::codec::{CodecError, Decode, Encode};
use nexari_primitives::{Hash256, Transaction, TxOut};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

/// Maximum Compute Units (`CU`) permitted per transaction input.
pub const MAX_INPUT_CU: u64 = 100_000;

/// Maximum Compute Units (`CU`) permitted per transaction.
pub const MAX_TX_CU: u64 = 2_000_000;

/// Maximum Compute Units (`CU`) permitted per block.
pub const MAX_BLOCK_CU: u64 = 20_000_000;

/// Maximum combined main + alt stack item count during script execution.
pub const MAX_STACK_DEPTH: usize = 256;

/// Maximum byte length of a single stack item.
pub const MAX_STACK_ITEM_BYTES: usize = 520;

/// Maximum pubkeys allowed in a single `OP_CHECKMULTISIG` instruction.
pub const MAX_MULTISIG_KEYS: usize = 20;

/// Locktime threshold separating block heights (`< 500_000_000`) from UNIX timestamps.
const LOCKTIME_THRESHOLD: i64 = 500_000_000;

/// Errors produced by `NexScript` parsing and execution.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScriptError {
    /// Script exceeded its Compute Unit budget.
    #[error("compute unit limit exceeded")]
    ComputeLimitExceeded,
    /// Unknown or disabled opcode byte.
    #[error("invalid opcode: {0:#04x}")]
    InvalidOpcode(u8),
    /// Push data length extended beyond script bytecode bounds.
    #[error("pushdata length out of script bounds")]
    PushDataOutOfBounds,
    /// Stack contained too few items for an operation.
    #[error("stack underflow")]
    StackUnderflow,
    /// Stack exceeded [`MAX_STACK_DEPTH`] items.
    #[error("stack overflow")]
    StackOverflow,
    /// Stack item exceeded [`MAX_STACK_ITEM_BYTES`].
    #[error("stack item exceeds 520-byte limit")]
    StackItemTooLarge,
    /// Unbalanced `OP_IF` / `OP_ELSE` / `OP_ENDIF`.
    #[error("unbalanced conditional control flow")]
    UnbalancedControlFlow,
    /// Non-minimal or out-of-range script number encoding.
    #[error("invalid script number encoding")]
    InvalidScriptNumber,
    /// Signed 64-bit arithmetic overflowed.
    #[error("script arithmetic overflow")]
    ArithmeticOverflow,
    /// Verification opcode (`OP_VERIFY` / `OP_EQUALVERIFY` / `OP_CHECKSIGVERIFY`) failed.
    #[error("script verification failed")]
    VerifyFailed,
    /// Encountered `OP_RETURN` provably unspendable opcode.
    #[error("OP_RETURN encountered")]
    OpReturn,
    /// `CLTV` absolute locktime requirement not met.
    #[error("CLTV locktime requirement not satisfied")]
    LockTimeNotSatisfied,
    /// `CSV` relative locktime requirement not met.
    #[error("CSV sequence requirement not satisfied")]
    SequenceNotSatisfied,
    /// Invalid or unsupported sighash flag byte.
    #[error("invalid sighash type")]
    InvalidSighashType,
    /// `Ed25519` public key or signature verification failed.
    #[error("invalid signature or public key")]
    InvalidSignature,
    /// Invalid `m-of-n` multisig parameters.
    #[error("invalid multisig parameters")]
    InvalidMultiSig,
    /// Introspection index out of transaction bounds.
    #[error("introspection index out of bounds")]
    IntrospectionIndexOutOfBounds,
    /// Script finished without leaving exactly one truthy item on the stack.
    #[error("clean stack required (expected single truthy item)")]
    CleanStackRequired,
    /// Witness structure or framing did not match Taproot/MAST rules.
    #[error("invalid Taproot/MAST witness")]
    InvalidWitness,
}

/// Raw `NexScript` bytecode wrapper.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Script(pub Vec<u8>);

impl Script {
    /// Wraps raw bytecode in a [`Script`].
    pub fn new(raw: Vec<u8>) -> Self {
        Self(raw)
    }

    /// Returns the underlying bytecode slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for Script {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.0.encode(writer)
    }
}

impl Decode for Script {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        Ok(Self(Vec::<u8>::decode(reader)?))
    }
}

/// Execution environment provided to the `NexScript` VM during input validation.
#[derive(Debug, Clone)]
pub struct EvalContext<'a> {
    /// Transaction being validated.
    pub tx: &'a Transaction,
    /// Index of the input currently being unlocked.
    pub input_index: usize,
    /// All outputs spent by `tx.inputs` (1:1 with `tx.inputs`).
    pub spent_outputs: &'a [TxOut],
    /// Hash of the currently executing script leaf (or output commitment for key-path).
    pub active_bytecode_hash: Hash256,
    /// Block height of the containing/validation block.
    pub block_height: u64,
    /// Block UNIX timestamp in seconds.
    pub block_timestamp: u64,
    /// Compute Unit ceiling for this execution.
    pub cu_limit: u64,
}

/// Successful execution telemetry returned by [`Interpreter::eval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExecution {
    /// Total Compute Units (`CU`) consumed.
    pub cu_used: u64,
}

#[derive(Debug, Clone, Copy)]
struct BranchState {
    executing: bool,
    seen_else: bool,
}

/// Deterministic metered `NexScript v1` interpreter.
#[derive(Debug, Clone, Copy, Default)]
pub struct Interpreter;

impl Interpreter {
    /// Creates a new [`Interpreter`].
    pub const fn new() -> Self {
        Self
    }

    /// Evaluates whether a stack byte item represents boolean `true`.
    pub fn stack_item_to_bool(item: &[u8]) -> bool {
        for (idx, &byte) in item.iter().enumerate() {
            if byte != 0x00 {
                if idx == item.len() - 1 && byte == 0x80 {
                    return false;
                }
                return true;
            }
        }
        false
    }

    /// Executes `script` starting with `initial_stack` inside `ctx`.
    pub fn eval(
        &self,
        script: &Script,
        initial_stack: Vec<Vec<u8>>,
        ctx: &EvalContext<'_>,
    ) -> Result<VmExecution, ScriptError> {
        Self::eval_internal(script, initial_stack, ctx, None)
    }

    /// Executes `script` while appending per-instruction snapshots to `trace`.
    pub(crate) fn eval_traced(
        script: &Script,
        initial_stack: Vec<Vec<u8>>,
        ctx: &EvalContext<'_>,
        trace: &mut Vec<DebugStep>,
    ) -> Result<VmExecution, ScriptError> {
        Self::eval_internal(script, initial_stack, ctx, Some(trace))
    }

    #[allow(clippy::too_many_lines)]
    fn eval_internal(
        script: &Script,
        initial_stack: Vec<Vec<u8>>,
        ctx: &EvalContext<'_>,
        mut trace: Option<&mut Vec<DebugStep>>,
    ) -> Result<VmExecution, ScriptError> {
        if initial_stack.len() > MAX_STACK_DEPTH {
            return Err(ScriptError::StackOverflow);
        }
        for item in &initial_stack {
            if item.len() > MAX_STACK_ITEM_BYTES {
                return Err(ScriptError::StackItemTooLarge);
            }
        }

        let mut stack = initial_stack;
        let mut alt_stack: Vec<Vec<u8>> = Vec::new();
        let mut if_stack: Vec<BranchState> = Vec::new();
        let mut cu_used: u64 = 0;

        let raw = script.as_bytes();
        let mut cursor = 0usize;

        while cursor < raw.len() {
            let offset = cursor;
            let executing = if_stack.iter().all(|b| b.executing);
            let byte = raw[cursor];
            cursor += 1;

            if (0x01..=0x4b).contains(&byte) {
                charge_cu(&mut cu_used, DIRECT_PUSH_CU, ctx.cu_limit)?;
                let len = usize::from(byte);
                let data = read_slice(raw, &mut cursor, len)?;
                if executing {
                    push_checked(&mut stack, &alt_stack, data.to_vec())?;
                }
                if let Some(steps) = trace.as_deref_mut() {
                    steps.push(DebugStep {
                        offset,
                        instruction: format!("PUSH({len})"),
                        executing,
                        cu_after: cu_used,
                        stack_hex: stack.iter().map(hex::encode).collect(),
                        alt_stack_hex: alt_stack.iter().map(hex::encode).collect(),
                    });
                }
                continue;
            }

            let opcode = Opcode::from_u8(byte).ok_or(ScriptError::InvalidOpcode(byte))?;
            let step_cost = if executing { opcode.base_cost() } else { 1 };
            charge_cu(&mut cu_used, step_cost, ctx.cu_limit)?;

            let mut handled_control = true;
            match opcode {
                Opcode::OpPushData1 | Opcode::OpPushData2 | Opcode::OpPushData4 => {
                    let len = match opcode {
                        Opcode::OpPushData1 => {
                            usize::from(*read_slice(raw, &mut cursor, 1)?.first().expect("len 1"))
                        }
                        Opcode::OpPushData2 => {
                            let bytes = read_slice(raw, &mut cursor, 2)?;
                            usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
                        }
                        Opcode::OpPushData4 => {
                            let bytes = read_slice(raw, &mut cursor, 4)?;
                            usize::try_from(u32::from_le_bytes([
                                bytes[0], bytes[1], bytes[2], bytes[3],
                            ]))
                            .map_err(|_| ScriptError::StackItemTooLarge)?
                        }
                        _ => unreachable!(),
                    };
                    if len > MAX_STACK_ITEM_BYTES {
                        return Err(ScriptError::StackItemTooLarge);
                    }
                    let data = read_slice(raw, &mut cursor, len)?;
                    if executing {
                        push_checked(&mut stack, &alt_stack, data.to_vec())?;
                    }
                }
                Opcode::OpIf | Opcode::OpNotIf => {
                    let take_branch = if executing {
                        let cond = pop_item(&mut stack)?;
                        let truthy = Self::stack_item_to_bool(&cond);
                        if opcode == Opcode::OpIf {
                            truthy
                        } else {
                            !truthy
                        }
                    } else {
                        false
                    };
                    if_stack.push(BranchState {
                        executing: take_branch,
                        seen_else: false,
                    });
                }
                Opcode::OpElse => {
                    let outer_executing = if_stack
                        .iter()
                        .take(if_stack.len().saturating_sub(1))
                        .all(|b| b.executing);
                    let top = if_stack
                        .last_mut()
                        .ok_or(ScriptError::UnbalancedControlFlow)?;
                    if top.seen_else {
                        return Err(ScriptError::UnbalancedControlFlow);
                    }
                    top.seen_else = true;
                    top.executing = outer_executing && !top.executing;
                }
                Opcode::OpEndIf => {
                    if if_stack.pop().is_none() {
                        return Err(ScriptError::UnbalancedControlFlow);
                    }
                }
                _ => handled_control = false,
            }

            if !handled_control && executing {
                Self::exec_active_opcode(opcode, &mut stack, &mut alt_stack, &mut cu_used, ctx)?;
            }

            if let Some(steps) = trace.as_deref_mut() {
                steps.push(DebugStep {
                    offset,
                    instruction: format!("{opcode:?}"),
                    executing,
                    cu_after: cu_used,
                    stack_hex: stack.iter().map(hex::encode).collect(),
                    alt_stack_hex: alt_stack.iter().map(hex::encode).collect(),
                });
            }
        }

        if !if_stack.is_empty() {
            return Err(ScriptError::UnbalancedControlFlow);
        }
        if stack.len() != 1 {
            return Err(ScriptError::CleanStackRequired);
        }
        if !Self::stack_item_to_bool(&stack[0]) {
            return Err(ScriptError::VerifyFailed);
        }

        Ok(VmExecution { cu_used })
    }

    #[allow(clippy::too_many_lines)]
    fn exec_active_opcode(
        opcode: Opcode,
        stack: &mut Vec<Vec<u8>>,
        alt_stack: &mut Vec<Vec<u8>>,
        cu_used: &mut u64,
        ctx: &EvalContext<'_>,
    ) -> Result<(), ScriptError> {
        match opcode {
            Opcode::Op0 => push_checked(stack, alt_stack, Vec::new())?,
            Opcode::Op1Negate => push_checked(stack, alt_stack, vec![0x81])?,
            Opcode::Op1
            | Opcode::Op2
            | Opcode::Op3
            | Opcode::Op4
            | Opcode::Op5
            | Opcode::Op6
            | Opcode::Op7
            | Opcode::Op8
            | Opcode::Op9
            | Opcode::Op10
            | Opcode::Op11
            | Opcode::Op12
            | Opcode::Op13
            | Opcode::Op14
            | Opcode::Op15
            | Opcode::Op16 => {
                let n = (opcode as u8) - (Opcode::Op1 as u8) + 1;
                push_checked(stack, alt_stack, vec![n])?;
            }
            Opcode::OpNop => {}
            Opcode::OpVerify => {
                let top = pop_item(stack)?;
                if !Self::stack_item_to_bool(&top) {
                    return Err(ScriptError::VerifyFailed);
                }
            }
            Opcode::OpReturn => return Err(ScriptError::OpReturn),
            Opcode::OpToAltStack => {
                let item = pop_item(stack)?;
                alt_stack.push(item);
            }
            Opcode::OpFromAltStack => {
                let item = alt_stack.pop().ok_or(ScriptError::StackUnderflow)?;
                stack.push(item);
            }
            Opcode::Op2Dup => {
                if stack.len() < 2 {
                    return Err(ScriptError::StackUnderflow);
                }
                let a = stack[stack.len() - 2].clone();
                let b = stack[stack.len() - 1].clone();
                push_checked(stack, alt_stack, a)?;
                push_checked(stack, alt_stack, b)?;
            }
            Opcode::OpDrop => {
                pop_item(stack)?;
            }
            Opcode::OpDup => {
                let top = stack.last().ok_or(ScriptError::StackUnderflow)?.clone();
                push_checked(stack, alt_stack, top)?;
            }
            Opcode::OpOver => {
                if stack.len() < 2 {
                    return Err(ScriptError::StackUnderflow);
                }
                let item = stack[stack.len() - 2].clone();
                push_checked(stack, alt_stack, item)?;
            }
            Opcode::OpRot => {
                if stack.len() < 3 {
                    return Err(ScriptError::StackUnderflow);
                }
                let idx = stack.len() - 3;
                let item = stack.remove(idx);
                stack.push(item);
            }
            Opcode::OpSwap => {
                if stack.len() < 2 {
                    return Err(ScriptError::StackUnderflow);
                }
                let len = stack.len();
                stack.swap(len - 1, len - 2);
            }
            Opcode::OpSize => {
                let top_len = stack.last().ok_or(ScriptError::StackUnderflow)?.len();
                let len_i64 =
                    i64::try_from(top_len).map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(len_i64))?;
            }
            Opcode::OpEqual => {
                let b = pop_item(stack)?;
                let a = pop_item(stack)?;
                push_bool(stack, alt_stack, a == b)?;
            }
            Opcode::OpEqualVerify => {
                let b = pop_item(stack)?;
                let a = pop_item(stack)?;
                if a != b {
                    return Err(ScriptError::VerifyFailed);
                }
            }
            Opcode::OpNot => {
                let n = pop_num(stack)?;
                push_bool(stack, alt_stack, n == 0)?;
            }
            Opcode::OpAdd => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                let sum = a.checked_add(b).ok_or(ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(sum))?;
            }
            Opcode::OpSub => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                let diff = a.checked_sub(b).ok_or(ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(diff))?;
            }
            Opcode::OpBoolAnd => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a != 0 && b != 0)?;
            }
            Opcode::OpBoolOr => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a != 0 || b != 0)?;
            }
            Opcode::OpNumEqual => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a == b)?;
            }
            Opcode::OpNumEqualVerify => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                if a != b {
                    return Err(ScriptError::VerifyFailed);
                }
            }
            Opcode::OpLessThan => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a < b)?;
            }
            Opcode::OpGreaterThan => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a > b)?;
            }
            Opcode::OpLessThanOrEqual => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a <= b)?;
            }
            Opcode::OpGreaterThanOrEqual => {
                let b = pop_num(stack)?;
                let a = pop_num(stack)?;
                push_bool(stack, alt_stack, a >= b)?;
            }
            Opcode::OpBlake3 => {
                let item = pop_item(stack)?;
                let digest = blake3::hash(&item);
                push_checked(stack, alt_stack, digest.as_bytes().to_vec())?;
            }
            Opcode::OpSha256 => {
                let item = pop_item(stack)?;
                push_checked(stack, alt_stack, sha256(&item).to_vec())?;
            }
            Opcode::OpHash160 => {
                let item = pop_item(stack)?;
                push_checked(stack, alt_stack, hash160(&item).to_vec())?;
            }
            Opcode::OpCheckSig | Opcode::OpCheckSigVerify => {
                let pk_bytes = pop_item(stack)?;
                let sig_bytes = pop_item(stack)?;
                let ok = verify_sig_item(&pk_bytes, &sig_bytes, ctx)?;
                if opcode == Opcode::OpCheckSigVerify {
                    if !ok {
                        return Err(ScriptError::InvalidSignature);
                    }
                } else {
                    push_bool(stack, alt_stack, ok)?;
                }
            }
            Opcode::OpCheckMultiSig | Opcode::OpCheckMultiSigVerify => {
                let ok = exec_multisig(stack, cu_used, ctx)?;
                if opcode == Opcode::OpCheckMultiSigVerify {
                    if !ok {
                        return Err(ScriptError::InvalidSignature);
                    }
                } else {
                    push_bool(stack, alt_stack, ok)?;
                }
            }
            Opcode::OpCheckLockTimeVerify => {
                let top = stack.last().ok_or(ScriptError::StackUnderflow)?;
                let required = decode_script_num(top)?;
                if required < 0 {
                    return Err(ScriptError::LockTimeNotSatisfied);
                }
                let tx_lock = i64::from(ctx.tx.lock_time);
                if (required < LOCKTIME_THRESHOLD) != (tx_lock < LOCKTIME_THRESHOLD) {
                    return Err(ScriptError::LockTimeNotSatisfied);
                }
                if required > tx_lock {
                    return Err(ScriptError::LockTimeNotSatisfied);
                }
                let inp = ctx
                    .tx
                    .inputs
                    .get(ctx.input_index)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                if inp.sequence == u32::MAX {
                    return Err(ScriptError::LockTimeNotSatisfied);
                }
            }
            Opcode::OpCheckSequenceVerify => {
                let top = stack.last().ok_or(ScriptError::StackUnderflow)?;
                let required = decode_script_num(top)?;
                if required < 0 {
                    return Err(ScriptError::SequenceNotSatisfied);
                }
                let inp = ctx
                    .tx
                    .inputs
                    .get(ctx.input_index)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                if (inp.sequence & (1 << 31)) != 0 {
                    return Err(ScriptError::SequenceNotSatisfied);
                }
                let seq_val = i64::from(inp.sequence & 0x0000_FFFF);
                if required > seq_val {
                    return Err(ScriptError::SequenceNotSatisfied);
                }
            }
            Opcode::OpInputIndex => {
                let idx =
                    i64::try_from(ctx.input_index).map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(idx))?;
            }
            Opcode::OpInputCount => {
                let count = i64::try_from(ctx.tx.inputs.len())
                    .map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(count))?;
            }
            Opcode::OpTxVersion => {
                push_checked(
                    stack,
                    alt_stack,
                    encode_script_num(i64::from(ctx.tx.version)),
                )?;
            }
            Opcode::OpTxLockTime => {
                push_checked(
                    stack,
                    alt_stack,
                    encode_script_num(i64::from(ctx.tx.lock_time)),
                )?;
            }
            Opcode::OpInputValue => {
                let idx = pop_index(stack)?;
                let out = ctx
                    .spent_outputs
                    .get(idx)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                let val = i64::try_from(out.value.as_nexa())
                    .map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(val))?;
            }
            Opcode::OpOutputValue => {
                let idx = pop_index(stack)?;
                let out = ctx
                    .tx
                    .outputs
                    .get(idx)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                let val = i64::try_from(out.value.as_nexa())
                    .map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(val))?;
            }
            Opcode::OpOutputScriptHash => {
                let idx = pop_index(stack)?;
                let out = ctx
                    .tx
                    .outputs
                    .get(idx)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                push_checked(stack, alt_stack, out.script_commitment.as_bytes().to_vec())?;
            }
            Opcode::OpActiveBytecode => {
                push_checked(
                    stack,
                    alt_stack,
                    ctx.active_bytecode_hash.as_bytes().to_vec(),
                )?;
            }
            Opcode::OpOutputCount => {
                let count = i64::try_from(ctx.tx.outputs.len())
                    .map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(count))?;
            }
            Opcode::OpInputScriptHash => {
                let idx = pop_index(stack)?;
                let out = ctx
                    .spent_outputs
                    .get(idx)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                push_checked(stack, alt_stack, out.script_commitment.as_bytes().to_vec())?;
            }
            Opcode::OpOutputAssetCount => {
                let idx = pop_index(stack)?;
                let out = ctx
                    .tx
                    .outputs
                    .get(idx)
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                let count =
                    i64::try_from(out.assets.len()).map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(count))?;
            }
            Opcode::OpOutputAssetId => {
                let asset_idx = pop_index(stack)?;
                let out_idx = pop_index(stack)?;
                let asset = ctx
                    .tx
                    .outputs
                    .get(out_idx)
                    .and_then(|o| o.assets.get(asset_idx))
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                push_checked(stack, alt_stack, asset.asset_id.0.as_bytes().to_vec())?;
            }
            Opcode::OpOutputAssetAmount => {
                let asset_idx = pop_index(stack)?;
                let out_idx = pop_index(stack)?;
                let asset = ctx
                    .tx
                    .outputs
                    .get(out_idx)
                    .and_then(|o| o.assets.get(asset_idx))
                    .ok_or(ScriptError::IntrospectionIndexOutOfBounds)?;
                let val =
                    i64::try_from(asset.amount).map_err(|_| ScriptError::ArithmeticOverflow)?;
                push_checked(stack, alt_stack, encode_script_num(val))?;
            }
            Opcode::OpPushData1
            | Opcode::OpPushData2
            | Opcode::OpPushData4
            | Opcode::OpIf
            | Opcode::OpNotIf
            | Opcode::OpElse
            | Opcode::OpEndIf => unreachable!("handled in outer interpreter loop"),
        }
        Ok(())
    }
}

fn charge_cu(cu_used: &mut u64, amount: u64, limit: u64) -> Result<(), ScriptError> {
    let next = cu_used
        .checked_add(amount)
        .ok_or(ScriptError::ComputeLimitExceeded)?;
    if next > limit {
        return Err(ScriptError::ComputeLimitExceeded);
    }
    *cu_used = next;
    Ok(())
}

fn read_slice<'a>(raw: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], ScriptError> {
    let end = cursor
        .checked_add(len)
        .ok_or(ScriptError::PushDataOutOfBounds)?;
    if end > raw.len() {
        return Err(ScriptError::PushDataOutOfBounds);
    }
    let slice = &raw[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn push_checked(
    stack: &mut Vec<Vec<u8>>,
    alt_stack: &[Vec<u8>],
    item: Vec<u8>,
) -> Result<(), ScriptError> {
    if item.len() > MAX_STACK_ITEM_BYTES {
        return Err(ScriptError::StackItemTooLarge);
    }
    if stack.len() + alt_stack.len() >= MAX_STACK_DEPTH {
        return Err(ScriptError::StackOverflow);
    }
    stack.push(item);
    Ok(())
}

fn push_bool(
    stack: &mut Vec<Vec<u8>>,
    alt_stack: &[Vec<u8>],
    val: bool,
) -> Result<(), ScriptError> {
    push_checked(stack, alt_stack, if val { vec![1] } else { Vec::new() })
}

fn pop_item(stack: &mut Vec<Vec<u8>>) -> Result<Vec<u8>, ScriptError> {
    stack.pop().ok_or(ScriptError::StackUnderflow)
}

fn pop_num(stack: &mut Vec<Vec<u8>>) -> Result<i64, ScriptError> {
    let item = pop_item(stack)?;
    decode_script_num(&item)
}

fn pop_index(stack: &mut Vec<Vec<u8>>) -> Result<usize, ScriptError> {
    let n = pop_num(stack)?;
    usize::try_from(n).map_err(|_| ScriptError::IntrospectionIndexOutOfBounds)
}

pub(crate) fn verify_sig_item(
    pk_bytes: &[u8],
    sig_with_flag: &[u8],
    ctx: &EvalContext<'_>,
) -> Result<bool, ScriptError> {
    if sig_with_flag.is_empty() {
        return Ok(false);
    }
    if sig_with_flag.len() != 65 || pk_bytes.len() != 32 {
        return Err(ScriptError::InvalidSignature);
    }
    let sighash_type = SighashType::from_byte(sig_with_flag[64])?;
    let digest = compute_sighash(
        ctx.tx,
        ctx.input_index,
        ctx.spent_outputs,
        ctx.active_bytecode_hash,
        sighash_type,
    )?;

    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(pk_bytes);
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_with_flag[..64]);

    Ok(Ed25519Scheme::verify(&PublicKeyBytes(pk_arr), &digest, &SignatureBytes(sig_arr)).is_ok())
}

fn exec_multisig(
    stack: &mut Vec<Vec<u8>>,
    cu_used: &mut u64,
    ctx: &EvalContext<'_>,
) -> Result<bool, ScriptError> {
    let n_i64 = pop_num(stack)?;
    let n = usize::try_from(n_i64).map_err(|_| ScriptError::InvalidMultiSig)?;
    if n > MAX_MULTISIG_KEYS {
        return Err(ScriptError::InvalidMultiSig);
    }

    if n > 1 {
        let extra_cu = u64::try_from(n - 1).expect("n <= 20") * 500;
        charge_cu(cu_used, extra_cu, ctx.cu_limit)?;
    }

    let mut pubkeys = Vec::with_capacity(n);
    for _ in 0..n {
        pubkeys.push(pop_item(stack)?);
    }
    pubkeys.reverse();

    let m_i64 = pop_num(stack)?;
    let m = usize::try_from(m_i64).map_err(|_| ScriptError::InvalidMultiSig)?;
    if m > n {
        return Err(ScriptError::InvalidMultiSig);
    }

    let mut sigs = Vec::with_capacity(m);
    for _ in 0..m {
        sigs.push(pop_item(stack)?);
    }
    sigs.reverse();

    let mut pk_idx = 0usize;
    for sig in &sigs {
        let mut matched = false;
        while pk_idx < pubkeys.len() {
            let ok = verify_sig_item(&pubkeys[pk_idx], sig, ctx)?;
            pk_idx += 1;
            if ok {
                matched = true;
                break;
            }
        }
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}
