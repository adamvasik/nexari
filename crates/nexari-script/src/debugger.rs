//! Step-by-step `NexScript` debugger, disassembler, and static analyzer.

use crate::opcode::{DIRECT_PUSH_CU, Opcode};
use crate::vm::{EvalContext, Interpreter, MAX_INPUT_CU, Script, ScriptError, VmExecution};
use serde::{Deserialize, Serialize};

/// Single recorded VM step captured by [`debug_script`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugStep {
    /// Bytecode byte offset where this instruction began.
    pub offset: usize,
    /// Disassembled instruction mnemonic / push summary.
    pub instruction: String,
    /// Whether this instruction was inside an active execution branch.
    pub executing: bool,
    /// Cumulative Compute Units consumed after this step.
    pub cu_after: u64,
    /// Main stack snapshot (bottom to top, hex-encoded).
    pub stack_hex: Vec<String>,
    /// Alt stack snapshot (bottom to top, hex-encoded).
    pub alt_stack_hex: Vec<String>,
}

/// Complete trace returned by [`debug_script`], including partial steps on failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugTrace {
    /// Final execution result (`Ok(cu_used)` or formatted `Err(ScriptError)`).
    pub outcome: Result<VmExecution, String>,
    /// Ordered trace of executed instructions up to completion or first error.
    pub steps: Vec<DebugStep>,
}

/// Static analysis summary and safety diagnostics for a compiled [`Script`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct StaticAnalysisReport {
    /// Serialized bytecode length in bytes.
    pub bytecode_bytes: usize,
    /// Total parsed instructions (pushes + opcodes).
    pub instruction_count: usize,
    /// Conservative upper-bound Compute Units across all linear instructions.
    pub worst_case_cu: u64,
    /// Exceeds [`MAX_INPUT_CU`] linearly (may still succeed if branches exclude paths).
    pub exceeds_single_input_cu_linearly: bool,
    /// Contains signature verification (`OP_CHECKSIG*` or `OP_CHECKMULTISIG*`).
    pub checks_signatures: bool,
    /// Uses absolute or relative timelocks (`OP_CLTV` / `OP_CSV`).
    pub uses_timelocks: bool,
    /// Uses transaction introspection opcodes (`0xBC..=0xC8`).
    pub uses_introspection: bool,
    /// Contains provably unspendable `OP_RETURN`.
    pub contains_op_return: bool,
    /// Informational or safety warnings.
    pub warnings: Vec<String>,
}

/// Disassembles raw [`Script`] bytecode into human-readable instructions.
pub fn disassemble_script(script: &Script) -> Result<Vec<String>, ScriptError> {
    let parsed = parse_instructions(script.as_bytes())?;
    Ok(parsed
        .into_iter()
        .map(|(offset, text, _)| format!("{offset:04x}: {text}"))
        .collect())
}

/// Performs static analysis over `script` without executing it.
pub fn analyze_script(script: &Script) -> Result<StaticAnalysisReport, ScriptError> {
    let raw = script.as_bytes();
    let parsed = parse_instructions(raw)?;

    let mut worst_case_cu = 0u64;
    let mut checks_signatures = false;
    let mut uses_timelocks = false;
    let mut uses_introspection = false;
    let mut contains_op_return = false;
    let mut if_depth = 0usize;

    for (_, text, op_info) in &parsed {
        match op_info {
            ParsedOp::DirectPush => worst_case_cu = worst_case_cu.saturating_add(DIRECT_PUSH_CU),
            ParsedOp::Opcode(op) => {
                worst_case_cu = worst_case_cu.saturating_add(op.base_cost());
                match op {
                    Opcode::OpCheckSig
                    | Opcode::OpCheckSigVerify
                    | Opcode::OpCheckMultiSig
                    | Opcode::OpCheckMultiSigVerify => checks_signatures = true,
                    Opcode::OpCheckLockTimeVerify | Opcode::OpCheckSequenceVerify => {
                        uses_timelocks = true;
                    }
                    Opcode::OpInputIndex
                    | Opcode::OpInputCount
                    | Opcode::OpTxVersion
                    | Opcode::OpTxLockTime
                    | Opcode::OpInputValue
                    | Opcode::OpOutputValue
                    | Opcode::OpOutputScriptHash
                    | Opcode::OpActiveBytecode
                    | Opcode::OpOutputCount
                    | Opcode::OpInputScriptHash
                    | Opcode::OpOutputAssetCount
                    | Opcode::OpOutputAssetId
                    | Opcode::OpOutputAssetAmount => uses_introspection = true,
                    Opcode::OpReturn => contains_op_return = true,
                    Opcode::OpIf | Opcode::OpNotIf => if_depth += 1,
                    Opcode::OpEndIf => {
                        if if_depth == 0 {
                            return Err(ScriptError::UnbalancedControlFlow);
                        }
                        if_depth -= 1;
                    }
                    _ => {}
                }
            }
        }
        let _ = text;
    }

    if if_depth != 0 {
        return Err(ScriptError::UnbalancedControlFlow);
    }

    let mut warnings = Vec::new();
    if raw.is_empty() {
        warnings.push("empty script always fails CleanStackRequired".to_owned());
    }
    if !checks_signatures {
        warnings.push("script performs no signature check (anyone with valid witness preconditions can spend)".to_owned());
    }
    if worst_case_cu > MAX_INPUT_CU {
        warnings.push(format!(
            "linear worst-case CU ({worst_case_cu}) exceeds MAX_INPUT_CU ({MAX_INPUT_CU})"
        ));
    }

    Ok(StaticAnalysisReport {
        bytecode_bytes: raw.len(),
        instruction_count: parsed.len(),
        worst_case_cu,
        exceeds_single_input_cu_linearly: worst_case_cu > MAX_INPUT_CU,
        checks_signatures,
        uses_timelocks,
        uses_introspection,
        contains_op_return,
        warnings,
    })
}

/// Executes `script` under `Interpreter`, recording every VM step for debugging.
#[must_use]
pub fn debug_script(
    script: &Script,
    initial_stack: Vec<Vec<u8>>,
    ctx: &EvalContext<'_>,
) -> DebugTrace {
    let mut steps = Vec::new();
    let res = Interpreter::eval_traced(script, initial_stack, ctx, &mut steps);
    DebugTrace {
        outcome: res.map_err(|e| e.to_string()),
        steps,
    }
}

enum ParsedOp {
    DirectPush,
    Opcode(Opcode),
}

fn parse_instructions(raw: &[u8]) -> Result<Vec<(usize, String, ParsedOp)>, ScriptError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let offset = cursor;
        let byte = raw[cursor];
        cursor += 1;

        if (0x01..=0x4b).contains(&byte) {
            let len = usize::from(byte);
            if cursor + len > raw.len() {
                return Err(ScriptError::PushDataOutOfBounds);
            }
            let slice = &raw[cursor..cursor + len];
            cursor += len;
            out.push((
                offset,
                format!("PUSH({len}: {})", hex::encode(slice)),
                ParsedOp::DirectPush,
            ));
            continue;
        }

        let opcode = Opcode::from_u8(byte).ok_or(ScriptError::InvalidOpcode(byte))?;
        let text = match opcode {
            Opcode::OpPushData1 => {
                if cursor >= raw.len() {
                    return Err(ScriptError::PushDataOutOfBounds);
                }
                let len = usize::from(raw[cursor]);
                cursor += 1;
                if cursor + len > raw.len() {
                    return Err(ScriptError::PushDataOutOfBounds);
                }
                let slice = &raw[cursor..cursor + len];
                cursor += len;
                format!("PUSHDATA1({len}: {})", hex::encode(slice))
            }
            Opcode::OpPushData2 => {
                if cursor + 2 > raw.len() {
                    return Err(ScriptError::PushDataOutOfBounds);
                }
                let len = usize::from(u16::from_le_bytes([raw[cursor], raw[cursor + 1]]));
                cursor += 2;
                if cursor + len > raw.len() {
                    return Err(ScriptError::PushDataOutOfBounds);
                }
                let slice = &raw[cursor..cursor + len];
                cursor += len;
                format!("PUSHDATA2({len}: {})", hex::encode(slice))
            }
            Opcode::OpPushData4 => {
                if cursor + 4 > raw.len() {
                    return Err(ScriptError::PushDataOutOfBounds);
                }
                let len = usize::try_from(u32::from_le_bytes([
                    raw[cursor],
                    raw[cursor + 1],
                    raw[cursor + 2],
                    raw[cursor + 3],
                ]))
                .map_err(|_| ScriptError::StackItemTooLarge)?;
                cursor += 4;
                if cursor + len > raw.len() {
                    return Err(ScriptError::PushDataOutOfBounds);
                }
                let slice = &raw[cursor..cursor + len];
                cursor += len;
                format!("PUSHDATA4({len}: {})", hex::encode(slice))
            }
            other => format!("{other:?}"),
        };
        out.push((offset, text, ParsedOp::Opcode(opcode)));
    }
    Ok(out)
}
