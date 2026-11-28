#![forbid(unsafe_code)]
//! `NexScript` metered `eUTXO` predicate VM, `SigHash`, Taproot/MAST verification, and covenants (NIP-004).

pub mod builder;
pub mod debugger;
pub mod nexlang;
pub mod opcode;
pub mod sighash;
pub mod spend;
pub mod templates;
pub mod vm;

pub use builder::{ScriptBuilder, decode_script_num, encode_script_num};
pub use debugger::{
    DebugStep, DebugTrace, StaticAnalysisReport, analyze_script, debug_script, disassemble_script,
};
pub use nexlang::{
    CompiledBranch, CompiledContract, NexLangError, NexLangType, NexLangValue, compile_contract,
};
pub use opcode::Opcode;
pub use sighash::{SighashType, compute_sighash};
pub use spend::{WITNESS_TAG_KEY_PATH, WITNESS_TAG_SCRIPT_PATH, verify_input_spend};
pub use templates::{
    build_script_path_witness, htlc_script, multisig_script, p2pkh_script,
    p2tr_key_path_commitment, plot_pool_nft_script, sign_p2tr_key_path, sign_script_input,
    vault_script,
};
pub use vm::{
    EvalContext, Interpreter, MAX_BLOCK_CU, MAX_INPUT_CU, MAX_STACK_DEPTH, MAX_STACK_ITEM_BYTES,
    MAX_TX_CU, Script, ScriptError, VmExecution,
};
