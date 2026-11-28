//! `NexLang` typed covenant DSL compiler lowering to `NexScript` bytecode and `TapTree` commitments.

use crate::builder::ScriptBuilder;
use crate::debugger::{StaticAnalysisReport, analyze_script, disassemble_script};
use crate::opcode::Opcode;
use crate::vm::Script;
use nexari_crypto::{PublicKeyBytes, TapLeaf, TapTree, compute_output_commitment};
use nexari_primitives::Hash256;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// Errors produced during lexing, parsing, type-checking, or compiling `NexLang` contracts.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NexLangError {
    /// Lexical scanning error.
    #[error("lex error at offset {pos}: {msg}")]
    Lex {
        /// Byte offset in source text.
        pos: usize,
        /// Diagnostic description.
        msg: String,
    },
    /// Syntax error during parsing.
    #[error("parse error: {0}")]
    Parse(String),
    /// Static type, constructor-parameter, or semantic check error.
    #[error("compile error: {0}")]
    Compile(String),
}

/// Supported parameter types in `NexLang` contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NexLangType {
    /// 32-byte `Ed25519` public key.
    PubKey,
    /// 32-byte digest or hash commitment.
    Bytes32,
    /// 20-byte `HASH160` public key hash.
    Bytes20,
    /// Signed 64-bit script integer.
    Int,
    /// 65-byte `Ed25519` signature + `SighashType`.
    Sig,
    /// Arbitrary byte slice (`<= 520` bytes).
    Bytes,
}

impl NexLangType {
    fn from_kw(kw: &str) -> Option<Self> {
        match kw {
            "pubkey" => Some(Self::PubKey),
            "bytes32" => Some(Self::Bytes32),
            "bytes20" => Some(Self::Bytes20),
            "int" => Some(Self::Int),
            "sig" => Some(Self::Sig),
            "bytes" => Some(Self::Bytes),
            _ => None,
        }
    }

    fn is_bytes_like(self) -> bool {
        !matches!(self, Self::Int)
    }
}

/// Concrete constructor constant value bound at `NexLang` compile time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NexLangValue {
    /// Signed integer constant.
    Int(i64),
    /// Raw byte array constant.
    Bytes(Vec<u8>),
    /// Boolean constant.
    Bool(bool),
}

impl NexLangValue {
    /// Parses a CLI `--arg` value literal matching `ty` (decimal integers or hex strings).
    pub fn parse_for_type(ty: NexLangType, raw: &str) -> Result<Self, NexLangError> {
        let trimmed = raw.trim();
        match ty {
            NexLangType::Int => {
                let v = trimmed.parse::<i64>().map_err(|e| {
                    NexLangError::Compile(format!("invalid int literal '{trimmed}': {e}"))
                })?;
                Ok(Self::Int(v))
            }
            NexLangType::PubKey
            | NexLangType::Bytes32
            | NexLangType::Bytes20
            | NexLangType::Sig
            | NexLangType::Bytes => {
                let hex_str = trimmed.strip_prefix("0x").unwrap_or(trimmed);
                let bytes = hex::decode(hex_str).map_err(|e| {
                    NexLangError::Compile(format!("invalid hex literal '{trimmed}': {e}"))
                })?;
                validate_bytes_len(ty, bytes.len())?;
                Ok(Self::Bytes(bytes))
            }
        }
    }
}

fn validate_bytes_len(ty: NexLangType, len: usize) -> Result<(), NexLangError> {
    match ty {
        NexLangType::PubKey | NexLangType::Bytes32 if len != 32 => Err(NexLangError::Compile(
            format!("expected 32 bytes for {ty:?}, got {len}"),
        )),
        NexLangType::Bytes20 if len != 20 => Err(NexLangError::Compile(format!(
            "expected 20 bytes for Bytes20, got {len}"
        ))),
        NexLangType::Sig if len != 65 => Err(NexLangError::Compile(format!(
            "expected 65 bytes for Sig, got {len}"
        ))),
        _ => Ok(()),
    }
}

/// Compiled `MAST` spend branch produced by [`compile_contract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledBranch {
    /// Branch name from `spend <name>(...)`.
    pub name: String,
    /// Ordered witness parameter names & types expected on `initial_stack`.
    pub witness_params: Vec<(String, NexLangType)>,
    /// Compiled `NexScript` bytecode.
    pub script: Script,
    /// Hex-encoded compiled bytecode.
    pub script_hex: String,
    /// Human-readable disassembly lines.
    pub disassembly: Vec<String>,
    /// Static analysis summary.
    pub analysis: StaticAnalysisReport,
    /// Corresponding `TapLeaf` hash.
    pub leaf_hash: Hash256,
}

/// Full compiled `NexLang` contract artifact containing MAST tree & commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledContract {
    /// Declared contract name.
    pub name: String,
    /// Compiled `spend` branches.
    pub branches: Vec<CompiledBranch>,
    /// `MAST` Merkle root over all compiled leaves.
    pub tap_root: Hash256,
    /// Taproot output `script_commitment` (using zero internal pubkey unless tweaked via key-path).
    pub script_commitment: Hash256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Int(i64),
    HexBytes(Vec<u8>),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Plus,
    Minus,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Bang,
}

fn tokenize(src: &str) -> Result<Vec<Token>, NexLangError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if let Some(tok) = try_two_char_op(bytes, &mut i) {
            tokens.push(tok);
            continue;
        }

        if let Some(tok) = try_single_char_tok(ch) {
            tokens.push(tok);
            i += 1;
            continue;
        }

        if ch == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            i += 2;
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let hex_slice = &src[start..i];
            let decoded = hex::decode(hex_slice).map_err(|e| NexLangError::Lex {
                pos: start,
                msg: format!("invalid hex literal: {e}"),
            })?;
            tokens.push(Token::HexBytes(decoded));
            continue;
        }

        if ch.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
            let cleaned: String = src[start..i].chars().filter(|&c| c != '_').collect();
            let val = cleaned.parse::<i64>().map_err(|e| NexLangError::Lex {
                pos: start,
                msg: format!("invalid integer '{cleaned}': {e}"),
            })?;
            tokens.push(Token::Int(val));
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token::Ident(src[start..i].to_owned()));
            continue;
        }

        return Err(NexLangError::Lex {
            pos: i,
            msg: format!("unexpected character '{}'", ch as char),
        });
    }

    Ok(tokens)
}

fn try_two_char_op(bytes: &[u8], i: &mut usize) -> Option<Token> {
    if *i + 1 >= bytes.len() {
        return None;
    }
    let tok = match (bytes[*i], bytes[*i + 1]) {
        (b'=', b'=') => Token::EqEq,
        (b'!', b'=') => Token::NotEq,
        (b'<', b'=') => Token::Le,
        (b'>', b'=') => Token::Ge,
        (b'&', b'&') => Token::AndAnd,
        (b'|', b'|') => Token::OrOr,
        _ => return None,
    };
    *i += 2;
    Some(tok)
}

fn try_single_char_tok(ch: u8) -> Option<Token> {
    match ch {
        b'(' => Some(Token::LParen),
        b')' => Some(Token::RParen),
        b'{' => Some(Token::LBrace),
        b'}' => Some(Token::RBrace),
        b',' => Some(Token::Comma),
        b';' => Some(Token::Semi),
        b'+' => Some(Token::Plus),
        b'-' => Some(Token::Minus),
        b'<' => Some(Token::Lt),
        b'>' => Some(Token::Gt),
        b'!' => Some(Token::Bang),
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Ident(String),
    IntLit(i64),
    BytesLit(Vec<u8>),
    UnaryNeg(Box<Expr>),
    Not(Box<Expr>),
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Debug, Clone)]
struct SpendDecl {
    name: String,
    params: Vec<(String, NexLangType)>,
    requires: Vec<Expr>,
}

#[derive(Debug, Clone)]
struct ContractAst {
    name: String,
    params: Vec<(String, NexLangType)>,
    spends: Vec<SpendDecl>,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Result<Token, NexLangError> {
        let tok = self
            .tokens
            .get(self.pos)
            .cloned()
            .ok_or_else(|| NexLangError::Parse("unexpected end of file".to_owned()))?;
        self.pos += 1;
        Ok(tok)
    }

    fn expect(&mut self, expected: &Token) -> Result<(), NexLangError> {
        let tok = self.next()?;
        if &tok != expected {
            return Err(NexLangError::Parse(format!(
                "expected {expected:?}, got {tok:?}"
            )));
        }
        Ok(())
    }

    fn expect_ident(&mut self) -> Result<String, NexLangError> {
        match self.next()? {
            Token::Ident(s) => Ok(s),
            other => Err(NexLangError::Parse(format!(
                "expected identifier, got {other:?}"
            ))),
        }
    }

    fn parse_params(&mut self) -> Result<Vec<(String, NexLangType)>, NexLangError> {
        self.expect(&Token::LParen)?;
        let mut params = Vec::new();
        while self.peek() != Some(&Token::RParen) {
            let ty_kw = self.expect_ident()?;
            let ty = NexLangType::from_kw(&ty_kw)
                .ok_or_else(|| NexLangError::Parse(format!("unknown type '{ty_kw}'")))?;
            let name = self.expect_ident()?;
            params.push((name, ty));
            if self.peek() == Some(&Token::Comma) {
                self.next()?;
            } else {
                break;
            }
        }
        self.expect(&Token::RParen)?;
        Ok(params)
    }

    fn parse_contract(&mut self) -> Result<ContractAst, NexLangError> {
        let kw = self.expect_ident()?;
        if kw != "contract" {
            return Err(NexLangError::Parse(format!(
                "expected 'contract', found '{kw}'"
            )));
        }
        let name = self.expect_ident()?;
        let params = self.parse_params()?;
        self.expect(&Token::LBrace)?;

        let mut spends = Vec::new();
        while self.peek() != Some(&Token::RBrace) {
            let spend_kw = self.expect_ident()?;
            if spend_kw != "spend" {
                return Err(NexLangError::Parse(format!(
                    "expected 'spend' inside contract, found '{spend_kw}'"
                )));
            }
            let branch_name = self.expect_ident()?;
            let branch_params = self.parse_params()?;
            self.expect(&Token::LBrace)?;

            let mut requires = Vec::new();
            while self.peek() != Some(&Token::RBrace) {
                let req_kw = self.expect_ident()?;
                if req_kw != "require" {
                    return Err(NexLangError::Parse(format!(
                        "expected 'require(...);', found '{req_kw}'"
                    )));
                }
                self.expect(&Token::LParen)?;
                let expr = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                self.expect(&Token::Semi)?;
                requires.push(expr);
            }
            self.expect(&Token::RBrace)?;
            spends.push(SpendDecl {
                name: branch_name,
                params: branch_params,
                requires,
            });
        }
        self.expect(&Token::RBrace)?;
        if spends.is_empty() {
            return Err(NexLangError::Compile(
                "contract must declare at least one `spend` branch".to_owned(),
            ));
        }
        Ok(ContractAst {
            name,
            params,
            spends,
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, NexLangError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, NexLangError> {
        let mut expr = self.parse_and()?;
        while self.peek() == Some(&Token::OrOr) {
            self.next()?;
            let rhs = self.parse_and()?;
            expr = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(expr),
                rhs: Box::new(rhs),
            };
        }
        Ok(expr)
    }

    fn parse_and(&mut self) -> Result<Expr, NexLangError> {
        let mut expr = self.parse_cmp()?;
        while self.peek() == Some(&Token::AndAnd) {
            self.next()?;
            let rhs = self.parse_cmp()?;
            expr = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(expr),
                rhs: Box::new(rhs),
            };
        }
        Ok(expr)
    }

    fn parse_cmp(&mut self) -> Result<Expr, NexLangError> {
        let mut expr = self.parse_add_sub()?;
        while let Some(op) = match self.peek() {
            Some(Token::EqEq) => Some(BinOp::Eq),
            Some(Token::NotEq) => Some(BinOp::Ne),
            Some(Token::Lt) => Some(BinOp::Lt),
            Some(Token::Le) => Some(BinOp::Le),
            Some(Token::Gt) => Some(BinOp::Gt),
            Some(Token::Ge) => Some(BinOp::Ge),
            _ => None,
        } {
            self.next()?;
            let rhs = self.parse_add_sub()?;
            expr = Expr::Binary {
                op,
                lhs: Box::new(expr),
                rhs: Box::new(rhs),
            };
        }
        Ok(expr)
    }

    fn parse_add_sub(&mut self) -> Result<Expr, NexLangError> {
        let mut expr = self.parse_unary()?;
        while let Some(op) = match self.peek() {
            Some(Token::Plus) => Some(BinOp::Add),
            Some(Token::Minus) => Some(BinOp::Sub),
            _ => None,
        } {
            self.next()?;
            let rhs = self.parse_unary()?;
            expr = Expr::Binary {
                op,
                lhs: Box::new(expr),
                rhs: Box::new(rhs),
            };
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> Result<Expr, NexLangError> {
        match self.peek() {
            Some(Token::Bang) => {
                self.next()?;
                Ok(Expr::Not(Box::new(self.parse_unary()?)))
            }
            Some(Token::Minus) => {
                self.next()?;
                Ok(Expr::UnaryNeg(Box::new(self.parse_unary()?)))
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, NexLangError> {
        match self.next()? {
            Token::Int(v) => Ok(Expr::IntLit(v)),
            Token::HexBytes(b) => Ok(Expr::BytesLit(b)),
            Token::Ident(name) => {
                if self.peek() == Some(&Token::LParen) {
                    self.next()?;
                    let mut args = Vec::new();
                    while self.peek() != Some(&Token::RParen) {
                        args.push(self.parse_expr()?);
                        if self.peek() == Some(&Token::Comma) {
                            self.next()?;
                        } else {
                            break;
                        }
                    }
                    self.expect(&Token::RParen)?;
                    Ok(Expr::Call { name, args })
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            Token::LParen => {
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            other => Err(NexLangError::Parse(format!(
                "unexpected token in expression: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValType {
    Int,
    Bool,
    Bytes,
}

impl From<NexLangType> for ValType {
    fn from(value: NexLangType) -> Self {
        if value.is_bytes_like() {
            Self::Bytes
        } else {
            Self::Int
        }
    }
}

struct CompileEnv<'a> {
    constants: &'a HashMap<String, (NexLangType, NexLangValue)>,
    witness_slots: HashMap<String, (usize, NexLangType)>,
    builder: ScriptBuilder,
}

impl CompileEnv<'_> {
    fn emit_load_witness_slot(&mut self, slot: usize) {
        for _ in 0..slot {
            self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpFromAltStack);
        }
        self.builder = std::mem::take(&mut self.builder)
            .push_op(Opcode::OpFromAltStack)
            .push_op(Opcode::OpDup)
            .push_op(Opcode::OpToAltStack);
        for _ in 0..slot {
            self.builder = std::mem::take(&mut self.builder)
                .push_op(Opcode::OpSwap)
                .push_op(Opcode::OpToAltStack);
        }
    }

    fn emit_push_int(&mut self, v: i64) {
        self.builder = std::mem::take(&mut self.builder).push_int(v);
    }

    fn emit_push_bytes(&mut self, bytes: &[u8]) -> Result<(), NexLangError> {
        self.builder = std::mem::take(&mut self.builder)
            .push_data(bytes)
            .map_err(|e| NexLangError::Compile(e.to_string()))?;
        Ok(())
    }

    fn emit_expr(&mut self, expr: &Expr) -> Result<ValType, NexLangError> {
        match expr {
            Expr::IntLit(v) => {
                self.emit_push_int(*v);
                Ok(ValType::Int)
            }
            Expr::BytesLit(b) => {
                self.emit_push_bytes(b)?;
                Ok(ValType::Bytes)
            }
            Expr::Ident(name) => {
                if let Some((ty, val)) = self.constants.get(name) {
                    match val {
                        NexLangValue::Int(v) => self.emit_push_int(*v),
                        NexLangValue::Bytes(b) => self.emit_push_bytes(b)?,
                        NexLangValue::Bool(b) => self.emit_push_int(i64::from(*b)),
                    }
                    Ok(ValType::from(*ty))
                } else if let Some(&(slot, ty)) = self.witness_slots.get(name) {
                    self.emit_load_witness_slot(slot);
                    Ok(ValType::from(ty))
                } else {
                    Err(NexLangError::Compile(format!(
                        "unknown identifier '{name}'"
                    )))
                }
            }
            Expr::UnaryNeg(inner) => {
                let inner_ty = self.emit_expr(inner)?;
                if inner_ty != ValType::Int {
                    return Err(NexLangError::Compile("unary '-' requires int".to_owned()));
                }
                self.emit_push_int(0);
                self.builder = std::mem::take(&mut self.builder)
                    .push_op(Opcode::OpSwap)
                    .push_op(Opcode::OpSub);
                Ok(ValType::Int)
            }
            Expr::Not(inner) => {
                let _ = self.emit_expr(inner)?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpNot);
                Ok(ValType::Bool)
            }
            Expr::Binary { op, lhs, rhs } => self.emit_binary(*op, lhs, rhs),
            Expr::Call { name, args } => self.emit_call(name, args),
        }
    }

    fn emit_binary(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr) -> Result<ValType, NexLangError> {
        let lt = self.emit_expr(lhs)?;
        let rt = self.emit_expr(rhs)?;
        match op {
            BinOp::Add => {
                require_int_pair(lt, rt, "+")?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpAdd);
                Ok(ValType::Int)
            }
            BinOp::Sub => {
                require_int_pair(lt, rt, "-")?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpSub);
                Ok(ValType::Int)
            }
            BinOp::Eq => {
                if lt == ValType::Int && rt == ValType::Int {
                    self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpNumEqual);
                } else {
                    self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpEqual);
                }
                Ok(ValType::Bool)
            }
            BinOp::Ne => {
                if lt == ValType::Int && rt == ValType::Int {
                    self.builder = std::mem::take(&mut self.builder)
                        .push_op(Opcode::OpNumEqual)
                        .push_op(Opcode::OpNot);
                } else {
                    self.builder = std::mem::take(&mut self.builder)
                        .push_op(Opcode::OpEqual)
                        .push_op(Opcode::OpNot);
                }
                Ok(ValType::Bool)
            }
            BinOp::Lt => {
                require_int_pair(lt, rt, "<")?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpLessThan);
                Ok(ValType::Bool)
            }
            BinOp::Le => {
                require_int_pair(lt, rt, "<=")?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpLessThanOrEqual);
                Ok(ValType::Bool)
            }
            BinOp::Gt => {
                require_int_pair(lt, rt, ">")?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpGreaterThan);
                Ok(ValType::Bool)
            }
            BinOp::Ge => {
                require_int_pair(lt, rt, ">=")?;
                self.builder =
                    std::mem::take(&mut self.builder).push_op(Opcode::OpGreaterThanOrEqual);
                Ok(ValType::Bool)
            }
            BinOp::And => {
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpBoolAnd);
                Ok(ValType::Bool)
            }
            BinOp::Or => {
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpBoolOr);
                Ok(ValType::Bool)
            }
        }
    }

    fn emit_call(&mut self, name: &str, args: &[Expr]) -> Result<ValType, NexLangError> {
        match (name, args.len()) {
            ("sha256" | "blake3" | "hash160", 1) => {
                let _ = self.emit_expr(&args[0])?;
                let op = match name {
                    "sha256" => Opcode::OpSha256,
                    "blake3" => Opcode::OpBlake3,
                    _ => Opcode::OpHash160,
                };
                self.builder = std::mem::take(&mut self.builder).push_op(op);
                Ok(ValType::Bytes)
            }
            ("checksig", 2) => {
                let _ = self.emit_expr(&args[0])?;
                let _ = self.emit_expr(&args[1])?;
                self.builder = std::mem::take(&mut self.builder).push_op(Opcode::OpCheckSig);
                Ok(ValType::Bool)
            }
            ("cltv" | "csv", 1) => {
                let ty = self.emit_expr(&args[0])?;
                if ty != ValType::Int {
                    return Err(NexLangError::Compile(format!("{name} expects int")));
                }
                let op = if name == "cltv" {
                    Opcode::OpCheckLockTimeVerify
                } else {
                    Opcode::OpCheckSequenceVerify
                };
                self.builder = std::mem::take(&mut self.builder)
                    .push_op(op)
                    .push_op(Opcode::OpDrop)
                    .push_op(Opcode::Op1);
                Ok(ValType::Bool)
            }
            _ => self.emit_introspection_call(name, args),
        }
    }

    fn emit_introspection_call(
        &mut self,
        name: &str,
        args: &[Expr],
    ) -> Result<ValType, NexLangError> {
        match (name, args.len()) {
            ("input_index", 0) => Ok(self.push_nullary_op(Opcode::OpInputIndex, ValType::Int)),
            ("input_count", 0) => Ok(self.push_nullary_op(Opcode::OpInputCount, ValType::Int)),
            ("output_count", 0) => Ok(self.push_nullary_op(Opcode::OpOutputCount, ValType::Int)),
            ("tx_version", 0) => Ok(self.push_nullary_op(Opcode::OpTxVersion, ValType::Int)),
            ("tx_locktime", 0) => Ok(self.push_nullary_op(Opcode::OpTxLockTime, ValType::Int)),
            ("active_bytecode", 0) => {
                Ok(self.push_nullary_op(Opcode::OpActiveBytecode, ValType::Bytes))
            }
            ("input_value", 1) => {
                self.emit_indexed_op(&args[0], Opcode::OpInputValue, "input_value")?;
                Ok(ValType::Int)
            }
            ("output_value", 1) => {
                self.emit_indexed_op(&args[0], Opcode::OpOutputValue, "output_value")?;
                Ok(ValType::Int)
            }
            ("input_script_hash", 1) => {
                self.emit_indexed_op(&args[0], Opcode::OpInputScriptHash, "input_script_hash")?;
                Ok(ValType::Bytes)
            }
            ("output_script_hash", 1) => {
                self.emit_indexed_op(&args[0], Opcode::OpOutputScriptHash, "output_script_hash")?;
                Ok(ValType::Bytes)
            }
            ("output_asset_count", 1) => {
                self.emit_indexed_op(&args[0], Opcode::OpOutputAssetCount, "output_asset_count")?;
                Ok(ValType::Int)
            }
            ("output_asset_id", 2) => {
                self.emit_two_index_op(
                    &args[0],
                    &args[1],
                    Opcode::OpOutputAssetId,
                    "output_asset_id",
                )?;
                Ok(ValType::Bytes)
            }
            ("output_asset_amount", 2) => {
                self.emit_two_index_op(
                    &args[0],
                    &args[1],
                    Opcode::OpOutputAssetAmount,
                    "output_asset_amount",
                )?;
                Ok(ValType::Int)
            }
            _ => Err(NexLangError::Compile(format!(
                "unknown builtin or wrong arity: {name}({} args)",
                args.len()
            ))),
        }
    }

    fn push_nullary_op(&mut self, op: Opcode, ty: ValType) -> ValType {
        self.builder = std::mem::take(&mut self.builder).push_op(op);
        ty
    }

    fn emit_indexed_op(&mut self, arg: &Expr, op: Opcode, name: &str) -> Result<(), NexLangError> {
        let ty = self.emit_expr(arg)?;
        if ty != ValType::Int {
            return Err(NexLangError::Compile(format!("{name} index must be int")));
        }
        self.builder = std::mem::take(&mut self.builder).push_op(op);
        Ok(())
    }

    fn emit_two_index_op(
        &mut self,
        arg0: &Expr,
        arg1: &Expr,
        op: Opcode,
        name: &str,
    ) -> Result<(), NexLangError> {
        let t0 = self.emit_expr(arg0)?;
        let t1 = self.emit_expr(arg1)?;
        if t0 != ValType::Int || t1 != ValType::Int {
            return Err(NexLangError::Compile(format!("{name} indices must be int")));
        }
        self.builder = std::mem::take(&mut self.builder).push_op(op);
        Ok(())
    }
}

fn require_int_pair(lt: ValType, rt: ValType, op: &str) -> Result<(), NexLangError> {
    if lt != ValType::Int || rt != ValType::Int {
        return Err(NexLangError::Compile(format!(
            "operator '{op}' requires integer operands"
        )));
    }
    Ok(())
}

/// Parses and compiles a `NexLang` source contract with typed constructor `args`.
pub fn compile_contract<S: ::std::hash::BuildHasher>(
    source: &str,
    args: &HashMap<String, String, S>,
) -> Result<CompiledContract, NexLangError> {
    let tokens = tokenize(source)?;
    let mut parser = Parser { tokens, pos: 0 };
    let ast = parser.parse_contract()?;
    if parser.pos != parser.tokens.len() {
        return Err(NexLangError::Parse(
            "unexpected trailing tokens after contract closing brace".to_owned(),
        ));
    }

    let mut constants = HashMap::new();
    for (param_name, param_ty) in &ast.params {
        let raw_val = args.get(param_name).ok_or_else(|| {
            NexLangError::Compile(format!(
                "missing constructor argument '{param_name}' ({param_ty:?})"
            ))
        })?;
        let parsed = NexLangValue::parse_for_type(*param_ty, raw_val)?;
        constants.insert(param_name.clone(), (*param_ty, parsed));
    }

    let mut branches = Vec::with_capacity(ast.spends.len());
    let mut leaves = Vec::with_capacity(ast.spends.len());

    for spend in &ast.spends {
        let witness_count = spend.params.len();
        let mut witness_slots = HashMap::new();
        for (idx, (w_name, w_ty)) in spend.params.iter().enumerate() {
            if constants.contains_key(w_name) {
                return Err(NexLangError::Compile(format!(
                    "witness parameter '{w_name}' shadows constructor parameter"
                )));
            }
            if witness_slots.insert(w_name.clone(), (idx, *w_ty)).is_some() {
                return Err(NexLangError::Compile(format!(
                    "duplicate witness parameter '{w_name}'"
                )));
            }
        }

        let mut env = CompileEnv {
            constants: &constants,
            witness_slots,
            builder: ScriptBuilder::new(),
        };

        // Move witness arguments from main stack (`[arg_0, ..., arg_{k-1}]`, top=k-1) to alt_stack (`top=arg_0`).
        for _ in 0..witness_count {
            env.builder = std::mem::take(&mut env.builder).push_op(Opcode::OpToAltStack);
        }

        if spend.requires.is_empty() {
            env.builder = std::mem::take(&mut env.builder).push_op(Opcode::Op1);
        } else {
            for req in &spend.requires {
                let _ = env.emit_expr(req)?;
                env.builder = std::mem::take(&mut env.builder).push_op(Opcode::OpVerify);
            }
            for _ in 0..witness_count {
                env.builder = std::mem::take(&mut env.builder)
                    .push_op(Opcode::OpFromAltStack)
                    .push_op(Opcode::OpDrop);
            }
            env.builder = std::mem::take(&mut env.builder).push_op(Opcode::Op1);
        }

        let script = env.builder.build();
        let script_hex = hex::encode(script.as_bytes());
        let disassembly =
            disassemble_script(&script).map_err(|e| NexLangError::Compile(e.to_string()))?;
        let analysis = analyze_script(&script).map_err(|e| NexLangError::Compile(e.to_string()))?;
        let leaf = TapLeaf::v1(script.0.clone());
        let leaf_hash = leaf.leaf_hash();
        leaves.push(leaf);
        branches.push(CompiledBranch {
            name: spend.name.clone(),
            witness_params: spend.params.clone(),
            script,
            script_hex,
            disassembly,
            analysis,
            leaf_hash,
        });
    }

    let (tap_root, _) = TapTree::build(leaves)
        .ok_or_else(|| NexLangError::Compile("failed to build MAST tree".to_owned()))?;
    let script_commitment = compute_output_commitment(&PublicKeyBytes([0u8; 32]), Some(tap_root));

    Ok(CompiledContract {
        name: ast.name,
        branches,
        tap_root,
        script_commitment,
    })
}
