//! Ergonomic `NexScript` builder and canonical minimal script-number codec.

use crate::opcode::Opcode;
use crate::vm::{MAX_STACK_ITEM_BYTES, Script, ScriptError};

/// Encodes a signed 64-bit integer using minimal little-endian sign-magnitude script bytes.
pub fn encode_script_num(n: i64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let negative = n < 0;
    let mut abs_val = n.unsigned_abs();
    let mut bytes = Vec::with_capacity(9);
    while abs_val > 0 {
        bytes.push((abs_val & 0xFF) as u8);
        abs_val >>= 8;
    }
    let last = *bytes.last().expect("non-zero value produces >= 1 byte");
    if (last & 0x80) != 0 {
        bytes.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        let len = bytes.len();
        bytes[len - 1] |= 0x80;
    }
    bytes
}

/// Decodes a canonical minimal script number (up to 8 bytes) into `i64`.
pub fn decode_script_num(bytes: &[u8]) -> Result<i64, ScriptError> {
    if bytes.len() > 8 {
        return Err(ScriptError::InvalidScriptNumber);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let last = bytes[bytes.len() - 1];
    if last.trailing_zeros() >= 7 && (bytes.len() <= 1 || (bytes[bytes.len() - 2] & 0x80) == 0) {
        return Err(ScriptError::InvalidScriptNumber);
    }

    let negative = (last & 0x80) != 0;
    let mut magnitude: u64 = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        let val = if idx == bytes.len() - 1 {
            u64::from(b & 0x7F)
        } else {
            u64::from(b)
        };
        magnitude |= val << (idx * 8);
    }

    if negative {
        if magnitude == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else if let Ok(pos) = i64::try_from(magnitude) {
            Ok(-pos)
        } else {
            Err(ScriptError::InvalidScriptNumber)
        }
    } else {
        i64::try_from(magnitude).map_err(|_| ScriptError::InvalidScriptNumber)
    }
}

/// Fluent builder for constructing minimal `NexScript` bytecode.
#[derive(Debug, Clone, Default)]
pub struct ScriptBuilder {
    raw: Vec<u8>,
}

impl ScriptBuilder {
    /// Creates an empty [`ScriptBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a single [`Opcode`].
    #[must_use]
    pub fn push_op(mut self, op: Opcode) -> Self {
        self.raw.push(op as u8);
        self
    }

    /// Appends minimal push instructions for `data` (errors if `data.len() > MAX_STACK_ITEM_BYTES`).
    pub fn push_data(mut self, data: &[u8]) -> Result<Self, ScriptError> {
        if data.len() > MAX_STACK_ITEM_BYTES {
            return Err(ScriptError::StackItemTooLarge);
        }
        let len = data.len();
        if len == 0 {
            self.raw.push(Opcode::Op0 as u8);
        } else if len <= 0x4b {
            self.raw
                .push(u8::try_from(len).expect("<= 0x4b fits in u8"));
            self.raw.extend_from_slice(data);
        } else if let Ok(len_u8) = u8::try_from(len) {
            self.raw.push(Opcode::OpPushData1 as u8);
            self.raw.push(len_u8);
            self.raw.extend_from_slice(data);
        } else {
            let len_u16 = u16::try_from(len).expect("<= MAX_STACK_ITEM_BYTES fits in u16");
            self.raw.push(Opcode::OpPushData2 as u8);
            self.raw.extend_from_slice(&len_u16.to_le_bytes());
            self.raw.extend_from_slice(data);
        }
        Ok(self)
    }

    /// Appends the minimal encoding for signed integer `n`.
    #[must_use]
    pub fn push_int(mut self, n: i64) -> Self {
        match n {
            -1 => self.raw.push(Opcode::Op1Negate as u8),
            0 => self.raw.push(Opcode::Op0 as u8),
            1..=16 => {
                let offset = u8::try_from(n - 1).expect("0..=15 fits in u8");
                self.raw.push((Opcode::Op1 as u8) + offset);
            }
            _ => {
                let encoded = encode_script_num(n);
                self = self
                    .push_data(&encoded)
                    .expect("script num <= 9 bytes fits in stack item limit");
            }
        }
        self
    }

    /// Finalizes and returns the built [`Script`].
    pub fn build(self) -> Script {
        Script::new(self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_num_roundtrip_and_minimality() {
        for n in [
            0i64,
            1,
            -1,
            127,
            128,
            -128,
            -129,
            32_767,
            -32_768,
            i64::MAX,
            i64::MIN + 1,
        ] {
            let enc = encode_script_num(n);
            assert_eq!(decode_script_num(&enc).unwrap(), n);
        }
        assert_eq!(
            decode_script_num(&[0x00]),
            Err(ScriptError::InvalidScriptNumber)
        );
        assert_eq!(
            decode_script_num(&[0x01, 0x00]),
            Err(ScriptError::InvalidScriptNumber)
        );
    }
}
