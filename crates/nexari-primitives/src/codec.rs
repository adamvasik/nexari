//! Canonical little-endian binary codec with strict minimal `CompactSize` rules (NIP-001).

use std::io::{Cursor, ErrorKind, Read, Write};
use thiserror::Error;

/// Maximum byte length allowed when decoding a variable-length `Vec<u8>` (4 MiB).
pub const MAX_CODEC_VEC_LEN: usize = 4 * 1024 * 1024;

/// Errors returned by canonical encoding and decoding operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodecError {
    /// Input stream ended before a complete value could be read.
    #[error("unexpected end of input while decoding")]
    UnexpectedEof,

    /// A `CompactSize` integer was not encoded using its minimal representation.
    #[error("non-canonical CompactSize encoding")]
    NonCanonicalCompactSize,

    /// Top-level `decode_exact` encountered unread trailing bytes.
    #[error("trailing unread bytes after decoded object: {0} byte(s) remaining")]
    TrailingBytes(usize),

    /// A length prefix exceeded the consensus allocation ceiling.
    #[error("decoded length {len} exceeds maximum limit {max}")]
    LengthExceedsLimit {
        /// Decoded length value.
        len: u64,
        /// Maximum permitted length.
        max: usize,
    },

    /// An enum or option discriminant byte was outside the valid tag set.
    #[error("invalid discriminant tag byte: {0:#04x}")]
    InvalidEnumTag(u8),

    /// Underlying I/O error during encoding or decoding.
    #[error("codec I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for CodecError {
    fn from(err: std::io::Error) -> Self {
        if err.kind() == ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err.to_string())
        }
    }
}

/// Canonical deterministic binary serialization trait.
pub trait Encode {
    /// Writes the canonical byte representation of `self` to `writer`.
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError>;

    /// Encodes `self` into a newly allocated `Vec<u8>`.
    fn encode_to_vec(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        // Writing into an in-memory Vec<u8> only fails on invalid values; panic-free for valid types.
        self.encode(&mut buf)
            .expect("encoding to Vec<u8> should not fail");
        buf
    }
}

/// Canonical deterministic binary deserialization trait.
pub trait Decode: Sized {
    /// Reads and validates `Self` from `reader`.
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError>;

    /// Decodes `Self` from `bytes` and ensures zero trailing unread bytes remain.
    fn decode_exact(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut cursor = Cursor::new(bytes);
        let value = Self::decode(&mut cursor)?;
        let pos = usize::try_from(cursor.position()).unwrap_or(bytes.len());
        let remaining = bytes.len().saturating_sub(pos);
        if remaining > 0 {
            return Err(CodecError::TrailingBytes(remaining));
        }
        Ok(value)
    }
}

/// Strict canonical Bitcoin-style variable-length unsigned integer (`CompactSize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompactSize(pub u64);

impl Encode for CompactSize {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        let n = self.0;
        if n <= 252 {
            writer.write_all(&[u8::try_from(n).expect("<= 252 fits in u8")])?;
        } else if let Ok(val) = u16::try_from(n) {
            writer.write_all(&[0xFD])?;
            writer.write_all(&val.to_le_bytes())?;
        } else if let Ok(val) = u32::try_from(n) {
            writer.write_all(&[0xFE])?;
            writer.write_all(&val.to_le_bytes())?;
        } else {
            writer.write_all(&[0xFF])?;
            writer.write_all(&n.to_le_bytes())?;
        }
        Ok(())
    }
}

impl Decode for CompactSize {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let tag = u8::decode(reader)?;
        match tag {
            0..=252 => Ok(Self(u64::from(tag))),
            0xFD => {
                let val = u16::decode(reader)?;
                if val < 253 {
                    return Err(CodecError::NonCanonicalCompactSize);
                }
                Ok(Self(u64::from(val)))
            }
            0xFE => {
                let val = u32::decode(reader)?;
                if u16::try_from(val).is_ok() {
                    return Err(CodecError::NonCanonicalCompactSize);
                }
                Ok(Self(u64::from(val)))
            }
            0xFF => {
                let val = u64::decode(reader)?;
                if u32::try_from(val).is_ok() {
                    return Err(CodecError::NonCanonicalCompactSize);
                }
                Ok(Self(val))
            }
        }
    }
}

impl Encode for u8 {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(&[*self])?;
        Ok(())
    }
}

impl Decode for u8 {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 1];
        reader.read_exact(&mut buf)?;
        Ok(buf[0])
    }
}

impl Encode for u16 {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(&self.to_le_bytes())?;
        Ok(())
    }
}

impl Decode for u16 {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 2];
        reader.read_exact(&mut buf)?;
        Ok(Self::from_le_bytes(buf))
    }
}

impl Encode for u32 {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(&self.to_le_bytes())?;
        Ok(())
    }
}

impl Decode for u32 {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 4];
        reader.read_exact(&mut buf)?;
        Ok(Self::from_le_bytes(buf))
    }
}

impl Encode for u64 {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(&self.to_le_bytes())?;
        Ok(())
    }
}

impl Decode for u64 {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 8];
        reader.read_exact(&mut buf)?;
        Ok(Self::from_le_bytes(buf))
    }
}

impl Encode for u128 {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(&self.to_le_bytes())?;
        Ok(())
    }
}

impl Decode for u128 {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 16];
        reader.read_exact(&mut buf)?;
        Ok(Self::from_le_bytes(buf))
    }
}

impl Encode for bool {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        u8::from(*self).encode(writer)
    }
}

impl Decode for bool {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        match u8::decode(reader)? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidEnumTag(other)),
        }
    }
}

impl Encode for [u8; 32] {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(self)?;
        Ok(())
    }
}

impl Decode for [u8; 32] {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 32];
        reader.read_exact(&mut buf)?;
        Ok(buf)
    }
}

impl Encode for [u8; 64] {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        writer.write_all(self)?;
        Ok(())
    }
}

impl Decode for [u8; 64] {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let mut buf = [0u8; 64];
        reader.read_exact(&mut buf)?;
        Ok(buf)
    }
}

/// Encodes a bounded slice of `Encode` items prefixed with its `CompactSize` length.
pub fn encode_vec<T: Encode, W: Write>(
    items: &[T],
    max: usize,
    writer: &mut W,
) -> Result<(), CodecError> {
    if items.len() > max {
        return Err(CodecError::LengthExceedsLimit {
            len: items.len() as u64,
            max,
        });
    }
    CompactSize(items.len() as u64).encode(writer)?;
    for item in items {
        item.encode(writer)?;
    }
    Ok(())
}

/// Decodes a bounded vector of `Decode` items prefixed with its `CompactSize` length.
pub fn decode_vec<T: Decode, R: Read>(max: usize, reader: &mut R) -> Result<Vec<T>, CodecError> {
    let len_u64 = CompactSize::decode(reader)?.0;
    let len = usize::try_from(len_u64)
        .map_err(|_| CodecError::LengthExceedsLimit { len: len_u64, max })?;
    if len > max {
        return Err(CodecError::LengthExceedsLimit { len: len_u64, max });
    }
    let mut items = Vec::with_capacity(len.min(1024));
    for _ in 0..len {
        items.push(T::decode(reader)?);
    }
    Ok(items)
}

impl Encode for Vec<u8> {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        if self.len() > MAX_CODEC_VEC_LEN {
            return Err(CodecError::LengthExceedsLimit {
                len: self.len() as u64,
                max: MAX_CODEC_VEC_LEN,
            });
        }
        CompactSize(self.len() as u64).encode(writer)?;
        writer.write_all(self)?;
        Ok(())
    }
}

impl Decode for Vec<u8> {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        let len_u64 = CompactSize::decode(reader)?.0;
        let len = usize::try_from(len_u64).map_err(|_| CodecError::LengthExceedsLimit {
            len: len_u64,
            max: MAX_CODEC_VEC_LEN,
        })?;
        if len > MAX_CODEC_VEC_LEN {
            return Err(CodecError::LengthExceedsLimit {
                len: len_u64,
                max: MAX_CODEC_VEC_LEN,
            });
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        Ok(buf)
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        match self {
            None => 0u8.encode(writer),
            Some(value) => {
                1u8.encode(writer)?;
                value.encode(writer)
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        match u8::decode(reader)? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(reader)?)),
            other => Err(CodecError::InvalidEnumTag(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_size_roundtrip_boundaries() {
        let values = [
            0u64,
            1,
            252,
            253,
            254,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ];
        for v in values {
            let encoded = CompactSize(v).encode_to_vec();
            let decoded = CompactSize::decode_exact(&encoded).unwrap();
            assert_eq!(decoded.0, v);
        }
    }

    #[test]
    fn compact_size_rejects_non_canonical() {
        assert_eq!(
            CompactSize::decode_exact(&[0xFD, 0xFC, 0x00]),
            Err(CodecError::NonCanonicalCompactSize)
        );
        assert_eq!(
            CompactSize::decode_exact(&[0xFE, 0xFF, 0xFF, 0x00, 0x00]),
            Err(CodecError::NonCanonicalCompactSize)
        );
        assert_eq!(
            CompactSize::decode_exact(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]),
            Err(CodecError::NonCanonicalCompactSize)
        );
    }

    #[test]
    fn decode_exact_rejects_trailing_bytes() {
        let bytes = [1u8, 0, 0, 0, 0x99];
        assert_eq!(u32::decode_exact(&bytes), Err(CodecError::TrailingBytes(1)));
    }

    #[test]
    fn vec_u8_rejects_oversized_length_before_allocating() {
        let too_large = (MAX_CODEC_VEC_LEN as u64) + 1;
        let encoded = CompactSize(too_large).encode_to_vec();
        assert_eq!(
            Vec::<u8>::decode_exact(&encoded),
            Err(CodecError::LengthExceedsLimit {
                len: too_large,
                max: MAX_CODEC_VEC_LEN,
            })
        );
    }

    #[test]
    fn option_roundtrip_and_invalid_tag() {
        let none_bytes = Option::<u32>::None.encode_to_vec();
        assert_eq!(none_bytes, vec![0x00]);
        assert_eq!(Option::<u32>::decode_exact(&none_bytes).unwrap(), None);

        let some_bytes = Some(0x1234_5678u32).encode_to_vec();
        assert_eq!(
            Option::<u32>::decode_exact(&some_bytes).unwrap(),
            Some(0x1234_5678u32)
        );
        assert_eq!(
            Option::<u32>::decode_exact(&[0x02]),
            Err(CodecError::InvalidEnumTag(2))
        );
    }

    #[test]
    fn bool_and_u128_roundtrip() {
        for v in [false, true] {
            let enc = v.encode_to_vec();
            assert_eq!(bool::decode_exact(&enc).unwrap(), v);
        }
        assert_eq!(bool::decode_exact(&[2]), Err(CodecError::InvalidEnumTag(2)));

        for n in [0u128, 1, u128::from(u64::MAX) + 1, u128::MAX] {
            let enc = n.encode_to_vec();
            assert_eq!(enc.len(), 16);
            assert_eq!(u128::decode_exact(&enc).unwrap(), n);
        }
    }
}
