//! Native NEX currency amount representation (`1 NEX = 100_000_000 nexa`).

use crate::codec::{CodecError, Decode, Encode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Read, Write};
use thiserror::Error;

/// Number of base units (`nexa`) in 1 `NEX`.
pub const NEXA_PER_NEX: u64 = 100_000_000;

/// Errors arising from checked arithmetic on [`Amount`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AmountError {
    /// Multiplication or addition overflowed `u64::MAX`.
    #[error("amount arithmetic overflow")]
    Overflow,
    /// Subtraction underflowed below zero.
    #[error("amount arithmetic underflow")]
    Underflow,
}

/// Non-negative currency value denominated in `nexa` (`10^-8 NEX`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct Amount(pub u64);

impl Amount {
    /// Zero amount (`0.00000000 NEX`).
    pub const ZERO: Self = Self(0);

    /// Constructs an [`Amount`] from raw `nexa` units.
    pub const fn from_nexa(nexa: u64) -> Self {
        Self(nexa)
    }

    /// Constructs an [`Amount`] from whole `NEX`, checking for overflow.
    pub const fn from_nex(nex: u64) -> Result<Self, AmountError> {
        match nex.checked_mul(NEXA_PER_NEX) {
            Some(val) => Ok(Self(val)),
            None => Err(AmountError::Overflow),
        }
    }

    /// Returns the raw `nexa` value.
    pub const fn as_nexa(self) -> u64 {
        self.0
    }

    /// Checked addition returning `AmountError::Overflow` on saturation.
    pub const fn checked_add(self, rhs: Self) -> Result<Self, AmountError> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Ok(Self(sum)),
            None => Err(AmountError::Overflow),
        }
    }

    /// Checked subtraction returning `AmountError::Underflow` on borrow.
    pub const fn checked_sub(self, rhs: Self) -> Result<Self, AmountError> {
        match self.0.checked_sub(rhs.0) {
            Some(diff) => Ok(Self(diff)),
            None => Err(AmountError::Underflow),
        }
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / NEXA_PER_NEX;
        let frac = self.0 % NEXA_PER_NEX;
        write!(f, "{whole}.{frac:08} NEX")
    }
}

impl Encode for Amount {
    fn encode<W: Write>(&self, writer: &mut W) -> Result<(), CodecError> {
        self.0.encode(writer)
    }
}

impl Decode for Amount {
    fn decode<R: Read>(reader: &mut R) -> Result<Self, CodecError> {
        Ok(Self(u64::decode(reader)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_formatting_and_checked_ops() {
        let subsidy = Amount::from_nex(25).unwrap();
        assert_eq!(subsidy.as_nexa(), 2_500_000_000);
        assert_eq!(subsidy.to_string(), "25.00000000 NEX");

        let small = Amount::from_nexa(123_456_789);
        assert_eq!(small.to_string(), "1.23456789 NEX");

        assert_eq!(
            Amount::from_nexa(u64::MAX).checked_add(Amount::from_nexa(1)),
            Err(AmountError::Overflow)
        );
        assert_eq!(
            Amount::ZERO.checked_sub(Amount::from_nexa(1)),
            Err(AmountError::Underflow)
        );
    }
}
