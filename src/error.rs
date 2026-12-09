//! Error types for SHRINCS key generation and signing.

use core::fmt;

/// Errors returned by SHRINCS key generation, structure parsing, or signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The 2-byte FXMSS tree structure specifies an unknown shape byte or a
    /// balanced tree deeper than 64.
    InvalidStructure,
    /// The balanced FXMSS tree depth exceeds the caller's configured work limit.
    BalancedDepthLimit,
    /// The context exceeds [`crate::MAX_CONTEXT_SIZE`] (255 bytes).
    ContextTooLong,
    /// The message exceeds the maximum SHA-256-bounded length (`2^61 - 384` bytes).
    MessageTooLong,
    /// WOTS+C counter grinding exhausted all `2^16` counters without finding a
    /// constant-sum digest (probability `< 2^-1450`).
    WotsCGrindExhausted,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidStructure => f.write_str("invalid FXMSS tree structure"),
            Self::BalancedDepthLimit => f.write_str("balanced FXMSS tree depth exceeds work limit"),
            Self::ContextTooLong => f.write_str("context exceeds 255 bytes"),
            Self::MessageTooLong => f.write_str("message exceeds maximum SHRINCS length"),
            Self::WotsCGrindExhausted => f.write_str("WOTS+C counter grinding exhausted"),
        }
    }
}

impl core::error::Error for Error {}
