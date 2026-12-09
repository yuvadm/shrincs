//! Shared helpers and dispatch for the two verification paths.

use crate::{
    address::Address,
    error::Error,
    params::{MAX_MESSAGE_LEN, N},
    stateful, stateless,
    tweak::TweakHash,
    wire::{PublicKey, Signature},
};

/// Verifies a serialized SHRINCS signature over `message` and `context`.
///
/// `signature` must include its leading indicator byte, which selects stateful
/// or stateless verification. `public_key` is the 48-byte encoding of the public
/// seed, stateless root, and stateful root, in that order. Pass `b""` for an empty
/// context; otherwise use the exact context supplied when signing.
///
/// Returns `false` for invalid signatures or malformed inputs, including a
/// context longer than 255 bytes or a message longer than `2^61 - 384` bytes.
/// The function does not require or update signing state.
///
/// This API follows a draft specification and is experimental.
///
/// ```
/// assert!(!shrincs::verify(b"hello", b"", b"", &[0; 48]));
/// ```
#[must_use]
pub fn verify(message: &[u8], signature: &[u8], context: &[u8], public_key: &[u8]) -> bool {
    match (PublicKey::parse(public_key), Signature::parse(signature)) {
        (Some(key), Some(Signature::Stateless(sig))) => {
            stateless::verify(message, sig, context, &key)
        }
        (Some(key), Some(Signature::Stateful(sig))) => {
            stateful::verify(message, &sig, context, &key)
        }
        _ => false,
    }
}

pub(crate) fn context_header(message: &[u8], context: &[u8]) -> Result<[u8; 2], Error> {
    if message.len() as u64 > MAX_MESSAGE_LEN {
        return Err(Error::MessageTooLong);
    }
    let ctx_len = u8::try_from(context.len()).map_err(|_| Error::ContextTooLong)?;
    Ok([0, ctx_len])
}

/// Extract `width` bits, most significant bit first, from a complete digit.
pub(crate) fn digit(bytes: &[u8], width: usize, index: usize) -> u32 {
    let start = width * index;
    (start..start + width).fold(0, |value, bit| {
        (value << 1) | u32::from((bytes[bit / 8] >> (7 - bit % 8)) & 1)
    })
}

pub(crate) fn merkle_root(
    hash: &TweakHash,
    mut node: [u8; N],
    mut index: u64,
    path: &[u8],
    address: impl Fn(usize, u64) -> Address,
) -> [u8; N] {
    for (level, sibling) in path.chunks_exact(N).enumerate() {
        let parent = address(level + 1, index >> 1);
        node = if index & 1 == 0 {
            hash.hash(parent, &[&node, sibling])
        } else {
            hash.hash(parent, &[sibling, &node])
        };
        // Shift by one each level: FXMSS paths can exceed the 64-bit index width.
        index >>= 1;
    }
    node
}
