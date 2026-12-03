//! Shared helpers and dispatch for the two verification paths.

use crate::{
    address::Address,
    params::N,
    stateful, stateless,
    tweak::TweakHash,
    wire::{PublicKey, Signature},
};

const MAX_MESSAGE_LEN: u64 = (1 << 61) - 384;

pub(crate) fn verify(message: &[u8], signature: &[u8], context: &[u8], key: &[u8]) -> bool {
    match (PublicKey::parse(key), Signature::parse(signature)) {
        (Some(key), Some(Signature::Stateless(sig))) => {
            stateless::verify(message, sig, context, &key)
        }
        (Some(key), Some(Signature::Stateful(sig))) => {
            stateful::verify(message, &sig, context, &key)
        }
        _ => false,
    }
}

pub(crate) fn context_header(message: &[u8], context: &[u8]) -> Option<[u8; 2]> {
    if message.len() as u64 > MAX_MESSAGE_LEN {
        return None;
    }
    Some([0, u8::try_from(context.len()).ok()?])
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
