//! SHA-256 tweakable hash and HMAC primitives shared across keygen, signing, and verification.

use sha2::{Digest, Sha256};

use crate::{address::Address, params::N};

pub(crate) struct TweakHash(Sha256);

impl TweakHash {
    pub(crate) fn new(seed: &[u8; N]) -> Self {
        let mut hash = Sha256::new();
        hash.update(seed);
        hash.update([0; 64 - N]);
        Self(hash)
    }

    pub(crate) fn hash(&self, address: Address, parts: &[&[u8]]) -> [u8; N] {
        self.hash_encoded(&address.to_bytes(), parts)
    }

    pub(crate) fn chain(
        &self,
        mut node: [u8; N],
        start: u32,
        stop: u32,
        address: impl Fn(u32) -> Address,
    ) -> [u8; N] {
        for step in start..stop {
            node = self.hash(address(step), &[&node]);
        }
        node
    }

    pub(crate) fn hash_encoded(&self, address: &[u8], parts: &[&[u8]]) -> [u8; N] {
        let mut hash = self.0.clone();
        hash.update(address);
        for part in parts {
            hash.update(part);
        }
        let mut node = [0; N];
        node.copy_from_slice(&hash.finalize()[..N]);
        node
    }
}

/// HMAC-SHA256 truncated to `N` bytes, for keys of at most 64 bytes.
///
/// Note: intermediate key pads (`padded`, `ipad`, `opad`) and SHA-256 states
/// are not zeroized on drop.
pub(crate) fn hmac_sha256_trunc(key: &[u8], parts: &[&[u8]]) -> [u8; N] {
    debug_assert!(key.len() <= 64);
    let mut padded = [0u8; 64];
    padded[..key.len()].copy_from_slice(key);

    let ipad = padded.map(|b| b ^ 0x36);
    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();

    let opad = padded.map(|b| b ^ 0x5c);
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let digest = outer.finalize();

    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}
