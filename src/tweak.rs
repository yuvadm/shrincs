//! SHA-256 tweakable hash shared by the draft's tree operations.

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
