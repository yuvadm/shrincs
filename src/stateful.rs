//! Stateful verification via WOTS+C and FXMSS root recovery.

use sha2::{Digest, Sha256};

use crate::address::{Address, AddressKind};
use crate::params::{
    N, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, WOTS_C_CHAIN_MAX, WOTS_C_CHAINS_SIZE,
    WOTS_C_CONSTANT_SUM, WOTS_C_SIGNATURE_SIZE,
};
use crate::tweak::TweakHash;
use crate::verify::{context_header, digit, merkle_root};
use crate::wire::{PublicKey, StatefulSignature};

pub(crate) fn verify(
    message: &[u8],
    signature: &StatefulSignature<'_>,
    context: &[u8],
    key: &PublicKey<'_>,
) -> bool {
    let Some(header) = context_header(message, context) else {
        return false;
    };
    let height = signature.leaf_height;
    let index = signature.leaf_index;
    let digest = message_digest(key, signature, header, context, message);
    let hash = TweakHash::new(key.seed);
    let (wots, path) = signature.fxmss.split_at(WOTS_C_SIGNATURE_SIZE);
    let Some(leaf) = wots_c_root(&hash, wots, &digest, height, index) else {
        return false;
    };
    let root = merkle_root(&hash, leaf, index, path, |level, index| Address {
        height: height + level as u8,
        index,
        kind: AddressKind::FxmssTree,
    });
    root == *key.stateful_root
}

fn message_digest(
    key: &PublicKey<'_>,
    signature: &StatefulSignature<'_>,
    header: [u8; 2],
    context: &[u8],
    message: &[u8],
) -> [u8; 32] {
    let rand = signature.randomizer;
    let height = [signature.leaf_height];
    let index = signature.leaf_index.to_be_bytes();
    let mut inner = Sha256::new();
    inner.update(rand);
    inner.update(key.seed);
    inner.update(key.stateful_root);
    inner.update(height);
    inner.update(index);
    inner.update(header);
    inner.update(context);
    inner.update(key.stateless_root);
    inner.update(message);

    let mut outer = Sha256::new();
    outer.update(rand);
    outer.update(key.seed);
    outer.update(inner.finalize());
    outer.update(height);
    outer.update(index);
    outer.finalize().into()
}

fn wots_c_root(
    hash: &TweakHash,
    signature: &[u8],
    digest: &[u8; 32],
    height: u8,
    index: u64,
) -> Option<[u8; N]> {
    let address = |kind| Address {
        height,
        index,
        kind,
    };
    let (counter, chains) = signature.split_at(2);
    let grind = address(AddressKind::WotsCGrind).to_bytes();
    // H_grind uses just the address prefix and type, not its payload.
    let mapped = hash.hash_encoded(&grind[..10], &[digest, &[0; 8], counter]);
    let digits: [u32; WOTS_C_CHAIN_COUNT] =
        core::array::from_fn(|i| digit(&mapped, WOTS_C_CHAIN_BITS, i));
    if digits.iter().sum::<u32>() != WOTS_C_CONSTANT_SUM {
        return None;
    }

    let mut tips = [0; WOTS_C_CHAINS_SIZE];
    for (chain, ((value, tip), start)) in chains
        .chunks_exact(N)
        .zip(tips.chunks_exact_mut(N))
        .zip(digits)
        .enumerate()
    {
        tip.copy_from_slice(value);
        for step in start..WOTS_C_CHAIN_MAX {
            let addr = address(AddressKind::WotsCHash {
                chain: chain as u32,
                hash: step,
            });
            let node = hash.hash(addr, &[tip]);
            tip.copy_from_slice(&node);
        }
    }
    Some(hash.hash(address(AddressKind::WotsCPk), &[&tips]))
}
