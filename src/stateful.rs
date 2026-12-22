//! Stateful signing and verification via WOTS+C and FXMSS.

use sha2::{Digest, Sha256};

use crate::address::{Address, AddressKind};
use crate::error::Error;
use crate::keygen::{TreeStructure, balanced_node, fxmss_leaf, unbalanced_node};
use crate::params::{
    FXMSS_HEIGHT, FXMSS_INDEX_BITS, N, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, WOTS_C_CHAIN_MAX,
    WOTS_C_CHAINS_SIZE, WOTS_C_CONSTANT_SUM, WOTS_C_SIGNATURE_SIZE,
};
use crate::tweak::{TweakHash, hmac_sha256_trunc};
use crate::verify::{context_header, digit, merkle_root};
use crate::wire::{PublicKey, StatefulSignature};

pub(crate) fn verify(
    message: &[u8],
    signature: &StatefulSignature<'_>,
    context: &[u8],
    key: &PublicKey<'_>,
) -> bool {
    let Ok(header) = context_header(message, context) else {
        return false;
    };
    let height = signature.leaf_height;
    let index = signature.leaf_index;
    let digest = message_digest(
        key.seed,
        key.stateless_root,
        key.stateful_root,
        signature.randomizer,
        height,
        index,
        header,
        context,
        message,
    );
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_into(
    out: &mut [u8],
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    sf_root: &[u8; N],
    tree: TreeStructure,
    leaf_index: u64,
    leaf_height: u8,
    header: [u8; 2],
    context: &[u8],
    message: &[u8],
) -> Result<usize, Error> {
    let randomizer = prf_msg_sf(
        sk_prf,
        pk_seed,
        leaf_height,
        leaf_index,
        header,
        context,
        sl_root,
        message,
    );
    let digest = message_digest(
        pk_seed,
        sl_root,
        sf_root,
        &randomizer,
        leaf_height,
        leaf_index,
        header,
        context,
        message,
    );
    let hash = TweakHash::new(pk_seed);
    let (counter, digits) = grind_constant_sum(&hash, &digest, leaf_height, leaf_index)?;

    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    let index_size = u32::from(leaf_depth).min(FXMSS_INDEX_BITS).div_ceil(8) as usize;
    let total_len = 1 + N + index_size + WOTS_C_SIGNATURE_SIZE + usize::from(leaf_depth) * N;

    out[0] = leaf_height;
    out[1..1 + N].copy_from_slice(&randomizer);
    let index_be = leaf_index.to_be_bytes();
    out[1 + N..1 + N + index_size].copy_from_slice(&index_be[8 - index_size..]);

    let wots_start = 1 + N + index_size;
    out[wots_start..wots_start + 2].copy_from_slice(&counter.to_be_bytes());
    let chains_out = &mut out[wots_start + 2..wots_start + WOTS_C_SIGNATURE_SIZE];
    let address = |kind| Address {
        height: leaf_height,
        index: leaf_index,
        kind,
    };
    for (chain, (slot, stop)) in chains_out.chunks_exact_mut(N).zip(digits).enumerate() {
        let chain = chain as u32;
        let preimage = zeroize::Zeroizing::new(hash.hash(
            address(AddressKind::WotsCPrf {
                balanced: tree.is_balanced(),
                depth: tree.depth(),
                chain,
            }),
            &[sk_seed],
        ));
        slot.copy_from_slice(&hash.chain(*preimage, 0, stop, |step| {
            address(AddressKind::WotsCHash { chain, hash: step })
        }));
    }

    let auth_out = &mut out[wots_start + WOTS_C_SIGNATURE_SIZE..total_len];
    let mut ancestor_index = leaf_index;
    for (level, slot) in auth_out.chunks_exact_mut(N).enumerate() {
        let sibling_index = ancestor_index ^ 1;
        let sibling_height = leaf_height + level as u8;
        let sibling = if tree.is_balanced() {
            balanced_node(&hash, sk_seed, tree, sibling_height, sibling_index)
        } else if sibling_index == 1 {
            fxmss_leaf(&hash, sk_seed, tree, sibling_height, 1)
        } else {
            unbalanced_node(&hash, sk_seed, tree, sibling_height)
        };
        slot.copy_from_slice(&sibling);
        ancestor_index >>= 1;
    }

    Ok(total_len)
}

#[allow(clippy::too_many_arguments)]
fn prf_msg_sf(
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    leaf_height: u8,
    leaf_index: u64,
    header: [u8; 2],
    context: &[u8],
    sl_root: &[u8; N],
    message: &[u8],
) -> [u8; N] {
    let mut key = zeroize::Zeroizing::new([0xffu8; 64]);
    key[..N].copy_from_slice(sk_prf);
    let height = [leaf_height];
    let index = leaf_index.to_be_bytes();
    hmac_sha256_trunc(
        &key[..],
        &[pk_seed, &height, &index, &header, context, sl_root, message],
    )
}

#[allow(clippy::too_many_arguments)]
fn message_digest(
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    sf_root: &[u8; N],
    rand: &[u8; N],
    leaf_height: u8,
    leaf_index: u64,
    header: [u8; 2],
    context: &[u8],
    message: &[u8],
) -> [u8; 32] {
    let height = [leaf_height];
    let index = leaf_index.to_be_bytes();
    let mut inner = Sha256::new();
    inner.update(rand);
    inner.update(pk_seed);
    inner.update(sf_root);
    inner.update(height);
    inner.update(index);
    inner.update(header);
    inner.update(context);
    inner.update(sl_root);
    inner.update(message);

    let mut outer = Sha256::new();
    outer.update(rand);
    outer.update(pk_seed);
    outer.update(inner.finalize());
    outer.update(height);
    outer.update(index);
    outer.finalize().into()
}

fn grind_constant_sum(
    hash: &TweakHash,
    digest: &[u8; 32],
    height: u8,
    index: u64,
) -> Result<(u16, [u32; WOTS_C_CHAIN_COUNT]), Error> {
    let grind = Address {
        height,
        index,
        kind: AddressKind::WotsCGrind,
    }
    .to_bytes();
    for counter in 0u16..=u16::MAX {
        let mapped = hash.hash_encoded(&grind[..10], &[digest, &[0; 8], &counter.to_be_bytes()]);
        let digits: [u32; WOTS_C_CHAIN_COUNT] =
            core::array::from_fn(|i| digit(&mapped, WOTS_C_CHAIN_BITS, i));
        if digits.iter().sum::<u32>() == WOTS_C_CONSTANT_SUM {
            return Ok((counter, digits));
        }
    }
    Err(Error::WotsCGrindExhausted)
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
        let node = value.try_into().unwrap();
        tip.copy_from_slice(&hash.chain(node, start, WOTS_C_CHAIN_MAX, |step| {
            address(AddressKind::WotsCHash {
                chain: chain as u32,
                hash: step,
            })
        }));
    }
    Some(hash.hash(address(AddressKind::WotsCPk), &[&tips]))
}
