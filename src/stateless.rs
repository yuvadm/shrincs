//! Stateless SLH-DSA signing and verification.

use sha2::{Digest, Sha256};

use crate::address::{Address, AddressKind};
use crate::keygen::xmss_node;
use crate::params::{
    FORS_DIGEST_SIZE, FORS_SIGNATURE_SIZE, FORS_TREE_SIGNATURE_SIZE, FXMSS_HEIGHT,
    HYPERTREE_SIGNATURE_SIZE, N, SPHX_FORS_COUNT, SPHX_FORS_HEIGHT, SPHX_LEAF_INDEX_BITS,
    SPHX_SIGNATURE_SIZE, SPHX_TREE_INDEX_BITS, SPHX_XMSS_HEIGHT, SPHX_XMSS_SIGNATURE_SIZE,
    STATELESS_SIGNATURE_SIZE, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT, WOTS_TW_CHAIN_COUNT1,
    WOTS_TW_CHAIN_MAX, WOTS_TW_CHAINS_SIZE, WOTS_TW_CHECKSUM_MAX,
};
use crate::tweak::{TweakHash, hmac_sha256_trunc};
use crate::verify::{context_header, digit, merkle_root};
use crate::wire::PublicKey;

const TREE_INDEX_BYTES: usize = SPHX_TREE_INDEX_BITS.div_ceil(8);
const LEAF_INDEX_BYTES: usize = SPHX_LEAF_INDEX_BITS.div_ceil(8);

pub(crate) struct StatelessDigest {
    pub(crate) fors: [u8; FORS_DIGEST_SIZE],
    pub(crate) tree_index: u64,
    pub(crate) leaf_index: u32,
}

/// The draft's H_msg_sl and slh_dsa_digest_message, with SHRINCS context and key binding.
pub(crate) fn message_digest(
    key: &PublicKey<'_>,
    randomizer: &[u8; N],
    context: &[u8],
    message: &[u8],
) -> Option<StatelessDigest> {
    let header = context_header(message, context).ok()?;
    Some(digest_with_header(
        key.seed,
        key.stateless_root,
        key.stateful_root,
        randomizer,
        header,
        context,
        message,
    ))
}

fn digest_with_header(
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    sf_root: &[u8; N],
    randomizer: &[u8; N],
    header: [u8; 2],
    context: &[u8],
    message: &[u8],
) -> StatelessDigest {
    let mut inner = Sha256::new();
    inner.update(randomizer);
    inner.update(pk_seed);
    inner.update(sl_root);
    inner.update(header);
    inner.update(context);
    inner.update(sf_root);
    inner.update(message);

    let mut outer = Sha256::new();
    outer.update(randomizer);
    outer.update(pk_seed);
    outer.update(inner.finalize());
    outer.update([0; 4]);
    let digest = outer.finalize();

    let mut fors = [0; FORS_DIGEST_SIZE];
    fors.copy_from_slice(&digest[..FORS_DIGEST_SIZE]);
    let mut tree = [0; 8];
    let mut leaf = [0; 4];
    let tree_end = FORS_DIGEST_SIZE + TREE_INDEX_BYTES;
    tree[8 - TREE_INDEX_BYTES..].copy_from_slice(&digest[FORS_DIGEST_SIZE..tree_end]);
    leaf[4 - LEAF_INDEX_BYTES..].copy_from_slice(&digest[tree_end..tree_end + LEAF_INDEX_BYTES]);

    StatelessDigest {
        fors,
        tree_index: u64::from_be_bytes(tree) & ((1 << SPHX_TREE_INDEX_BITS) - 1),
        leaf_index: u32::from_be_bytes(leaf) & ((1 << SPHX_LEAF_INDEX_BITS) - 1),
    }
}

pub(crate) fn verify(
    message: &[u8],
    payload: &[u8; SPHX_SIGNATURE_SIZE],
    context: &[u8],
    key: &PublicKey<'_>,
) -> bool {
    let (randomizer, rest) = payload.split_first_chunk().unwrap();
    let (fors, hypertree) = rest.split_first_chunk().unwrap();
    let Some(digest) = message_digest(key, randomizer, context, message) else {
        return false;
    };
    let hash = TweakHash::new(key.seed);
    let mut location = Location {
        layer: 0,
        tree: digest.tree_index,
        leaf: digest.leaf_index,
    };
    let mut node = fors_root(&hash, location, fors, &digest.fors);
    for layer_signature in hypertree.chunks_exact(SPHX_XMSS_SIGNATURE_SIZE) {
        node = xmss_root(&hash, location, layer_signature, &node);
        location.layer += 1;
        location.leaf = (location.tree as u32) & ((1 << SPHX_LEAF_INDEX_BITS) - 1);
        location.tree >>= SPHX_LEAF_INDEX_BITS;
    }
    node == *key.stateless_root
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_into(
    out: &mut [u8; STATELESS_SIGNATURE_SIZE],
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    sf_root: &[u8; N],
    header: [u8; 2],
    context: &[u8],
    message: &[u8],
    opt_rand: Option<&[u8; N]>,
) {
    let rand_input = opt_rand.unwrap_or(pk_seed);
    let randomizer = hmac_sha256_trunc(sk_prf, &[rand_input, &header, context, sf_root, message]);
    let digest = digest_with_header(
        pk_seed,
        sl_root,
        sf_root,
        &randomizer,
        header,
        context,
        message,
    );

    out[0] = FXMSS_HEIGHT;
    out[1..1 + N].copy_from_slice(&randomizer);

    let hash = TweakHash::new(pk_seed);
    let mut location = Location {
        layer: 0,
        tree: digest.tree_index,
        leaf: digest.leaf_index,
    };

    let (fors_out, ht_out) = out[1 + N..].split_at_mut(FORS_SIGNATURE_SIZE);
    let fors_arr: &mut [u8; FORS_SIGNATURE_SIZE] = fors_out.try_into().unwrap();
    fors_sign_into(fors_arr, &hash, sk_seed, location, &digest.fors);
    let mut node = fors_root(&hash, location, fors_arr, &digest.fors);

    debug_assert_eq!(ht_out.len(), HYPERTREE_SIGNATURE_SIZE);
    for layer_out in ht_out.chunks_exact_mut(SPHX_XMSS_SIGNATURE_SIZE) {
        xmss_sign_into(layer_out, &hash, sk_seed, location, &node);
        node = xmss_root(&hash, location, layer_out, &node);
        location.layer += 1;
        location.leaf = (location.tree as u32) & ((1 << SPHX_LEAF_INDEX_BITS) - 1);
        location.tree >>= SPHX_LEAF_INDEX_BITS;
    }
}

#[derive(Clone, Copy)]
struct Location {
    layer: u8,
    tree: u64,
    leaf: u32,
}

impl Location {
    fn address(self, kind: AddressKind) -> Address {
        Address {
            height: self.layer,
            index: self.tree,
            kind,
        }
    }
}

fn fors_node(
    hash: &TweakHash,
    sk_seed: &[u8; N],
    location: Location,
    height: u32,
    index: u32,
) -> [u8; N] {
    let keypair = location.leaf;
    if height == 0 {
        let preimage = zeroize::Zeroizing::new(hash.hash(
            location.address(AddressKind::ForsPrf { keypair, index }),
            &[sk_seed],
        ));
        return hash.hash(
            location.address(AddressKind::ForsTree {
                keypair,
                height: 0,
                index,
            }),
            &[&preimage[..]],
        );
    }
    let left = fors_node(hash, sk_seed, location, height - 1, 2 * index);
    let right = fors_node(hash, sk_seed, location, height - 1, 2 * index + 1);
    hash.hash(
        location.address(AddressKind::ForsTree {
            keypair,
            height,
            index,
        }),
        &[&left, &right],
    )
}

fn fors_sign_into(
    out: &mut [u8; FORS_SIGNATURE_SIZE],
    hash: &TweakHash,
    sk_seed: &[u8; N],
    location: Location,
    digest: &[u8; FORS_DIGEST_SIZE],
) {
    let keypair = location.leaf;
    for (i, tree_out) in out.chunks_exact_mut(FORS_TREE_SIGNATURE_SIZE).enumerate() {
        let idx = ((i as u32) << SPHX_FORS_HEIGHT) | digit(digest, SPHX_FORS_HEIGHT, i);
        let preimage = zeroize::Zeroizing::new(hash.hash(
            location.address(AddressKind::ForsPrf {
                keypair,
                index: idx,
            }),
            &[sk_seed],
        ));
        tree_out[..N].copy_from_slice(&preimage[..]);
        for (j, sibling_slot) in tree_out[N..].chunks_exact_mut(N).enumerate() {
            let sibling_idx = (idx >> j) ^ 1;
            sibling_slot.copy_from_slice(&fors_node(
                hash,
                sk_seed,
                location,
                j as u32,
                sibling_idx,
            ));
        }
    }
}

fn fors_root(
    hash: &TweakHash,
    location: Location,
    signature: &[u8; FORS_SIGNATURE_SIZE],
    digest: &[u8; FORS_DIGEST_SIZE],
) -> [u8; N] {
    let mut roots = [0; SPHX_FORS_COUNT * N];
    let keypair = location.leaf;
    for (i, (tree, root)) in signature
        .chunks_exact(FORS_TREE_SIGNATURE_SIZE)
        .zip(roots.chunks_exact_mut(N))
        .enumerate()
    {
        let (preimage, path) = tree.split_at(N);
        let index = ((i as u32) << SPHX_FORS_HEIGHT) | digit(digest, SPHX_FORS_HEIGHT, i);
        let leaf_address = location.address(AddressKind::ForsTree {
            keypair,
            height: 0,
            index,
        });
        let leaf = hash.hash(leaf_address, &[preimage]);
        root.copy_from_slice(&merkle_root(
            hash,
            leaf,
            u64::from(index),
            path,
            |height, index| {
                location.address(AddressKind::ForsTree {
                    keypair,
                    height: height as u32,
                    index: index as u32,
                })
            },
        ));
    }
    hash.hash(
        location.address(AddressKind::ForsRoots { keypair }),
        &[&roots],
    )
}

fn xmss_sign_into(
    out: &mut [u8],
    hash: &TweakHash,
    sk_seed: &[u8; N],
    location: Location,
    message: &[u8; N],
) {
    let (wots_out, auth_out) = out.split_at_mut(WOTS_TW_CHAINS_SIZE);
    wots_tw_sign_into(wots_out, hash, sk_seed, location, message);
    for (j, sibling_slot) in auth_out.chunks_exact_mut(N).enumerate() {
        debug_assert!(j < SPHX_XMSS_HEIGHT);
        let sibling_idx = (location.leaf >> j) ^ 1;
        sibling_slot.copy_from_slice(&xmss_node(
            hash,
            sk_seed,
            location.layer,
            location.tree,
            j as u32,
            sibling_idx,
        ));
    }
}

fn xmss_root(hash: &TweakHash, location: Location, signature: &[u8], message: &[u8; N]) -> [u8; N] {
    let (chains, path) = signature.split_at(WOTS_TW_CHAINS_SIZE);
    let leaf = wots_tw_root(hash, location, chains, message);
    merkle_root(
        hash,
        leaf,
        u64::from(location.leaf),
        path,
        |height, index| {
            location.address(AddressKind::XmssTree {
                height: height as u32,
                index: index as u32,
            })
        },
    )
}

fn wots_tw_digits(message: &[u8; N]) -> [u32; WOTS_TW_CHAIN_COUNT] {
    let mut digits = [0; WOTS_TW_CHAIN_COUNT];
    let (message_digits, checksum_digits) = digits.split_at_mut(WOTS_TW_CHAIN_COUNT1);
    for (i, value) in message_digits.iter_mut().enumerate() {
        *value = digit(message, WOTS_TW_CHAIN_BITS, i);
    }
    let mut checksum = WOTS_TW_CHECKSUM_MAX - message_digits.iter().sum::<u32>();
    for value in checksum_digits.iter_mut().rev() {
        *value = checksum & WOTS_TW_CHAIN_MAX;
        checksum >>= WOTS_TW_CHAIN_BITS;
    }
    digits
}

fn wots_tw_sign_into(
    out: &mut [u8],
    hash: &TweakHash,
    sk_seed: &[u8; N],
    location: Location,
    message: &[u8; N],
) {
    let digits = wots_tw_digits(message);
    let keypair = location.leaf;
    for (chain, (slot, stop)) in out.chunks_exact_mut(N).zip(digits).enumerate() {
        let chain = chain as u32;
        let preimage = zeroize::Zeroizing::new(hash.hash(
            location.address(AddressKind::WotsTwPrf { keypair, chain }),
            &[sk_seed],
        ));
        slot.copy_from_slice(&hash.chain(*preimage, 0, stop, |step| {
            location.address(AddressKind::WotsTwHash {
                keypair,
                chain,
                hash: step,
            })
        }));
    }
}

fn wots_tw_root(
    hash: &TweakHash,
    location: Location,
    signature: &[u8],
    message: &[u8; N],
) -> [u8; N] {
    let digits = wots_tw_digits(message);
    let keypair = location.leaf;
    let mut tips = [0; WOTS_TW_CHAINS_SIZE];
    for (chain, ((value, tip), start)) in signature
        .chunks_exact(N)
        .zip(tips.chunks_exact_mut(N))
        .zip(digits)
        .enumerate()
    {
        let node = value.try_into().unwrap();
        tip.copy_from_slice(&hash.chain(node, start, WOTS_TW_CHAIN_MAX, |step| {
            location.address(AddressKind::WotsTwHash {
                keypair,
                chain: chain as u32,
                hash: step,
            })
        }));
    }
    hash.hash(
        location.address(AddressKind::WotsTwPk { keypair }),
        &[&tips],
    )
}
