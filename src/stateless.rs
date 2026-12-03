//! Stateless signature verification.

use sha2::{Digest, Sha256};

use crate::address::{Address, AddressKind};
use crate::params::{
    FORS_DIGEST_SIZE, FORS_SIGNATURE_SIZE, FORS_TREE_SIGNATURE_SIZE, N, SPHX_FORS_COUNT,
    SPHX_FORS_HEIGHT, SPHX_LEAF_INDEX_BITS, SPHX_TREE_INDEX_BITS, SPHX_XMSS_SIGNATURE_SIZE,
    WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT, WOTS_TW_CHAIN_COUNT1, WOTS_TW_CHAIN_MAX,
    WOTS_TW_CHAINS_SIZE, WOTS_TW_CHECKSUM_MAX,
};
use crate::tweak::TweakHash;
use crate::wire::{PublicKey, Signature};

const TREE_INDEX_BYTES: usize = SPHX_TREE_INDEX_BITS.div_ceil(8);
const LEAF_INDEX_BYTES: usize = SPHX_LEAF_INDEX_BITS.div_ceil(8);
const MAX_MESSAGE_LEN: u64 = (1 << 61) - 384;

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
    let context_len = u8::try_from(context.len()).ok()?;
    if message.len() as u64 > MAX_MESSAGE_LEN {
        return None;
    }

    let mut inner = Sha256::new();
    inner.update(randomizer);
    inner.update(key.seed);
    inner.update(key.stateless_root);
    inner.update([0, context_len]);
    inner.update(context);
    inner.update(key.stateful_root);
    inner.update(message);

    let mut outer = Sha256::new();
    outer.update(randomizer);
    outer.update(key.seed);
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

    Some(StatelessDigest {
        fors,
        tree_index: u64::from_be_bytes(tree) & ((1 << SPHX_TREE_INDEX_BITS) - 1),
        leaf_index: u32::from_be_bytes(leaf) & ((1 << SPHX_LEAF_INDEX_BITS) - 1),
    })
}

/// Returns false for malformed inputs, stateful signatures, or a root mismatch.
pub(crate) fn verify(message: &[u8], signature: &[u8], context: &[u8], key: &[u8]) -> bool {
    let Some(key) = PublicKey::parse(key) else {
        return false;
    };
    let Some(Signature::Stateless(payload)) = Signature::parse(signature) else {
        return false;
    };
    let (randomizer, rest) = payload.split_first_chunk().unwrap();
    let (fors, hypertree) = rest.split_first_chunk().unwrap();
    let Some(digest) = message_digest(&key, randomizer, context, message) else {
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
        root.copy_from_slice(&merkle_root(hash, leaf, index, path, |height, index| {
            location.address(AddressKind::ForsTree {
                keypair,
                height,
                index,
            })
        }));
    }
    hash.hash(
        location.address(AddressKind::ForsRoots { keypair }),
        &[&roots],
    )
}

fn xmss_root(hash: &TweakHash, location: Location, signature: &[u8], message: &[u8; N]) -> [u8; N] {
    let (chains, path) = signature.split_at(WOTS_TW_CHAINS_SIZE);
    let leaf = wots_tw_root(hash, location, chains, message);
    merkle_root(hash, leaf, location.leaf, path, |height, index| {
        location.address(AddressKind::XmssTree { height, index })
    })
}

fn wots_tw_root(
    hash: &TweakHash,
    location: Location,
    signature: &[u8],
    message: &[u8; N],
) -> [u8; N] {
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

    let keypair = location.leaf;
    let mut tips = [0; WOTS_TW_CHAINS_SIZE];
    for (chain, ((value, tip), start)) in signature
        .chunks_exact(N)
        .zip(tips.chunks_exact_mut(N))
        .zip(digits)
        .enumerate()
    {
        tip.copy_from_slice(value);
        for step in start..WOTS_TW_CHAIN_MAX {
            let address = location.address(AddressKind::WotsTwHash {
                keypair,
                chain: chain as u32,
                hash: step,
            });
            let node = hash.hash(address, &[tip]);
            tip.copy_from_slice(&node);
        }
    }
    hash.hash(
        location.address(AddressKind::WotsTwPk { keypair }),
        &[&tips],
    )
}

/// Extract `width` bits, most significant bit first, from a complete digit.
fn digit(bytes: &[u8], width: usize, index: usize) -> u32 {
    let start = width * index;
    (start..start + width).fold(0, |value, bit| {
        (value << 1) | u32::from((bytes[bit / 8] >> (7 - bit % 8)) & 1)
    })
}

fn merkle_root(
    hash: &TweakHash,
    mut node: [u8; N],
    mut index: u32,
    path: &[u8],
    address: impl Fn(u32, u32) -> Address,
) -> [u8; N] {
    for (level, sibling) in path.chunks_exact(N).enumerate() {
        let parent = address(level as u32 + 1, index >> 1);
        node = if index & 1 == 0 {
            hash.hash(parent, &[&node, sibling])
        } else {
            hash.hash(parent, &[sibling, &node])
        };
        index >>= 1;
    }
    node
}
