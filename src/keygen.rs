//! Deterministic key derivation from a caller-supplied seed.

use crate::address::{Address, AddressKind};
use crate::params::{
    FXMSS_HEIGHT, FXMSS_INDEX_BITS, KEYGEN_SEED_SIZE, N, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE,
    SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT, WOTS_C_CHAIN_MAX, WOTS_C_CHAINS_SIZE, WOTS_TW_CHAIN_MAX,
    WOTS_TW_CHAINS_SIZE,
};
use crate::tweak::TweakHash;

// Local work limit: at most 1024 WOTS+C leaves, rather than the draft's 2^64.
const MAX_BALANCED_DEPTH: u8 = 10;
const XMSS_TOP_LAYER: u8 = (SPHX_LAYER_COUNT - 1) as u8;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeygenError {
    InvalidStructure,
    BalancedDepthLimit,
}

pub(crate) struct Keypair {
    pub(crate) secret: [u8; SECRET_KEY_SIZE],
    pub(crate) public: [u8; PUBLIC_KEY_SIZE],
}

#[derive(Clone, Copy)]
struct Structure {
    balanced: bool,
    depth: u8,
}

impl Structure {
    fn parse([shape, depth]: [u8; 2]) -> Result<Self, KeygenError> {
        let balanced = match shape {
            0 => false,
            1 if u32::from(depth) > FXMSS_INDEX_BITS => return Err(KeygenError::InvalidStructure),
            1 if depth > MAX_BALANCED_DEPTH => return Err(KeygenError::BalancedDepthLimit),
            1 => true,
            _ => return Err(KeygenError::InvalidStructure),
        };
        Ok(Self { balanced, depth })
    }
}

/// The seed must come from a CSPRNG for non-test keys. This function does not
/// sample randomness or provide hardened secret storage.
pub(crate) fn derive(
    seed: &[u8; KEYGEN_SEED_SIZE],
    structure: [u8; 2],
) -> Result<Keypair, KeygenError> {
    let tree = Structure::parse(structure)?;
    let (secret_seed, _) = seed.split_first_chunk().unwrap();
    let (_, public_seed) = seed.split_last_chunk().unwrap();
    let hash = TweakHash::new(public_seed);
    let stateless = xmss_node(&hash, secret_seed, SPHX_XMSS_HEIGHT as u32, 0);
    let stateful = if tree.balanced {
        balanced_node(&hash, secret_seed, tree, FXMSS_HEIGHT, 0)
    } else {
        unbalanced_root(&hash, secret_seed, tree)
    };

    let mut secret = [0; SECRET_KEY_SIZE];
    secret[..KEYGEN_SEED_SIZE].copy_from_slice(seed);
    secret[3 * N..4 * N].copy_from_slice(&stateless);
    secret[4 * N..4 * N + 2].copy_from_slice(&structure);
    secret[4 * N + 2..].copy_from_slice(&stateful);
    let mut public = [0; PUBLIC_KEY_SIZE];
    public[..N].copy_from_slice(public_seed);
    public[N..2 * N].copy_from_slice(&stateless);
    public[2 * N..].copy_from_slice(&stateful);
    Ok(Keypair { secret, public })
}

fn xmss_node(hash: &TweakHash, seed: &[u8; N], height: u32, index: u32) -> [u8; N] {
    // Key generation needs only the top-layer XMSS tree (tree address zero).
    let address = |kind| Address {
        height: XMSS_TOP_LAYER,
        index: 0,
        kind,
    };
    if height == 0 {
        let keypair = index;
        let mut tips = [0; WOTS_TW_CHAINS_SIZE];
        for (i, tip) in tips.chunks_exact_mut(N).enumerate() {
            let chain = i as u32;
            let preimage = hash.hash(address(AddressKind::WotsTwPrf { keypair, chain }), &[seed]);
            tip.copy_from_slice(&hash.chain(preimage, 0, WOTS_TW_CHAIN_MAX, |step| {
                address(AddressKind::WotsTwHash {
                    keypair,
                    chain,
                    hash: step,
                })
            }));
        }
        return hash.hash(address(AddressKind::WotsTwPk { keypair }), &[&tips]);
    }
    let left = xmss_node(hash, seed, height - 1, 2 * index);
    let right = xmss_node(hash, seed, height - 1, 2 * index + 1);
    hash.hash(
        address(AddressKind::XmssTree { height, index }),
        &[&left, &right],
    )
}

fn balanced_node(
    hash: &TweakHash,
    seed: &[u8; N],
    tree: Structure,
    height: u8,
    index: u64,
) -> [u8; N] {
    if FXMSS_HEIGHT - height == tree.depth {
        return fxmss_leaf(hash, seed, tree, height, index);
    }
    let left = balanced_node(hash, seed, tree, height - 1, 2 * index);
    let right = balanced_node(hash, seed, tree, height - 1, 2 * index + 1);
    hash.hash(
        Address {
            height,
            index,
            kind: AddressKind::FxmssTree,
        },
        &[&left, &right],
    )
}

fn unbalanced_root(hash: &TweakHash, seed: &[u8; N], tree: Structure) -> [u8; N] {
    // Climb the left spine from its bottom leaf. Every right child is a leaf.
    let bottom = FXMSS_HEIGHT - tree.depth;
    let mut node = fxmss_leaf(hash, seed, tree, bottom, 0);
    for child_height in bottom..FXMSS_HEIGHT {
        let sibling = fxmss_leaf(hash, seed, tree, child_height, 1);
        let parent = Address {
            height: child_height + 1,
            index: 0,
            kind: AddressKind::FxmssTree,
        };
        node = hash.hash(parent, &[&node, &sibling]);
    }
    node
}

fn fxmss_leaf(
    hash: &TweakHash,
    seed: &[u8; N],
    tree: Structure,
    height: u8,
    index: u64,
) -> [u8; N] {
    let address = |kind| Address {
        height,
        index,
        kind,
    };
    let mut tips = [0; WOTS_C_CHAINS_SIZE];
    for (i, tip) in tips.chunks_exact_mut(N).enumerate() {
        let chain = i as u32;
        let prf = address(AddressKind::WotsCPrf {
            balanced: tree.balanced,
            depth: tree.depth,
            chain,
        });
        let preimage = hash.hash(prf, &[seed]);
        tip.copy_from_slice(&hash.chain(preimage, 0, WOTS_C_CHAIN_MAX, |step| {
            address(AddressKind::WotsCHash { chain, hash: step })
        }));
    }
    hash.hash(address(AddressKind::WotsCPk), &[&tips])
}
