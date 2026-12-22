//! Deterministic SHRINCS key generation and FXMSS tree structure helpers.

use core::fmt;
use zeroize::Zeroize;

use crate::address::{Address, AddressKind};
use crate::error::Error;
use crate::params::{
    DEFAULT_MAX_BALANCED_DEPTH, FXMSS_HEIGHT, FXMSS_INDEX_BITS, FXMSS_SHAPE_BALANCED,
    FXMSS_SHAPE_UNBALANCED, N, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SEED_SIZE, SPHX_LAYER_COUNT,
    SPHX_XMSS_HEIGHT, WOTS_C_CHAIN_MAX, WOTS_C_CHAINS_SIZE, WOTS_TW_CHAIN_MAX, WOTS_TW_CHAINS_SIZE,
};
use crate::tweak::TweakHash;

const XMSS_TOP_LAYER: u8 = (SPHX_LAYER_COUNT - 1) as u8;

/// Shape and depth of the stateful FXMSS tree encoded in a SHRINCS secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeStructure {
    /// Left-leaning unbalanced tree (UXMSS) of depth `0..=255`.
    ///
    /// Produces minimal signatures for the first few uses (`depth + 1` total
    /// signatures for `depth >= 1`; `0` for `depth == 0`).
    Unbalanced { depth: u8 },
    /// Balanced binary tree (BXMSS) of depth `0..=64`.
    ///
    /// Produces fixed-size stateful signatures (`2^depth` total signatures for
    /// `depth >= 1`; `0` for `depth == 0`).
    Balanced { depth: u8 },
}

impl TreeStructure {
    /// Parses a 2-byte encoded FXMSS structure (`[shape, depth]`).
    ///
    /// Returns [`Error::InvalidStructure`] for reserved shape bytes (`>= 2`) or
    /// balanced depths greater than 64.
    pub fn from_bytes([shape, depth]: [u8; 2]) -> Result<Self, Error> {
        match shape {
            FXMSS_SHAPE_UNBALANCED => Ok(Self::Unbalanced { depth }),
            FXMSS_SHAPE_BALANCED if u32::from(depth) <= FXMSS_INDEX_BITS => {
                Ok(Self::Balanced { depth })
            }
            _ => Err(Error::InvalidStructure),
        }
    }

    /// Encodes the structure as `[shape, depth]`.
    pub const fn to_bytes(self) -> [u8; 2] {
        match self {
            Self::Unbalanced { depth } => [FXMSS_SHAPE_UNBALANCED, depth],
            Self::Balanced { depth } => [FXMSS_SHAPE_BALANCED, depth],
        }
    }

    /// Returns the number of stateful signatures supported by this tree.
    ///
    /// A depth-0 tree holds no usable stateful leaves and returns `0`.
    pub const fn stateful_capacity(self) -> u128 {
        match self {
            Self::Unbalanced { depth: 0 } | Self::Balanced { depth: 0 } => 0,
            Self::Unbalanced { depth } => depth as u128 + 1,
            Self::Balanced { depth } if (depth as u32) <= FXMSS_INDEX_BITS => 1u128 << depth,
            Self::Balanced { .. } => 0,
        }
    }

    /// Check a caller-selected FXMSS leaf budget before key generation or signing.
    /// Depth zero still constructs one root leaf.
    pub fn within_leaf_budget(self, max_leaves: u128) -> bool {
        self.validate().is_ok() && self.stateful_capacity().max(1) <= max_leaves
    }

    pub(crate) const fn is_balanced(self) -> bool {
        matches!(self, Self::Balanced { .. })
    }

    pub(crate) const fn depth(self) -> u8 {
        match self {
            Self::Unbalanced { depth } | Self::Balanced { depth } => depth,
        }
    }

    pub(crate) fn validate(self) -> Result<Self, Error> {
        if self.is_balanced() && u32::from(self.depth()) > FXMSS_INDEX_BITS {
            return Err(Error::InvalidStructure);
        }
        Ok(self)
    }

    pub(crate) fn check_balanced_limit(self, max_balanced_depth: u8) -> Result<(), Error> {
        if self.is_balanced() && self.depth() > max_balanced_depth {
            return Err(Error::BalancedDepthLimit);
        }
        Ok(())
    }
}

/// A serialized SHRINCS key pair (`secret`: 82 bytes, `public`: 48 bytes).
pub struct Keypair {
    /// Serialized 82-byte SHRINCS secret key.
    pub secret: [u8; SECRET_KEY_SIZE],
    /// Serialized 48-byte SHRINCS public key.
    pub public: [u8; PUBLIC_KEY_SIZE],
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("secret", &"[REDACTED]")
            .field("public", &self.public)
            .finish()
    }
}

/// Extracts the 48-byte SHRINCS public key from an 82-byte serialized secret key.
pub fn pubkey_from_seckey(secret_key: &[u8; SECRET_KEY_SIZE]) -> [u8; PUBLIC_KEY_SIZE] {
    let mut public = [0u8; PUBLIC_KEY_SIZE];
    public[..2 * N].copy_from_slice(&secret_key[2 * N..4 * N]);
    public[2 * N..].copy_from_slice(&secret_key[4 * N + 2..]);
    public
}

/// Derives a SHRINCS key pair from a 48-byte `seed` and FXMSS `structure`,
/// enforcing [`DEFAULT_MAX_BALANCED_DEPTH`].
///
/// The seed must come from a CSPRNG for non-test keys. This function does not
/// sample randomness or provide side-channel hardening. Stack erasure is best effort.
pub fn keygen(seed: &[u8; SEED_SIZE], structure: TreeStructure) -> Result<Keypair, Error> {
    keygen_with_max_balanced_depth(seed, structure, DEFAULT_MAX_BALANCED_DEPTH)
}

/// Derives a SHRINCS key pair with an explicit `max_balanced_depth` work cap.
///
/// Computing a balanced (BXMSS) tree of depth `d` requires `2^d` WOTS+C public
/// key generations; choose `max_balanced_depth` accordingly to prevent DoS.
///
/// The seed must come from a CSPRNG for non-test keys. This function does not
/// sample randomness or provide side-channel hardening. Stack erasure is best effort.
pub fn keygen_with_max_balanced_depth(
    seed: &[u8; SEED_SIZE],
    structure: TreeStructure,
    max_balanced_depth: u8,
) -> Result<Keypair, Error> {
    let tree = structure.validate()?;
    tree.check_balanced_limit(max_balanced_depth)?;

    let (secret_seed, _) = seed.split_first_chunk().unwrap();
    let (_, public_seed) = seed.split_last_chunk().unwrap();
    let hash = TweakHash::new(public_seed);
    let stateless = xmss_node(
        &hash,
        secret_seed,
        XMSS_TOP_LAYER,
        0,
        SPHX_XMSS_HEIGHT as u32,
        0,
    );
    let stateful = if tree.is_balanced() {
        balanced_node(&hash, secret_seed, tree, FXMSS_HEIGHT, 0)
    } else {
        unbalanced_node(&hash, secret_seed, tree, FXMSS_HEIGHT)
    };

    let structure_bytes = tree.to_bytes();
    let mut secret = [0; SECRET_KEY_SIZE];
    secret[..SEED_SIZE].copy_from_slice(seed);
    secret[3 * N..4 * N].copy_from_slice(&stateless);
    secret[4 * N..4 * N + 2].copy_from_slice(&structure_bytes);
    secret[4 * N + 2..].copy_from_slice(&stateful);
    let public = pubkey_from_seckey(&secret);
    Ok(Keypair { secret, public })
}

pub(crate) fn xmss_node(
    hash: &TweakHash,
    seed: &[u8; N],
    layer: u8,
    tree_address: u64,
    height: u32,
    index: u32,
) -> [u8; N] {
    let address = |kind| Address {
        height: layer,
        index: tree_address,
        kind,
    };
    if height == 0 {
        let keypair = index;
        let mut tips = [0; WOTS_TW_CHAINS_SIZE];
        for (i, tip) in tips.chunks_exact_mut(N).enumerate() {
            let chain = i as u32;
            let preimage = zeroize::Zeroizing::new(
                hash.hash(address(AddressKind::WotsTwPrf { keypair, chain }), &[seed]),
            );
            tip.copy_from_slice(&hash.chain(*preimage, 0, WOTS_TW_CHAIN_MAX, |step| {
                address(AddressKind::WotsTwHash {
                    keypair,
                    chain,
                    hash: step,
                })
            }));
        }
        return hash.hash(address(AddressKind::WotsTwPk { keypair }), &[&tips]);
    }
    let left = xmss_node(hash, seed, layer, tree_address, height - 1, 2 * index);
    let right = xmss_node(hash, seed, layer, tree_address, height - 1, 2 * index + 1);
    hash.hash(
        address(AddressKind::XmssTree { height, index }),
        &[&left, &right],
    )
}

pub(crate) fn balanced_node(
    hash: &TweakHash,
    seed: &[u8; N],
    tree: TreeStructure,
    height: u8,
    index: u64,
) -> [u8; N] {
    if FXMSS_HEIGHT - height == tree.depth() {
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

/// Iteratively computes the left-spine node `(target_height, 0)` of a UXMSS tree.
pub(crate) fn unbalanced_node(
    hash: &TweakHash,
    seed: &[u8; N],
    tree: TreeStructure,
    target_height: u8,
) -> [u8; N] {
    let bottom = FXMSS_HEIGHT - tree.depth();
    debug_assert!(target_height >= bottom);
    let mut node = fxmss_leaf(hash, seed, tree, bottom, 0);
    for child_height in bottom..target_height {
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

pub(crate) fn fxmss_leaf(
    hash: &TweakHash,
    seed: &[u8; N],
    tree: TreeStructure,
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
            balanced: tree.is_balanced(),
            depth: tree.depth(),
            chain,
        });
        let preimage = zeroize::Zeroizing::new(hash.hash(prf, &[seed]));
        tip.copy_from_slice(&hash.chain(*preimage, 0, WOTS_C_CHAIN_MAX, |step| {
            address(AddressKind::WotsCHash { chain, hash: step })
        }));
    }
    hash.hash(address(AddressKind::WotsCPk), &[&tips])
}
