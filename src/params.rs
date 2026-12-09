//! SHRINCS parameters and derived wire sizes.

pub(crate) const N: usize = 16;

/// Size in bytes of a SHRINCS key-generation seed (`sk_seed || sk_prf || pk_seed`).
pub const SEED_SIZE: usize = 3 * N;
/// Size in bytes of a serialized SHRINCS public key (`pk_seed || sl_root || sf_root`).
pub const PUBLIC_KEY_SIZE: usize = 3 * N;
/// Size in bytes of a serialized SHRINCS secret key.
pub const SECRET_KEY_SIZE: usize = 5 * N + 2;
/// Maximum length in bytes of a SHRINCS signing/verification context.
pub const MAX_CONTEXT_SIZE: usize = 255;
/// Default maximum balanced (BXMSS) tree depth accepted by [`crate::keygen`] and
/// stateful [`crate::sign`] (at most `2^10 = 1024` WOTS+C leaves).
pub const DEFAULT_MAX_BALANCED_DEPTH: u8 = 10;

pub(crate) const FXMSS_HEIGHT: u8 = 255;
pub(crate) const FXMSS_INDEX_BITS: u32 = u64::BITS;
pub(crate) const FXMSS_SHAPE_UNBALANCED: u8 = 0;
pub(crate) const FXMSS_SHAPE_BALANCED: u8 = 1;
pub(crate) const MAX_MESSAGE_LEN: u64 = (1 << 61) - 384;

pub(crate) const WOTS_TW_CHAIN_BITS: usize = 4;
// WOTS-TW reads complete digits from an N-byte message.
const _: () = assert!((8 * N) % WOTS_TW_CHAIN_BITS == 0);
pub(crate) const WOTS_TW_CHAIN_COUNT1: usize = (8 * N).div_ceil(WOTS_TW_CHAIN_BITS);
pub(crate) const WOTS_TW_CHAIN_MAX: u32 = (1 << WOTS_TW_CHAIN_BITS) - 1;
pub(crate) const WOTS_TW_CHECKSUM_MAX: u32 = WOTS_TW_CHAIN_COUNT1 as u32 * WOTS_TW_CHAIN_MAX;
const WOTS_TW_CHECKSUM_BITS: usize = WOTS_TW_CHECKSUM_MAX.ilog2() as usize + 1;
pub(crate) const WOTS_TW_CHAIN_COUNT: usize =
    WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHECKSUM_BITS.div_ceil(WOTS_TW_CHAIN_BITS);
pub(crate) const WOTS_TW_CHAINS_SIZE: usize = N * WOTS_TW_CHAIN_COUNT;
pub(crate) const WOTS_C_CHAIN_BITS: usize = 4;
// Complete digits are required both for digest mapping and for the simplified sum.
const _: () = assert!((8 * N) % WOTS_C_CHAIN_BITS == 0);
pub(crate) const WOTS_C_CHAIN_COUNT: usize = (8 * N).div_ceil(WOTS_C_CHAIN_BITS);
pub(crate) const WOTS_C_CHAIN_MAX: u32 = (1 << WOTS_C_CHAIN_BITS) - 1;
pub(crate) const WOTS_C_CONSTANT_SUM: u32 =
    (WOTS_C_CHAIN_COUNT as u32 * WOTS_C_CHAIN_MAX).div_ceil(2);
pub(crate) const WOTS_C_CHAINS_SIZE: usize = N * WOTS_C_CHAIN_COUNT;
pub(crate) const WOTS_C_SIGNATURE_SIZE: usize = 2 + WOTS_C_CHAINS_SIZE;

/// Minimum size in bytes of a serialized stateful SHRINCS signature (depth 1).
pub const STATEFUL_SIGNATURE_MIN_SIZE: usize = 1 + N + 1 + WOTS_C_SIGNATURE_SIZE + N;
/// Maximum size in bytes of a serialized stateful SHRINCS signature (depth 255).
pub const STATEFUL_SIGNATURE_MAX_SIZE: usize =
    1 + N + 8 + WOTS_C_SIGNATURE_SIZE + FXMSS_HEIGHT as usize * N;

pub(crate) const SPHX_LAYER_COUNT: usize = 5;
pub(crate) const SPHX_XMSS_HEIGHT: usize = 9;
pub(crate) const SPHX_FORS_HEIGHT: usize = 13;
pub(crate) const SPHX_FORS_COUNT: usize = 10;
pub(crate) const FORS_DIGEST_SIZE: usize = (SPHX_FORS_COUNT * SPHX_FORS_HEIGHT).div_ceil(8);
// FORS reads complete digits and packs the tree number into the same u32 index.
const _: () = {
    assert!(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT <= 8 * FORS_DIGEST_SIZE);
    assert!(SPHX_FORS_HEIGHT < u32::BITS as usize);
    assert!(SPHX_FORS_COUNT as u64 <= ((u32::MAX as u64 + 1) >> SPHX_FORS_HEIGHT));
};
pub(crate) const SPHX_TREE_INDEX_BITS: usize = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1);
pub(crate) const SPHX_LEAF_INDEX_BITS: usize = SPHX_XMSS_HEIGHT;
pub(crate) const FORS_TREE_SIGNATURE_SIZE: usize = N * (SPHX_FORS_HEIGHT + 1);
pub(crate) const FORS_SIGNATURE_SIZE: usize = SPHX_FORS_COUNT * FORS_TREE_SIGNATURE_SIZE;
pub(crate) const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT;
pub(crate) const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
/// Size of the stateless payload, excluding the SHRINCS indicator.
pub(crate) const SPHX_SIGNATURE_SIZE: usize = N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;
/// Exact size in bytes of a serialized stateless SHRINCS signature.
pub const STATELESS_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE;

const _: () = assert!(STATEFUL_SIGNATURE_MAX_SIZE < STATELESS_SIGNATURE_SIZE);
