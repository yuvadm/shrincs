//! Draft parameters needed to compute wire sizes.

pub(crate) const N: usize = 16;
pub(crate) const KEYGEN_SEED_SIZE: usize = 3 * N;
pub(crate) const PUBLIC_KEY_SIZE: usize = 3 * N;
pub(crate) const SECRET_KEY_SIZE: usize = 5 * N + 2;
pub(crate) const FXMSS_HEIGHT: u8 = 255;
pub(crate) const FXMSS_INDEX_BITS: u32 = u64::BITS;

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
