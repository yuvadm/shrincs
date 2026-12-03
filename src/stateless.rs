//! Message digest and tree selection for the stateless verification path.

use sha2::{Digest, Sha256};

use crate::params::{FORS_DIGEST_SIZE, N, SPHX_LEAF_INDEX_BITS, SPHX_TREE_INDEX_BITS};
use crate::wire::PublicKey;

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
