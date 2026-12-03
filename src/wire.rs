//! Borrowed wire views. Successful parsing does not imply a valid signature.

use crate::params::{
    FXMSS_HEIGHT, FXMSS_INDEX_BITS, N, PUBLIC_KEY_SIZE, SPHX_SIGNATURE_SIZE, WOTS_C_SIGNATURE_SIZE,
};

pub(crate) struct PublicKey<'a> {
    pub(crate) seed: &'a [u8; N],
    pub(crate) stateless_root: &'a [u8; N],
    pub(crate) stateful_root: &'a [u8; N],
}

impl<'a> PublicKey<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let bytes: &[u8; PUBLIC_KEY_SIZE] = bytes.try_into().ok()?;
        let (seed, rest) = bytes.split_first_chunk()?;
        let (stateless_root, rest) = rest.split_first_chunk()?;
        Some(Self {
            seed,
            stateless_root,
            stateful_root: rest.try_into().ok()?,
        })
    }
}

pub(crate) enum Signature<'a> {
    /// The SPHX signature without the leading SHRINCS indicator.
    Stateless(&'a [u8; SPHX_SIGNATURE_SIZE]),
    Stateful(StatefulSignature<'a>),
}

pub(crate) struct StatefulSignature<'a> {
    pub(crate) randomizer: &'a [u8; N],
    pub(crate) leaf_height: u8,
    pub(crate) leaf_index: u64,
    /// WOTS+C counter and chain values, followed by the FXMSS authentication path.
    pub(crate) fxmss: &'a [u8],
}

impl<'a> Signature<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&leaf_height, payload) = bytes.split_first()?;
        if leaf_height == FXMSS_HEIGHT {
            return Some(Self::Stateless(payload.try_into().ok()?));
        }

        let leaf_depth = u32::from(FXMSS_HEIGHT - leaf_height);
        let index_size = leaf_depth.min(FXMSS_INDEX_BITS).div_ceil(8) as usize;
        let (randomizer, rest) = payload.split_first_chunk()?;
        let (index, fxmss) = rest.split_at_checked(index_size)?;
        if fxmss.len() != WOTS_C_SIGNATURE_SIZE + leaf_depth as usize * N {
            return None;
        }

        let mut padded_index = [0; (FXMSS_INDEX_BITS / 8) as usize];
        let start = padded_index.len() - index_size;
        padded_index[start..].copy_from_slice(index);
        let leaf_index = u64::from_be_bytes(padded_index);
        // At depth 64 or deeper every encoded index fits. Don't shift by 64.
        if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (1u64 << leaf_depth) {
            return None;
        }

        Some(Self::Stateful(StatefulSignature {
            randomizer,
            leaf_height,
            leaf_index,
            fxmss,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{PublicKey, Signature};
    use std::vec;

    #[test]
    fn public_key_splits_three_fields_and_requires_exact_length() {
        let mut bytes = [0; 49];
        bytes[..16].fill(1);
        bytes[16..32].fill(2);
        bytes[32..48].fill(3);
        let key = PublicKey::parse(&bytes[..48]).expect("48-byte key");
        assert_eq!(key.seed, &[1; 16]);
        assert_eq!(key.stateless_root, &[2; 16]);
        assert_eq!(key.stateful_root, &[3; 16]);
        for len in (0..48).chain([49]) {
            assert!(PublicKey::parse(&bytes[..len]).is_none());
        }
    }

    #[test]
    fn stateless_signature_requires_indicator_and_exact_length() {
        let mut bytes = [0xa5; 5778];
        bytes[0] = 0xff;
        assert!(Signature::parse(&[]).is_none());
        assert!(Signature::parse(&bytes[..1]).is_none());
        assert!(Signature::parse(&bytes[..5776]).is_none());
        assert!(Signature::parse(&bytes).is_none());
        let Some(Signature::Stateless(payload)) = Signature::parse(&bytes[..5777]) else {
            panic!("expected a stateless signature");
        };
        assert_eq!(payload[..], bytes[1..5777]);
        bytes[0] = 0xfe;
        assert!(Signature::parse(&bytes[..5777]).is_none());
    }

    #[test]
    fn stateful_signatures_require_exact_length_at_every_depth() {
        for depth in 1u8..=255 {
            let width = usize::from(depth.min(64).div_ceil(8));
            let size = 17 + width + 514 + 16 * usize::from(depth);
            let mut bytes = vec![0xa5; size + 1];
            bytes[0] = 255 - depth;
            bytes[17..17 + width].fill(0);
            bytes[16 + width] = 1;
            let Some(Signature::Stateful(sig)) = Signature::parse(&bytes[..size]) else {
                panic!("expected a stateful signature at depth {depth}");
            };
            assert_eq!(sig.leaf_height, 255 - depth);
            assert_eq!(sig.leaf_index, 1);
            assert_eq!(sig.randomizer, &[0xa5; 16]);
            assert_eq!(sig.fxmss, &bytes[17 + width..size]);
            assert!(
                Signature::parse(&bytes[..size - 1]).is_none(),
                "depth {depth}"
            );
            assert!(Signature::parse(&bytes).is_none(), "depth {depth}");
            // Short buffers that end before the randomizer or leaf index is complete.
            assert!(Signature::parse(&bytes[..16]).is_none());
            assert!(Signature::parse(&bytes[..16 + width]).is_none());
        }
    }

    #[test]
    fn stateful_index_must_fit_the_leaf_depth() {
        for depth in 1u8..64 {
            let width = usize::from(depth.div_ceil(8));
            let mut bytes = vec![0; 17 + width + 514 + 16 * usize::from(depth)];
            bytes[0] = 255 - depth;
            let highest = (1u64 << depth) - 1;
            bytes[17..17 + width].copy_from_slice(&highest.to_be_bytes()[8 - width..]);
            let Some(Signature::Stateful(sig)) = Signature::parse(&bytes) else {
                panic!("expected the maximum index to fit at depth {depth}");
            };
            assert_eq!(sig.leaf_index, highest);
            if depth % 8 != 0 {
                bytes[17..17 + width].copy_from_slice(&(highest + 1).to_be_bytes()[8 - width..]);
                assert!(Signature::parse(&bytes).is_none(), "depth {depth}");
            }
        }
    }

    #[test]
    fn stateful_index_accepts_all_64_bits_at_or_above_depth_64() {
        for depth in [64u8, 65, 255] {
            let mut bytes = vec![0; 25 + 514 + 16 * usize::from(depth)];
            bytes[0] = 255 - depth;
            bytes[17..25].fill(0xff);
            let Some(Signature::Stateful(sig)) = Signature::parse(&bytes) else {
                panic!("64-bit index must fit at depth {depth}");
            };
            assert_eq!(sig.leaf_index, u64::MAX);
        }
    }
}
