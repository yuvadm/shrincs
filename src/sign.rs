//! Top-level SHRINCS signing (stateful FXMSS and stateless SLH-DSA fallback).

use core::fmt;
use core::ops::Deref;

use crate::error::Error;
use crate::keygen::TreeStructure;
use crate::params::{
    DEFAULT_MAX_BALANCED_DEPTH, FXMSS_HEIGHT, FXMSS_INDEX_BITS, N, SECRET_KEY_SIZE,
    STATELESS_SIGNATURE_SIZE,
};
use crate::verify::context_header;
use crate::{stateful, stateless};

/// A stack-allocated serialized SHRINCS signature (stateful or stateless).
///
/// Stateful signatures range from [`crate::STATEFUL_SIGNATURE_MIN_SIZE`] (548)
/// to [`crate::STATEFUL_SIGNATURE_MAX_SIZE`] (4619) bytes; stateless signatures
/// are always [`STATELESS_SIGNATURE_SIZE`] (5777) bytes.
#[derive(Clone)]
pub struct Signature {
    bytes: [u8; STATELESS_SIGNATURE_SIZE],
    len: usize,
}

impl Signature {
    /// Returns the serialized signature bytes, including the leading indicator byte.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns the serialized byte length of this signature.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the signature is empty (always `false` for valid signatures).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if this signature was created on the stateful FXMSS path.
    pub fn is_stateful(&self) -> bool {
        self.len > 0 && self.bytes[0] < FXMSS_HEIGHT
    }

    /// Returns `true` if this signature was created on the stateless SLH-DSA path.
    pub fn is_stateless(&self) -> bool {
        self.len == STATELESS_SIGNATURE_SIZE && self.bytes[0] == FXMSS_HEIGHT
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Deref for Signature {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Signature {}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("len", &self.len)
            .field("stateful", &self.is_stateful())
            .finish()
    }
}

fn select_leaf(tree: TreeStructure, state_ctr: Option<u64>) -> Option<(u64, u8)> {
    let ctr = state_ctr?;
    if tree.depth() == 0 {
        return None;
    }
    if !tree.is_balanced() {
        let depth = u64::from(tree.depth());
        if ctr == depth {
            Some((0, FXMSS_HEIGHT - tree.depth()))
        } else if ctr < depth {
            Some((1, FXMSS_HEIGHT - 1 - ctr as u8))
        } else {
            None
        }
    } else if u32::from(tree.depth()) >= FXMSS_INDEX_BITS || ctr < (1u64 << tree.depth()) {
        Some((ctr, FXMSS_HEIGHT - tree.depth()))
    } else {
        None
    }
}

/// Signs `message` and `context` with `secret_key`, enforcing
/// [`DEFAULT_MAX_BALANCED_DEPTH`] for stateful balanced trees.
///
/// When `state_ctr` selects an unused leaf in the key's FXMSS tree, this
/// produces a compact stateful signature (ignoring `opt_rand`). Otherwise
/// (including `state_ctr == None`, exhausted counters, or depth-0 keys), it
/// falls back to the stateless SLH-DSA path, using `opt_rand` for hedged
/// signing or `pk_seed` for deterministic signing when `opt_rand` is `None`.
///
/// # Security
///
/// - **Stateful counter contract:** Callers using stateful signing **must**
///   never reuse a `state_ctr` under the same key to sign different
///   `(message, context)` pairs. Atomically reserve the counter and persist the
///   updated state (or an exhaustion record before the final usable counter) to
///   durable, rollback-resistant storage **before** calling `sign`. **Never**
///   reclaim or reuse a reserved counter if signing returns an error or is
///   interrupted. Pass `None` (stateless signing) whenever state is unavailable
///   or uncertain.
/// - **Hedged stateless signing:** For stateless signing, passing 16 bytes from
///   a CSPRNG in `opt_rand` (hedged mode) is recommended to harden against
///   fault attacks.
/// - **Secret memory and side channels:** This function does **not** erase
///   secret intermediates from stack memory (including key-derived HMAC
///   buffers, WOTS/FORS preimages, and SHA-256 hash state) and is not hardened
///   against timing or other side-channel attacks.
pub fn sign(
    message: &[u8],
    context: &[u8],
    secret_key: &[u8; SECRET_KEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; N]>,
) -> Result<Signature, Error> {
    sign_with_max_balanced_depth(
        message,
        context,
        secret_key,
        state_ctr,
        opt_rand,
        DEFAULT_MAX_BALANCED_DEPTH,
    )
}

/// Signs `message` and `context` with an explicit `max_balanced_depth` work cap
/// for stateful BXMSS authentication-path generation.
///
/// The stateless path does not traverse the BXMSS tree, so `max_balanced_depth`
/// is only checked when `state_ctr` selects a stateful balanced leaf.
///
/// # Security
///
/// - **Stateful counter contract:** Callers using stateful signing **must**
///   never reuse a `state_ctr` under the same key to sign different
///   `(message, context)` pairs. Atomically reserve the counter and persist the
///   updated state (or an exhaustion record before the final usable counter) to
///   durable, rollback-resistant storage **before** calling
///   `sign_with_max_balanced_depth`. **Never** reclaim or reuse a reserved
///   counter if signing returns an error (such as [`Error::BalancedDepthLimit`]
///   or [`Error::WotsCGrindExhausted`]) or is interrupted. Pass `None`
///   (stateless signing) whenever state is unavailable or uncertain.
/// - **Hedged stateless signing:** For stateless signing, passing 16 bytes from
///   a CSPRNG in `opt_rand` (hedged mode) is recommended to harden against
///   fault attacks.
/// - **Secret memory and side channels:** This function does **not** erase
///   secret intermediates from stack memory (including key-derived HMAC
///   buffers, WOTS/FORS preimages, and SHA-256 hash state) and is not hardened
///   against timing or other side-channel attacks.
pub fn sign_with_max_balanced_depth(
    message: &[u8],
    context: &[u8],
    secret_key: &[u8; SECRET_KEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; N]>,
    max_balanced_depth: u8,
) -> Result<Signature, Error> {
    let header = context_header(message, context)?;

    let sk_seed: &[u8; N] = secret_key[0..N].try_into().unwrap();
    let sk_prf: &[u8; N] = secret_key[N..2 * N].try_into().unwrap();
    let pk_seed: &[u8; N] = secret_key[2 * N..3 * N].try_into().unwrap();
    let sl_root: &[u8; N] = secret_key[3 * N..4 * N].try_into().unwrap();
    let sf_structure: [u8; 2] = [secret_key[4 * N], secret_key[4 * N + 1]];
    let sf_root: &[u8; N] = secret_key[4 * N + 2..5 * N + 2].try_into().unwrap();

    let tree = TreeStructure::from_bytes(sf_structure)?;
    let mut bytes = [0u8; STATELESS_SIGNATURE_SIZE];

    let Some((leaf_index, leaf_height)) = select_leaf(tree, state_ctr) else {
        stateless::sign_into(
            &mut bytes, sk_seed, sk_prf, pk_seed, sl_root, sf_root, header, context, message,
            opt_rand,
        );
        return Ok(Signature {
            bytes,
            len: STATELESS_SIGNATURE_SIZE,
        });
    };

    tree.check_balanced_limit(max_balanced_depth)?;
    let len = stateful::sign_into(
        &mut bytes,
        sk_seed,
        sk_prf,
        pk_seed,
        sl_root,
        sf_root,
        tree,
        leaf_index,
        leaf_height,
        header,
        context,
        message,
    )?;
    Ok(Signature { bytes, len })
}
