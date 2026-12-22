//! OS-randomized key generation and signing with verification before release.

use crate::{Error, Keypair, PUBLIC_KEY_SIZE, SEED_SIZE, Signature, TreeStructure, params::N};
use zeroize::Zeroizing;

#[derive(Debug)]
pub enum SigningError {
    Randomness(getrandom::Error),
    StateUnavailable,
    InvalidCounter,
    VerificationFailed,
    Scheme(Error),
}

pub fn keygen(tree: TreeStructure) -> Result<Keypair, SigningError> {
    let mut seed = Zeroizing::new([0; SEED_SIZE]);
    getrandom::fill(&mut seed[..]).map_err(SigningError::Randomness)?;
    crate::keygen(&seed, tree).map_err(SigningError::Scheme)
}

/// Serialize reservations across all signers for this key. Commit the next
/// counter or exhaustion marker to rollback-resistant storage before returning
/// `Some(counter)`. Never reclaim a reservation, even on error. Return `None`
/// on exhaustion and `Err` for uncertain or failed reservations. The signer
/// checks the counter range but cannot detect reuse.
pub trait CounterStore {
    fn reserve(
        &mut self,
        public: &[u8; PUBLIC_KEY_SIZE],
        capacity: u128,
    ) -> Result<Option<u64>, SigningError>;
}

/// Pass `None` to sign statelessly with fresh randomness.
pub fn sign(
    message: &[u8],
    context: &[u8],
    keys: &Keypair,
    store: Option<&mut dyn CounterStore>,
) -> Result<Signature, SigningError> {
    crate::verify::context_header(message, context).map_err(SigningError::Scheme)?;
    let public = crate::pubkey_from_seckey(&keys.secret);
    if public != keys.public {
        return Err(SigningError::VerificationFailed);
    }
    let tree = TreeStructure::from_bytes([keys.secret[4 * N], keys.secret[4 * N + 1]])
        .map_err(SigningError::Scheme)?;
    let capacity = tree.stateful_capacity();
    let counter = match store {
        Some(store) if capacity > 0 => store.reserve(&public, capacity)?,
        _ => None,
    };
    if counter.is_some_and(|c| u128::from(c) >= capacity) {
        return Err(SigningError::InvalidCounter);
    }
    let mut rand = [0; N];
    if counter.is_none() {
        getrandom::fill(&mut rand).map_err(SigningError::Randomness)?;
    }
    let signature = crate::sign(message, context, &keys.secret, counter, Some(&rand))
        .map_err(SigningError::Scheme)?;
    if !crate::verify(message, &signature, context, &public) {
        return Err(SigningError::VerificationFailed);
    }
    Ok(signature)
}
