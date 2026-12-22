//! Experimental Rust implementation of the draft SHRINCS hash-based signature scheme.
//!
//! Supports key generation ([`keygen`]), stateful FXMSS and stateless SLH-DSA
//! signing ([`sign`]), public-key extraction ([`pubkey_from_seckey`]), and
//! verification ([`verify`]).
//!
//! This crate is `no_std`, requires no allocator, and uses `#![forbid(unsafe_code)]`.
//! It follows a draft specification and is not intended for production use:
//! callers are responsible for CSPRNG seed sampling and atomic, durable
//! stateful counter management. The optional `getrandom` feature provides OS
//! randomness. Stack erasure is best effort; there is no side-channel hardening.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod address;
mod error;
mod keygen;
mod params;
#[cfg(feature = "getrandom")]
pub mod randomized;
mod sign;
mod stateful;
mod stateless;
mod tweak;
mod verify;
mod wire;

pub use error::Error;
pub use keygen::{
    Keypair, TreeStructure, keygen, keygen_with_max_balanced_depth, pubkey_from_seckey,
};
pub use params::{
    DEFAULT_MAX_BALANCED_DEPTH, MAX_CONTEXT_SIZE, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SEED_SIZE,
    STATEFUL_SIGNATURE_MAX_SIZE, STATEFUL_SIGNATURE_MIN_SIZE, STATELESS_SIGNATURE_SIZE,
};
pub use sign::{Signature, sign, sign_with_max_balanced_depth};
pub use verify::verify;

#[cfg(test)]
mod reference_tests;
