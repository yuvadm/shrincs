//! Scaffold for a Rust implementation of the draft SHRINCS signature scheme.
//!
//! Version 0.0.1 has no public API and implements no cryptography. It cannot
//! generate keys, sign messages, or verify signatures.

#![forbid(unsafe_code)]

// Internal wire-format building blocks; the verifier will be their first caller.
#[allow(dead_code)]
mod address;
#[allow(dead_code)]
mod params;
#[allow(dead_code)]
mod wire;
