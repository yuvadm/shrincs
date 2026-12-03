//! Verification for the draft SHRINCS hash-based signature scheme.
//!
//! This experimental crate supports both stateless and stateful signatures via
//! [`verify`]. The draft and this API may change. Key generation and signing
//! are not exposed.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod address;
#[allow(dead_code)] // Key generation is intentionally not public yet.
mod keygen;
mod params;
mod stateful;
mod stateless;
mod tweak;
mod verify;
mod wire;

pub use verify::verify;

#[cfg(test)]
mod reference_tests;
