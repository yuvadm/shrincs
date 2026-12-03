//! Scaffold for a Rust implementation of the draft SHRINCS signature scheme.
//!
//! This crate has internal verification and deterministic key generation, but
//! no public API or signing.

#![forbid(unsafe_code)]

// Keep the implementation internal until the public API is defined.
#[allow(dead_code)]
mod address;
#[allow(dead_code)]
mod keygen;
#[allow(dead_code)]
mod params;
#[allow(dead_code)]
mod stateful;
#[allow(dead_code)]
mod stateless;
#[allow(dead_code)]
mod tweak;
#[allow(dead_code)]
mod verify;
#[allow(dead_code)]
mod wire;

#[cfg(test)]
mod reference_tests;
