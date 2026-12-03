//! Scaffold for a Rust implementation of the draft SHRINCS signature scheme.
//!
//! This crate has internal stateful and stateless verification, but no public
//! API, key generation, or signing.

#![forbid(unsafe_code)]

// Verification stays internal until the public API is defined.
#[allow(dead_code)]
mod address;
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
