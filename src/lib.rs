//! Scaffold for a Rust implementation of the draft SHRINCS signature scheme.
//!
//! This crate has no public API. It contains an internal stateless verifier but
//! cannot verify stateful signatures, generate keys, or sign messages yet.

#![forbid(unsafe_code)]

// Internal building blocks; the verifier will be their first caller.
#[allow(dead_code)]
mod address;
#[allow(dead_code)]
mod params;
#[allow(dead_code)]
mod stateless;
#[allow(dead_code)]
mod tweak;
#[allow(dead_code)]
mod wire;

#[cfg(test)]
mod reference_tests;
