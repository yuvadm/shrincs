# Fuzzing `shrincs`

This standalone package is excluded from the published `shrincs` crate (via
`Cargo.toml`'s `include` whitelist) and adds no dependencies to the `no_std`
library.

## 1. Pure-Rust structure-aware fuzzer

Runs seeded raw-byte, wire-boundary, non-canonical `leaf_index`, corpus
mutation, and WOTS+C constant-sum fuzzing against `shrincs::verify` with
integer overflow checks enabled even in `--release`:

```sh
cargo run --release --manifest-path fuzz/Cargo.toml --bin fuzz_verify -- --iters 10000
```

## 2. Differential fuzzer against `shrincs-bip`

Builds the streaming `verify_oracle` binary and verifies exact byte-for-byte
agreement between Rust (`keygen`, `sign`, `verify`) and Python `impl/shrincs.py`
across random valid keys/signatures, mutations, indicator length boundaries,
non-canonical `leaf_index` boundaries, and counter-ground stateful signatures:

```sh
python3 fuzz/diff_fuzz.py /path/to/shrincs-bip --valid 20 --adversarial 300
```

Pass `--export-invalid path.csv` to export cross-verified negative test vectors.
