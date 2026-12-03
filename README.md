# shrincs

Rust scaffold for SHRINCS (Shrunken SPHINCS), a draft hash-based signature
scheme that combines compact stateful signatures with a stateless signing path.

**This crate is not ready for use.** It has internal stateless and stateful
verification and deterministic key generation, but no public API or signing.

## Implementation plan

The upstream [draft specification] and [Python reference] are pinned here to the
revision reviewed when preparing this crate. The Python code is an executable
reference and test-vector generator, not production signing code.

- Address serialization and structural parsing of public keys and signatures
  are in place, with tests for the draft encodings and malformed lengths and indices.
- Stateless verification (FORS and WOTS-TW/XMSS hypertree recovery) accepts the
  upstream fixture and rejects mutations to the message, context, key, or signature.
- Stateful verification (WOTS+C and FXMSS root recovery) is checked against
  balanced and unbalanced reference signatures, including a depth-255 path.
- Deterministic key generation matches the upstream vectors. Balanced-tree
  generation is capped at depth 10 to bound work; this does not limit verification.
- Additional Python interoperability fixtures cover binary messages and
  contexts, the maximum context length, a two-byte leaf index, and stateless
  fallback. The next API milestone is a verification-only interface.
- Design stateful signing around durable, rollback-resistant state updates
  before exposing it. The Python reference does not manage signing state; see
  the upstream [state management guide].

[draft specification]: https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md
[Python reference]: https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/impl/shrincs.py
[state management guide]: https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/docs/state.md

## Release checks

```sh
cargo fmt --check
cargo test --locked
cargo publish --dry-run --locked
```
