# shrincs

Rust scaffold for SHRINCS (Shrunken SPHINCS), a draft hash-based signature
scheme that combines compact stateful signatures with a stateless signing path.

**This crate is not a usable SHRINCS implementation yet.** It has an internal
stateless verifier, but no public API, stateful verification, key generation,
or signing.

## Implementation plan

The upstream [draft specification] and [Python reference] are pinned here to the
revision reviewed when preparing this crate. The Python code is an executable
reference and test-vector generator, not production signing code.

- Address serialization and structural parsing of public keys and signatures
  are in place, with tests for the draft encodings and malformed lengths and indices.
- Stateless verification (FORS and WOTS-TW/XMSS hypertree recovery) accepts the
  upstream fixture and rejects mutations to the message, context, key, or signature.
- Add the stateful verification path and key generation against the same draft
  revision before defining a public API.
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
