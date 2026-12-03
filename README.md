# shrincs

Rust scaffold for SHRINCS (Shrunken SPHINCS), a draft hash-based signature
scheme that combines compact stateful signatures with a stateless signing path.

**This crate is not a usable SHRINCS implementation yet.** The internal code
encodes addresses, parses wire formats, and derives stateless message digests.
It has no public API and cannot generate keys, sign, or verify.

## Implementation plan

The upstream [draft specification] and [Python reference] are pinned here to the
revision reviewed when preparing this crate. The Python code is an executable
reference and test-vector generator, not production signing code.

- Address serialization and structural parsing of public keys and signatures
  are in place, with tests for the draft encodings and malformed lengths and indices.
- Stateless digest derivation is tested against the Python reference. Next,
  port FORS, WOTS-TW/XMSS, and hypertree verification and check the full stateless
  signature against the upstream fixture.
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
