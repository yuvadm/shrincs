# shrincs

Experimental Rust verifier for SHRINCS (Shrunken SPHINCS), a draft hash-based signature
scheme that combines compact stateful signatures with a stateless signing path.

**Experimental; not for production use.** The current public API verifies both
stateless and stateful signatures. Key generation and signing are not exposed.

## Usage

Given a public key and signature from a compatible SHRINCS implementation,
read their raw bytes and verify the exact message that was signed:

```rust
use std::{fs, io, process::ExitCode};

fn main() -> io::Result<ExitCode> {
    let message = fs::read("message.bin")?;
    let signature = fs::read("signature.bin")?;
    let public_key = fs::read("public-key.bin")?;
    let context = b""; // Use the same context that was supplied when signing.

    if shrincs::verify(&message, &signature, context, &public_key) {
        println!("Signature is valid");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("Signature is invalid");
        Ok(ExitCode::FAILURE)
    }
}
```

Use the 48-byte public key and the full signature, including its leading
indicator byte. Decode hex or Base64 first if your inputs are text-encoded.
Verification returns `false` for malformed inputs or invalid signatures and
requires no signing state.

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
  fallback.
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
