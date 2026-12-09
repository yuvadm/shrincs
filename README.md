# shrincs

Experimental Rust implementation of the [draft SHRINCS signature scheme][spec].
Supports key generation (`keygen`), stateful FXMSS and stateless SLH-DSA
signing (`sign`), public-key extraction (`pubkey_from_seckey`), and verification
(`verify`). It does not provide CSPRNG sampling, persistent state management,
or Bitcoin tapscript integration.
The crate is `no_std`, requires no allocator, and forbids `unsafe`. Neither key
generation nor signing erases secret intermediates from stack memory (including
key-derived HMAC buffers and hash state) or provides side-channel hardening.
Not for production use.

## Install

```sh
cargo add shrincs
```

## Sign and verify

This standalone example uses OS randomness via `getrandom`; the `shrincs`
library itself doesn't depend on it. In your binary project, run:

```sh
cargo add getrandom@0.3 --features std
```

Then put this in `src/main.rs`:

```rust
use shrincs::{SEED_SIZE, TreeStructure, keygen, sign, verify};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut seed = [0; SEED_SIZE];
    getrandom::fill(&mut seed)?;
    let keys = keygen(&seed, TreeStructure::Unbalanced { depth: 0 })?;

    let message = b"hello";
    let context = b"my-app";
    let mut randomness = [0; 16];
    getrandom::fill(&mut randomness)?;

    // None selects stateless signing; no counter storage is needed.
    let signature = sign(message, context, &keys.secret, None, Some(&randomness))?;
    assert!(verify(message, signature.as_bytes(), context, &keys.public));
    assert!(!verify(b"goodbye", signature.as_bytes(), context, &keys.public));
    println!("Verified a {}-byte signature", signature.len());
    Ok(())
}
```

Verify with the original context, the full serialized signature (including its
indicator byte), and the 48-byte public key.

For stateful signing, see [`examples/full_flow.rs`](examples/full_flow.rs).
Reserve each counter atomically in durable, rollback-resistant storage **before**
signing, and never reuse it, even after an error. If the state is uncertain,
pass `None` to sign statelessly.

[spec]: https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
