# shrincs

Experimental Rust implementation of the [draft SHRINCS signature scheme][spec].
Supports key generation (`keygen`), stateful FXMSS and stateless SLH-DSA
signing (`sign`), public-key extraction (`pubkey_from_seckey`), and verification
(`verify`). The optional `getrandom` feature provides `randomized::keygen` and
`randomized::sign` with OS randomness, counter reservation via `CounterStore`,
and verification before signature release. The application must serialize and
persist reservations across all signers. The example uses a fresh ephemeral key.

The crate is `no_std`, requires no allocator, and forbids `unsafe`. `Keypair`
wipes its secret on drop. Callers must wipe their own seeds and secret copies.
Stack erasure is best effort; there is no side-channel hardening.
For untrusted tree parameters, check `TreeStructure::within_leaf_budget` before
raising the default balanced depth cap.
Not for production use.

## Install

```sh
cargo add shrincs --features getrandom
```

## Sign and verify

This example uses OS randomness for key generation and stateless signing.

```rust
use shrincs::{TreeStructure, randomized, verify};

fn main() -> Result<(), randomized::SigningError> {
    let keys = randomized::keygen(TreeStructure::Unbalanced { depth: 0 })?;

    let message = b"hello";
    let context = b"my-app";

    // None selects stateless signing; no counter storage is needed.
    let signature = randomized::sign(message, context, &keys, None)?;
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
