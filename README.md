# shrincs

Experimental Rust verifier for the [draft SHRINCS signature scheme][spec].
The public API supports stateful and stateless verification only. It does not
provide key generation, signing, or Bitcoin tapscript integration.
The crate is `no_std` and does not require an allocator. Not for production use.

## Install

```sh
cargo add shrincs
```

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

[spec]: https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
