//! End-to-end SHRINCS example: keygen, stateful signing, stateless fallback, and verify.
//!
//! Run with:
//!     cargo run --release --features getrandom --example full_flow

use std::time::Instant;

use shrincs::{
    PUBLIC_KEY_SIZE, TreeStructure, pubkey_from_seckey,
    randomized::{CounterStore, SigningError, keygen, sign},
    verify,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Only for a fresh key discarded with this process. No durable storage.
struct DemoState {
    next_ctr: u128,
}

impl CounterStore for DemoState {
    fn reserve(
        &mut self,
        _: &[u8; PUBLIC_KEY_SIZE],
        capacity: u128,
    ) -> Result<Option<u64>, SigningError> {
        if self.next_ctr >= capacity {
            return Ok(None);
        }
        let ctr = self.next_ctr as u64;
        self.next_ctr += 1;
        Ok(Some(ctr))
    }
}

fn main() {
    let structure = TreeStructure::Unbalanced { depth: 31 };

    let t0 = Instant::now();
    let keypair = keygen(structure).expect("keygen failed");
    println!(
        "Generated UXMSS-31 keypair in {:.2?} (capacity = {} stateful sigs)",
        t0.elapsed(),
        structure.stateful_capacity()
    );
    println!(
        "  public key ({} B): {}",
        keypair.public.len(),
        hex(&keypair.public)
    );
    assert_eq!(pubkey_from_seckey(&keypair.secret), keypair.public);

    let ctx = b"shrincs-demo";
    let mut state = DemoState { next_ctr: 0 };

    for msg in [
        "stateful message #0",
        "stateful message #1",
        "stateful message #2",
    ] {
        let t = Instant::now();
        let sig =
            sign(msg.as_bytes(), ctx, &keypair, Some(&mut state)).expect("stateful sign failed");
        let sign_ms = t.elapsed();

        let tv = Instant::now();
        let ok = verify(msg.as_bytes(), &sig, ctx, &keypair.public);
        assert!(ok, "stateful signature failed to verify");
        println!(
            "  stateful sig: {} B (sign {:.2?}, verify {:.2?})",
            sig.len(),
            sign_ms,
            tv.elapsed()
        );
    }

    // Stateless fallback (e.g. after seed restore when state counter is unavailable).
    let t = Instant::now();
    let sl_sig =
        sign(b"stateless fallback message", ctx, &keypair, None).expect("stateless sign failed");
    let sign_ms = t.elapsed();

    let tv = Instant::now();
    assert!(verify(
        b"stateless fallback message",
        &sl_sig,
        ctx,
        &keypair.public
    ));
    println!(
        "  stateless fallback sig: {} B (sign {:.2?}, verify {:.2?})",
        sl_sig.len(),
        sign_ms,
        tv.elapsed()
    );
}
