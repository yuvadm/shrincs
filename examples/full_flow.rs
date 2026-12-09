//! End-to-end SHRINCS example: keygen, stateful signing, stateless fallback, and verify.
//!
//! Run with:
//!     cargo run --release --example full_flow

use std::time::Instant;

use shrincs::{TreeStructure, keygen, pubkey_from_seckey, sign, verify};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Toy in-memory counter. Real wallets MUST atomically reserve and persist
/// counter updates to durable, rollback-resistant storage BEFORE calling
/// `shrincs::sign`, MUST NOT reclaim a reserved counter on error, and MUST
/// pass `None` (stateless signing) whenever state is unavailable or uncertain.
struct DemoState {
    next_ctr: u64,
}

impl DemoState {
    fn reserve_counter(&mut self) -> u64 {
        let ctr = self.next_ctr;
        self.next_ctr += 1;
        ctr
    }
}

fn main() {
    // Deterministic demo seed. Real wallets MUST sample 48 bytes from a CSPRNG.
    let seed: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let structure = TreeStructure::Unbalanced { depth: 31 };

    let t0 = Instant::now();
    let keypair = keygen(&seed, structure).expect("keygen failed");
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

    // Issue 3 stateful signatures, reserving/persisting state BEFORE each sign call.
    for msg in [
        "stateful message #0",
        "stateful message #1",
        "stateful message #2",
    ] {
        let use_ctr = state.reserve_counter();

        let t = Instant::now();
        let sig = sign(msg.as_bytes(), ctx, &keypair.secret, Some(use_ctr), None)
            .expect("stateful sign failed");
        let sign_ms = t.elapsed();

        let tv = Instant::now();
        let ok = verify(msg.as_bytes(), &sig, ctx, &keypair.public);
        assert!(ok, "stateful signature failed to verify");
        println!(
            "  stateful sig ctr={use_ctr}: {} B (sign {:.2?}, verify {:.2?})",
            sig.len(),
            sign_ms,
            tv.elapsed()
        );
    }

    // Stateless fallback (e.g. after seed restore when state counter is unavailable).
    let opt_rand = [0xa5u8; 16]; // Real wallets should sample 16 bytes from a CSPRNG.
    let t = Instant::now();
    let sl_sig = sign(
        b"stateless fallback message",
        ctx,
        &keypair.secret,
        None,
        Some(&opt_rand),
    )
    .expect("stateless sign failed");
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
