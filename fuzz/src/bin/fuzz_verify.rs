//! Seeded, zero-dependency structure-aware fuzzer for `shrincs::verify`.
//!
//! Exercises arbitrary byte inputs, exact wire-length boundaries, non-canonical
//! leaf indices, corpus mutations, deep stateful paths, and context/public-key
//! length limits with integer overflow checks enabled.

use std::env;
use std::time::Instant;

const FXMSS_HEIGHT: u8 = 255;
const FXMSS_INDEX_BITS: u32 = 64;
const N: usize = 16;
const PUBLIC_KEY_SIZE: usize = 48;
const WOTS_C_SIGNATURE_SIZE: usize = 2 + 32 * N;
const STATELESS_SIGNATURE_SIZE: usize = 5777;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }

    fn bytes_up_to(&mut self, bound: usize) -> Vec<u8> {
        let len = self.usize(bound);
        self.bytes(len)
    }
}

struct Fixture {
    pubkey: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn load_fixtures(csv: &str) -> Vec<Fixture> {
    let (header, rows) = csv.split_once('\n').unwrap();
    assert_eq!(header, "pubkey,message,ctx,signature");
    rows.lines()
        .map(|row| {
            let mut fields = row.split(',').map(decode_hex);
            Fixture {
                pubkey: fields.next().unwrap(),
                message: fields.next().unwrap(),
                context: fields.next().unwrap(),
                signature: fields.next().unwrap(),
            }
        })
        .collect()
}

fn expected_sig_size(indicator: u8) -> usize {
    if indicator == FXMSS_HEIGHT {
        return STATELESS_SIGNATURE_SIZE;
    }
    let depth = u32::from(FXMSS_HEIGHT - indicator);
    let index_size = depth.min(FXMSS_INDEX_BITS).div_ceil(8) as usize;
    1 + N + index_size + WOTS_C_SIGNATURE_SIZE + depth as usize * N
}

fn flip_random_bit(rng: &mut Rng, data: &mut [u8]) {
    if !data.is_empty() {
        let bit = rng.usize(8 * data.len());
        data[bit / 8] ^= 0x80 >> (bit % 8);
    }
}

fn parse_args() -> (u64, usize) {
    let mut seed: u64 = 0x5eed_5412_1cc5_0001;
    let mut iters: usize = 10_000;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seed" => {
                let raw = args.next().expect("--seed requires a value");
                seed = if let Some(hex) = raw.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).expect("invalid hex --seed")
                } else {
                    raw.parse().expect("invalid --seed")
                };
            }
            "--iters" => {
                let raw = args.next().expect("--iters requires a value");
                iters = raw.parse().expect("invalid --iters");
            }
            "-h" | "--help" => {
                eprintln!("usage: fuzz_verify [--seed <u64|0xhex>] [--iters <usize>]");
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    (seed, iters)
}

fn main() {
    let (seed, iters) = parse_args();
    let mut rng = Rng::new(seed);

    let mut corpus = Vec::new();
    corpus.extend(load_fixtures(include_str!(
        "../../../tests/data/signatures.csv"
    )));
    corpus.extend(load_fixtures(include_str!(
        "../../../tests/data/interop.csv"
    )));
    corpus.extend(load_fixtures(include_str!(
        "../../../tests/data/stateful_deep.csv"
    )));
    for (idx, f) in corpus.iter().enumerate() {
        assert!(
            shrincs::verify(&f.message, &f.signature, &f.context, &f.pubkey),
            "seed corpus fixture {idx} failed to verify"
        );
    }

    let start = Instant::now();
    let mut verified_calls: usize = 0;

    for iter in 0..iters {
        match iter % 6 {
            // 1. Completely arbitrary raw bytes across all four inputs.
            0 => {
                let msg = rng.bytes_up_to(513);
                let sig = rng.bytes_up_to(STATELESS_SIGNATURE_SIZE + 65);
                let ctx = rng.bytes_up_to(300);
                let pk = rng.bytes_up_to(80);
                assert!(!shrincs::verify(&msg, &sig, &ctx, &pk));
                verified_calls += 1;
            }
            // 2. Exact indicator & length boundary sweep (expected - 1, expected, expected + 1).
            1 => {
                let indicator = rng.u8();
                let expected = expected_sig_size(indicator);
                let msg = rng.bytes_up_to(65);
                let ctx = rng.bytes_up_to(256);
                let pk = rng.bytes(PUBLIC_KEY_SIZE);
                for len in [expected - 1, expected, expected + 1] {
                    let mut sig = rng.bytes(len);
                    sig[0] = indicator;
                    assert!(!shrincs::verify(&msg, &sig, &ctx, &pk));
                    verified_calls += 1;
                }
            }
            // 3. Non-canonical and boundary leaf_index values at depths 1..=255.
            2 => {
                let depth = (rng.usize(255) + 1) as u8;
                let indicator = FXMSS_HEIGHT - depth;
                let index_size = u32::from(depth).min(FXMSS_INDEX_BITS).div_ceil(8) as usize;
                let mut sig = rng.bytes(expected_sig_size(indicator));
                sig[0] = indicator;
                let pk = rng.bytes(PUBLIC_KEY_SIZE);
                let msg = rng.bytes(32);
                let boundary_indices: [u64; 4] = if u32::from(depth) < FXMSS_INDEX_BITS {
                    let max_valid = (1u64 << depth) - 1;
                    [0, 1, max_valid, max_valid + 1]
                } else {
                    [0, 1, u64::MAX - 1, u64::MAX]
                };
                for idx in boundary_indices {
                    let be = idx.to_be_bytes();
                    sig[1 + N..1 + N + index_size].copy_from_slice(&be[8 - index_size..]);
                    assert!(!shrincs::verify(&msg, &sig, b"", &pk));
                    verified_calls += 1;
                }
            }
            // 4. Corpus bit-flip, truncation, and extension mutations.
            3 => {
                let f = &corpus[rng.usize(corpus.len())];
                let mut msg = f.message.clone();
                let mut sig = f.signature.clone();
                let mut ctx = f.context.clone();
                let mut pk = f.pubkey.clone();
                match rng.usize(6) {
                    0 => flip_random_bit(&mut rng, &mut sig),
                    1 => flip_random_bit(&mut rng, &mut pk),
                    2 => {
                        if msg.is_empty() {
                            msg.push(rng.u8());
                        } else {
                            flip_random_bit(&mut rng, &mut msg);
                        }
                    }
                    3 => {
                        if ctx.is_empty() {
                            ctx.push(rng.u8());
                        } else {
                            flip_random_bit(&mut rng, &mut ctx);
                        }
                    }
                    4 => {
                        let cut = rng.usize(sig.len());
                        sig.truncate(cut);
                    }
                    _ => {
                        let extra_len = 1 + rng.usize(128);
                        let extra = rng.bytes(extra_len);
                        sig.extend_from_slice(&extra);
                    }
                }
                assert!(
                    msg != f.message || sig != f.signature || ctx != f.context || pk != f.pubkey
                );
                assert!(!shrincs::verify(&msg, &sig, &ctx, &pk));
                verified_calls += 1;
            }
            // 5. Deep stateful verification: sweep WOTS+C counters to pass constant-sum gate.
            4 => {
                let depth = (rng.usize(255) + 1) as u8;
                let indicator = FXMSS_HEIGHT - depth;
                let index_size = u32::from(depth).min(FXMSS_INDEX_BITS).div_ceil(8) as usize;
                let mut sig = rng.bytes(expected_sig_size(indicator));
                sig[0] = indicator;
                let idx = if u32::from(depth) < FXMSS_INDEX_BITS {
                    rng.next_u64() & ((1u64 << depth) - 1)
                } else {
                    rng.next_u64()
                };
                let be = idx.to_be_bytes();
                sig[1 + N..1 + N + index_size].copy_from_slice(&be[8 - index_size..]);
                let wots = 1 + N + index_size;
                let pk = rng.bytes(PUBLIC_KEY_SIZE);
                let msg = rng.bytes(32);
                // ~66 expected attempts to hit sum == 240; 80 tries reaches full WOTS+C/FXMSS path ~70% of iterations.
                for ctr in 0u16..80 {
                    sig[wots..wots + 2].copy_from_slice(&ctr.to_be_bytes());
                    assert!(!shrincs::verify(&msg, &sig, b"", &pk));
                    verified_calls += 1;
                }
            }
            // 6. Context (> 255) and public-key length boundaries against real signatures.
            _ => {
                let f = &corpus[rng.usize(corpus.len())];
                for bad_ctx_len in [256usize, 257, 512] {
                    let bad_ctx = rng.bytes(bad_ctx_len);
                    assert!(!shrincs::verify(
                        &f.message,
                        &f.signature,
                        &bad_ctx,
                        &f.pubkey
                    ));
                    verified_calls += 1;
                }
                let bad_pk_len = rng.usize(80);
                if bad_pk_len != PUBLIC_KEY_SIZE {
                    let bad_pk = rng.bytes(bad_pk_len);
                    assert!(!shrincs::verify(
                        &f.message,
                        &f.signature,
                        &f.context,
                        &bad_pk
                    ));
                    verified_calls += 1;
                }
            }
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "fuzz_verify OK: seed={seed:#x}, iters={iters}, verify_calls={verified_calls}, elapsed={elapsed:.2}s ({:.0} calls/s)",
        verified_calls as f64 / elapsed.max(1e-9)
    );
}
