use std::vec::Vec;

use crate::params::{
    FORS_SIGNATURE_SIZE, FXMSS_HEIGHT, FXMSS_INDEX_BITS, N, SPHX_XMSS_SIGNATURE_SIZE,
    WOTS_C_SIGNATURE_SIZE, WOTS_TW_CHAINS_SIZE,
};
use crate::stateless::message_digest;
use crate::verify::verify;
use crate::wire::{PublicKey, Signature};

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fixtures() -> impl Iterator<Item = [Vec<u8>; 4]> {
    parse_fixtures(include_str!("../tests/data/signatures.csv"))
}

fn stateless_fixture() -> [Vec<u8>; 4] {
    fixtures()
        .find(|[_, _, _, signature]| signature.first() == Some(&FXMSS_HEIGHT))
        .expect("missing stateless fixture")
}

fn parse_fixtures(csv: &str) -> impl Iterator<Item = [Vec<u8>; 4]> {
    parse_rows(csv, "pubkey,message,ctx,signature")
}

fn parse_rows<'a>(csv: &'a str, expected_header: &str) -> impl Iterator<Item = [Vec<u8>; 4]> + 'a {
    let (header, rows) = csv.split_once('\n').unwrap();
    assert_eq!(header, expected_header);
    rows.lines().map(|row| {
        let fields: [Vec<u8>; 4] = row
            .split(',')
            .map(decode_hex)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        fields
    })
}

#[test]
fn verifies_interop_vectors_and_rejects_mismatched_inputs() {
    let rows: Vec<_> = parse_fixtures(include_str!("../tests/data/interop.csv")).collect();
    let expected = [Some((246, 0x101)), Some((252, 0)), None];
    assert_eq!(rows.len(), expected.len());

    for (i, ([key, message, context, signature], leaf)) in rows.iter().zip(expected).enumerate() {
        match (Signature::parse(signature), leaf) {
            (Some(Signature::Stateful(sig)), Some((height, index))) => {
                assert_eq!((sig.leaf_height, sig.leaf_index), (height, index));
            }
            (Some(Signature::Stateless(_)), None) => {}
            _ => panic!("wrong signature kind for vector {i}"),
        }
        assert!(verify(message, signature, context, key), "vector {i}");

        let mut wrong_message = message.clone();
        wrong_message.push(0);
        assert!(
            !verify(&wrong_message, signature, context, key),
            "vector {i}"
        );
        let mut wrong_context = context.clone();
        wrong_context[0] ^= 1;
        assert!(
            !verify(message, signature, &wrong_context, key),
            "vector {i}"
        );
        for [other_key, _, _, _] in &rows {
            if key != other_key {
                assert!(
                    !verify(message, signature, context, other_key),
                    "vector {i}"
                );
            }
        }

        // Neither branch accepts any proper prefix or any overlong encoding.
        for end in 0..signature.len() {
            assert!(
                !verify(message, &signature[..end], context, key),
                "vector {i}, length {end}"
            );
        }
        let mut overlong = signature.clone();
        overlong.push(0);
        assert!(!verify(message, &overlong, context, key), "vector {i}");
    }
}

#[test]
fn key_generation_matches_upstream_vectors() {
    let rows = parse_rows(
        include_str!("../tests/data/keygen.csv"),
        "seed,structure,seckey,pubkey",
    );
    let mut count = 0;
    for [seed, structure, secret, public] in rows {
        let structure_bytes: [u8; 2] = structure.try_into().unwrap();
        let tree = crate::TreeStructure::from_bytes(structure_bytes).unwrap();
        let pair = crate::keygen(seed.as_slice().try_into().unwrap(), tree).unwrap();
        assert_eq!(
            pair.secret.as_slice(),
            secret,
            "structure {structure_bytes:?}"
        );
        assert_eq!(
            pair.public.as_slice(),
            public,
            "structure {structure_bytes:?}"
        );
        assert_eq!(crate::pubkey_from_seckey(&pair.secret), pair.public);
        count += 1;
    }
    assert_eq!(count, 6);
}

#[test]
fn depth_zero_key_generation_matches_python() {
    let rows = parse_rows(
        include_str!("../tests/data/keygen_depth_zero.csv"),
        "seed,structure,seckey,pubkey",
    );
    let rows: Vec<_> = rows.collect();
    assert_eq!(rows.len(), 2);
    for ([seed, structure, secret, public], shape) in rows.into_iter().zip([0, 1]) {
        assert_eq!(structure, [shape, 0]);
        let tree = crate::TreeStructure::from_bytes([shape, 0]).unwrap();
        assert_eq!(tree.stateful_capacity(), 0);
        let pair = crate::keygen(seed.as_slice().try_into().unwrap(), tree).unwrap();
        assert_eq!(pair.secret.as_slice(), secret);
        assert_eq!(pair.public.as_slice(), public);
    }
}

#[test]
fn key_generation_rejects_invalid_or_unaffordable_structures() {
    use crate::{Error, TreeStructure, keygen};

    let seed = [0; 48];
    for structure in [[2, 0], [1, 65], [255, 255]] {
        assert_eq!(
            TreeStructure::from_bytes(structure),
            Err(Error::InvalidStructure)
        );
    }
    assert_eq!(
        keygen(&seed, TreeStructure::Balanced { depth: 65 }).unwrap_err(),
        Error::InvalidStructure
    );
    for depth in [11, 64] {
        assert_eq!(
            keygen(&seed, TreeStructure::Balanced { depth }).unwrap_err(),
            Error::BalancedDepthLimit
        );
    }
}

#[test]
fn rust_signing_matches_python_interop_and_deep_vectors_byte_for_byte() {
    use crate::{TreeStructure, keygen, sign};

    let seed_bal: [u8; 48] = core::array::from_fn(|i| i as u8);
    let seed_unbal: [u8; 48] = core::array::from_fn(|i| (47 - i) as u8);
    let balanced = keygen(&seed_bal, TreeStructure::Balanced { depth: 9 }).unwrap();
    let unbalanced = keygen(&seed_unbal, TreeStructure::Unbalanced { depth: 3 }).unwrap();
    let binary: Vec<u8> = (0u8..=255).chain(0u8..=255).collect();
    let max_ctx: Vec<u8> = (0u8..255).collect();
    let opt_rand: [u8; 16] = core::array::from_fn(|i| i as u8);

    let interop_rows: Vec<_> = parse_fixtures(include_str!("../tests/data/interop.csv")).collect();
    let sig0 = sign(b"", &max_ctx, &balanced.secret, Some(0x101), None).unwrap();
    assert!(sig0.is_stateful());
    assert_eq!(sig0.as_bytes(), interop_rows[0][3].as_slice());

    let sig1 = sign(
        &binary,
        b"\x00\xff",
        &unbalanced.secret,
        Some(3),
        Some(&opt_rand),
    )
    .unwrap();
    assert!(sig1.is_stateful());
    assert_eq!(sig1.as_bytes(), interop_rows[1][3].as_slice());

    let sig2 = sign(
        &binary,
        b"\x00\xff",
        &unbalanced.secret,
        Some(4),
        Some(&opt_rand),
    )
    .unwrap();
    assert!(sig2.is_stateless());
    assert_eq!(sig2.as_bytes(), interop_rows[2][3].as_slice());

    // Re-sign stateful_deep.csv and all 6 upstream rows in signatures.csv byte-for-byte.
    let keygen_rows: Vec<_> = parse_rows(
        include_str!("../tests/data/keygen.csv"),
        "seed,structure,seckey,pubkey",
    )
    .collect();
    let bxmss5_sk: [u8; 82] = keygen_rows[0][2].as_slice().try_into().unwrap();
    let uxmss255_sk: [u8; 82] = keygen_rows[5][2].as_slice().try_into().unwrap();
    // Upstream `gen_test_vectors.py` UXMSS depth-6 secret key used for signatures.csv rows 0, 1, 3.
    let uxmss6_sk: [u8; 82] = decode_hex(concat!(
        "9808b8a20a3985fe718939c9346d8965",
        "d46620508f040f53774de8070795a061",
        "759a6b5e090187b5ec68cd47e03b7339",
        "b001fdf281e15e0cdf8f43c54ebc8a96",
        "0006",
        "08aaad9493ab2c607c3c3addfa746b6b",
    ))
    .try_into()
    .unwrap();

    let deep_row = parse_fixtures(include_str!("../tests/data/stateful_deep.csv"))
        .next()
        .unwrap();
    let deep_sig = sign(
        b"deep stateful path",
        b"fxmss",
        &uxmss255_sk,
        Some(254),
        None,
    )
    .unwrap();
    assert_eq!(deep_sig.as_bytes(), deep_row[3].as_slice());

    let sig_rows: Vec<_> = fixtures().collect();
    assert_eq!(sig_rows.len(), 6);
    assert_eq!(
        crate::pubkey_from_seckey(&uxmss6_sk).as_slice(),
        sig_rows[0][0].as_slice()
    );

    let s0 = sign(b"hello", b"", &uxmss6_sk, Some(0), None).unwrap();
    assert!(s0.is_stateful());
    assert_eq!(s0.as_bytes(), sig_rows[0][3].as_slice());

    let s1 = sign(b"hello", b"", &uxmss6_sk, Some(2), None).unwrap();
    assert!(s1.is_stateful());
    assert_eq!(s1.as_bytes(), sig_rows[1][3].as_slice());

    let s2 = sign(b"hello", b"", &bxmss5_sk, Some(22), None).unwrap();
    assert!(s2.is_stateful());
    assert_eq!(s2.as_bytes(), sig_rows[2][3].as_slice());

    // Deterministic stateless signing (`opt_rand = None`), complementing hedged `interop_rows[2]`.
    let s3 = sign(b"hello", b"", &uxmss6_sk, None, None).unwrap();
    assert!(s3.is_stateless());
    assert_eq!(s3.as_bytes(), sig_rows[3][3].as_slice());

    let s4 = sign(b"hello", b"", &uxmss255_sk, Some(64), None).unwrap();
    assert!(s4.is_stateful());
    assert_eq!(s4.as_bytes(), sig_rows[4][3].as_slice());

    let s5 = sign(b"hello", b"", &uxmss255_sk, Some(254), None).unwrap();
    assert!(s5.is_stateful());
    assert_eq!(s5.as_bytes(), sig_rows[5][3].as_slice());
}

#[test]
fn signing_error_paths_and_depth_zero_fallback() {
    use crate::{Error, TreeStructure, keygen, sign};

    let seed = [0x42u8; 48];
    let depth0 = keygen(&seed, TreeStructure::Unbalanced { depth: 0 }).unwrap();
    let sig = sign(b"msg", b"ctx", &depth0.secret, Some(0), None).unwrap();
    assert!(sig.is_stateless());
    assert!(verify(b"msg", &sig, b"ctx", &depth0.public));

    assert_eq!(
        sign(b"msg", &[0u8; 256], &depth0.secret, None, None),
        Err(Error::ContextTooLong)
    );

    let mut bad_shape = depth0.secret;
    bad_shape[64] = 2;
    assert_eq!(
        sign(b"msg", b"", &bad_shape, None, None),
        Err(Error::InvalidStructure)
    );

    let mut bad_depth = depth0.secret;
    bad_depth[64] = 1;
    bad_depth[65] = 65;
    assert_eq!(
        sign(b"msg", b"", &bad_depth, None, None),
        Err(Error::InvalidStructure)
    );

    // Balanced depth 12 exceeds default cap for stateful signing, but stateless succeeds.
    let mut deep_bal = depth0.secret;
    deep_bal[64] = 1;
    deep_bal[65] = 12;
    assert_eq!(
        sign(b"msg", b"", &deep_bal, Some(0), None),
        Err(Error::BalancedDepthLimit)
    );
    let sl = sign(b"msg", b"", &deep_bal, None, None).unwrap();
    assert!(sl.is_stateless());
    assert!(verify(b"msg", &sl, b"", &depth0.public));
}

#[test]
fn parses_upstream_signature_vectors() {
    let expected = [
        Some((254, 1)),
        Some((252, 1)),
        Some((250, 22)),
        None,
        Some((190, 1)),
        Some((0, 1)),
    ];
    let fixtures: Vec<_> = fixtures().collect();
    assert_eq!(fixtures.len(), expected.len());
    for ([key, _, _, signature], leaf) in fixtures.iter().zip(expected) {
        assert!(PublicKey::parse(key).is_some());
        match (Signature::parse(signature), leaf) {
            (Some(Signature::Stateful(sig)), Some((height, index))) => {
                assert_eq!((sig.leaf_height, sig.leaf_index), (height, index));
            }
            (Some(Signature::Stateless(_)), None) => {}
            _ => panic!("wrong signature variant"),
        }
        assert!(Signature::parse(&signature[..signature.len() - 1]).is_none());
    }
}

#[test]
fn stateless_digest_matches_python_reference() {
    let [key, message, context, signature] = stateless_fixture();
    let key = PublicKey::parse(&key).unwrap();
    let Some(Signature::Stateless(payload)) = Signature::parse(&signature) else {
        panic!("expected a stateless fixture");
    };
    let randomizer = payload.first_chunk().unwrap();
    let max_context: Vec<u8> = (0..255).collect();
    // Python slh_dsa_digest_message on the fixture and two additional contexts.
    let cases: [(&[u8], &str, u64, u32); 3] = [
        (
            &context,
            "408ae6b52f7566dddc08d1e9b2eca485c9",
            0xc36ec822e,
            0x14,
        ),
        (
            b"example",
            "c315830f1ee67063a9b2a7b46243182d24",
            0xc1753e332,
            0x22,
        ),
        (
            &max_context,
            "5fb46437bb15c964191df901c590e0fe94",
            0x6b8bd7e1f,
            0x97,
        ),
    ];
    for (context, fors, tree, leaf) in cases {
        let digest = message_digest(&key, randomizer, context, &message).unwrap();
        assert_eq!(digest.fors.as_slice(), decode_hex(fors));
        assert_eq!((digest.tree_index, digest.leaf_index), (tree, leaf));
    }
    assert!(message_digest(&key, randomizer, &[0; 256], &message).is_none());
}

#[test]
fn stateless_verifier_accepts_reference_and_rejects_mutations() {
    let [key, message, context, mut signature] = stateless_fixture();
    assert!(verify(&message, &signature, &context, &key));
    assert!(!verify(b"hellO", &signature, &context, &key));
    assert!(!verify(&message, &signature, b"other context", &key));
    assert!(!verify(&message, &signature, &[0; 256], &key));
    assert!(!verify(
        &message,
        &signature,
        &context,
        &key[..key.len() - 1]
    ));
    assert!(!verify(
        &message,
        &signature[..signature.len() - 1],
        &context,
        &key
    ));

    // Mutate each public-key field, including the stateful root bound into the stateless digest.
    let mut wrong_key = key.clone();
    for i in [0, N, 2 * N] {
        wrong_key[i] ^= 1;
        assert!(
            !verify(&message, &signature, &context, &wrong_key),
            "key byte {i}"
        );
        wrong_key[i] ^= 1;
    }

    let hypertree = 1 + N + FORS_SIGNATURE_SIZE;
    // Indicator, randomizer, FORS secret and path, WOTS-TW, XMSS path, a later XMSS layer.
    for i in [
        0,
        1,
        1 + N,
        1 + 2 * N,
        hypertree,
        hypertree + WOTS_TW_CHAINS_SIZE,
        hypertree + SPHX_XMSS_SIGNATURE_SIZE,
        signature.len() - 1,
    ] {
        signature[i] ^= 1;
        assert!(
            !verify(&message, &signature, &context, &key),
            "signature byte {i}"
        );
        signature[i] ^= 1;
    }
    signature.push(0);
    assert!(!verify(&message, &signature, &context, &key));
}

#[test]
fn stateful_verifier_accepts_reference_and_rejects_mutations() {
    let mut count = 0;
    for [mut key, message, context, mut signature] in
        fixtures().filter(|[_, _, _, sig]| sig.first() != Some(&FXMSS_HEIGHT))
    {
        assert!(verify(&message, &signature, &context, &key));
        assert!(!verify(b"hellO", &signature, &context, &key));
        assert!(!verify(&message, &signature, b"other context", &key));
        assert!(!verify(&message, &signature, &[0; 256], &key));
        for i in [0, N, 2 * N] {
            key[i] ^= 1;
            assert!(
                !verify(&message, &signature, &context, &key),
                "key byte {i}"
            );
            key[i] ^= 1;
        }
        let leaf_depth = u32::from(FXMSS_HEIGHT - signature[0]);
        let index_size = leaf_depth.min(FXMSS_INDEX_BITS).div_ceil(8) as usize;
        let wots = 1 + N + index_size;
        for i in [
            0,
            1,
            1 + N,
            wots,
            wots + 1,
            wots + 2,
            wots + WOTS_C_SIGNATURE_SIZE,
            signature.len() - 1,
        ] {
            signature[i] ^= 1;
            assert!(
                !verify(&message, &signature, &context, &key),
                "signature byte {i}"
            );
            signature[i] ^= 1;
        }
        count += 1;
    }
    assert_eq!(count, 5);
}

#[test]
fn stateful_verifier_handles_paths_deeper_than_the_index_width() {
    let [key, message, context, mut signature] =
        parse_fixtures(include_str!("../tests/data/stateful_deep.csv"))
            .next()
            .unwrap();
    assert_eq!(signature[0], 0);
    assert!(verify(&message, &signature, &context, &key));
    assert!(!verify(&message, &signature, b"", &key));
    *signature.last_mut().unwrap() ^= 1;
    assert!(!verify(&message, &signature, &context, &key));
}
