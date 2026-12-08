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
        let structure = structure.try_into().unwrap();
        let pair = crate::keygen::derive(seed.as_slice().try_into().unwrap(), structure).unwrap();
        assert_eq!(pair.secret.as_slice(), secret, "structure {structure:?}");
        assert_eq!(pair.public.as_slice(), public, "structure {structure:?}");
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
        let pair = crate::keygen::derive(seed.as_slice().try_into().unwrap(), [shape, 0]).unwrap();
        assert_eq!(pair.secret.as_slice(), secret);
        assert_eq!(pair.public.as_slice(), public);
    }
}

#[test]
fn key_generation_rejects_invalid_or_unaffordable_structures() {
    use crate::keygen::{KeygenError, derive};

    let seed = [0; 48];
    for structure in [[2, 0], [1, 65], [255, 255]] {
        assert_eq!(
            derive(&seed, structure).err(),
            Some(KeygenError::InvalidStructure)
        );
    }
    for depth in [11, 64] {
        assert_eq!(
            derive(&seed, [1, depth]).err(),
            Some(KeygenError::BalancedDepthLimit)
        );
    }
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
