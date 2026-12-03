use crate::stateless::message_digest;
use crate::wire::{PublicKey, Signature};

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fixtures() -> impl Iterator<Item = [Vec<u8>; 4]> {
    let (header, rows) = include_str!("../tests/data/signatures.csv")
        .split_once('\n')
        .unwrap();
    assert_eq!(header, "pubkey,message,ctx,signature");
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
fn parses_upstream_signature_vectors() {
    let expected = [Some((254, 1)), Some((252, 1)), Some((250, 22)), None];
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
    let [key, message, context, signature] = fixtures().last().unwrap();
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
