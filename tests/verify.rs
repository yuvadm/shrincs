use shrincs::{
    PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, STATELESS_SIGNATURE_SIZE, TreeStructure, keygen,
    pubkey_from_seckey, sign, verify,
};

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn public_api_verifies_both_signature_kinds() {
    let mut kinds = [false; 2];
    for row in include_str!("data/signatures.csv").lines().skip(1) {
        let fields: Vec<_> = row.split(',').map(decode_hex).collect();
        let [key, message, context, signature] = fields.as_slice() else {
            panic!("expected four fixture fields");
        };
        assert!(verify(message, signature, context, key));
        assert!(!verify(message, signature, b"wrong context", key));
        assert!(!verify(message, &signature[1..], context, key));
        kinds[usize::from(signature[0] == 0xff)] = true;
    }
    assert_eq!(kinds, [true, true]);
}

#[test]
fn public_api_keygen_sign_verify_roundtrip() {
    let seed = [0x11u8; 48];
    let tree = TreeStructure::Unbalanced { depth: 3 };
    assert_eq!(tree.stateful_capacity(), 4);

    let pair = keygen(&seed, tree).unwrap();
    assert_eq!(pair.secret.len(), SECRET_KEY_SIZE);
    assert_eq!(pair.public.len(), PUBLIC_KEY_SIZE);
    assert_eq!(pubkey_from_seckey(&pair.secret), pair.public);

    let ctx = b"shrincs-roundtrip";
    for ctr in 0u64..4 {
        let msg = format!("message-{ctr}");
        let sig = sign(msg.as_bytes(), ctx, &pair.secret, Some(ctr), None).unwrap();
        assert!(sig.is_stateful());
        assert!(verify(msg.as_bytes(), &sig, ctx, &pair.public));
        assert!(!verify(msg.as_bytes(), &sig, b"other", &pair.public));
    }

    // Counter 4 exceeds UXMSS depth-3 capacity and falls back to stateless.
    let rand = [0x22u8; 16];
    let sl_sig = sign(b"fallback", ctx, &pair.secret, Some(4), Some(&rand)).unwrap();
    assert!(sl_sig.is_stateless());
    assert_eq!(sl_sig.len(), STATELESS_SIGNATURE_SIZE);
    assert!(verify(b"fallback", &sl_sig, ctx, &pair.public));
}
