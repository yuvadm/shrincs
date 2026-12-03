use shrincs::verify;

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
