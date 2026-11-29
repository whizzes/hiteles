use hiteles::crypto::*;

#[test]
fn tokens_are_64_hex_chars_and_distinct() {
    let a = generate_verification_token();
    let b = generate_verification_token();
    assert_eq!(a.len(), 64);
    assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a, b);
    assert_ne!(generate_session_token(), generate_session_token());
}

#[test]
fn hash_is_deterministic_per_secret() {
    let h1 = hash_verification_token(b"secret", "token");
    assert_eq!(h1, hash_verification_token(b"secret", "token"));
    assert_ne!(h1, hash_verification_token(b"other", "token"));
    assert_ne!(h1, hash_verification_token(b"secret", "tokeN"));
    assert_eq!(h1.len(), 64);
    assert!(!h1.contains("token"));
}

#[test]
fn hash_matches_known_hmac_sha256_vector() {
    // RFC 4231 test case 2.
    assert_eq!(
        hash_verification_token(b"Jefe", "what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}
