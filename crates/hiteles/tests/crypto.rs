use hiteles::crypto::*;

const HASH_LEN: usize = if cfg!(feature = "hmac-sha512") {
    128
} else {
    64
};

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
    assert_eq!(h1.len(), HASH_LEN);
    assert!(!h1.contains("token"));
}

#[cfg(not(feature = "hmac-sha512"))]
#[test]
fn hash_matches_known_hmac_sha256_vector() {
    // RFC 4231 test case 2.
    assert_eq!(
        hash_verification_token(b"Jefe", "what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[cfg(feature = "hmac-sha512")]
#[test]
fn hash_matches_known_hmac_sha512_vector() {
    // RFC 4231 test case 2.
    assert_eq!(
        hash_verification_token(b"Jefe", "what do ya want for nothing?"),
        concat!(
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554",
            "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        )
    );
}
