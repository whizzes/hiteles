//! Random token generation and keyed hashing.

use hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::Sha256;

/// Returns `byte_len` bytes from the operating system's CSPRNG, hex-encoded.
///
/// # Panics
/// If the operating system cannot supply randomness. Failing closed is the only
/// safe choice for security tokens.
pub fn random_hex(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("operating system RNG unavailable");
    to_hex(&bytes)
}

/// A fresh magic-link token: 32 random bytes, 64 hex characters.
pub fn generate_verification_token() -> String {
    random_hex(32)
}

/// A fresh database session token: 32 random bytes (256 bits), 64 hex characters.
pub fn generate_session_token() -> String {
    random_hex(32)
}

/// Keyed hash stored in place of a raw verification token:
/// `hex(HMAC-SHA256(key = secret, msg = raw_token))`.
pub fn hash_verification_token(secret: &[u8], raw_token: &str) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(raw_token.as_bytes());
    to_hex(&mac.finalize().into_bytes())
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}
