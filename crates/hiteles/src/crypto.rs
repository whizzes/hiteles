//! Random token generation and keyed hashing.

#[cfg(any(feature = "hmac-sha256", feature = "hmac-sha512"))]
use hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use rand::rngs::SysRng;

#[cfg(not(feature = "hmac-sha512"))]
type TokenDigest = sha2::Sha256;
#[cfg(feature = "hmac-sha512")]
type TokenDigest = sha2::Sha512;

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
/// `hex(HMAC(key = secret, msg = raw_token))`.
///
/// The digest comes from the crate features: SHA-512 (128 hex characters) with
/// `hmac-sha512`, otherwise SHA-256 (64 hex characters). Size the token column
/// accordingly. Links stored under one digest do not verify under the other.
pub fn hash_verification_token(secret: &[u8], raw_token: &str) -> String {
    let mut mac = <Hmac<TokenDigest> as KeyInit>::new_from_slice(secret)
        .expect("HMAC accepts keys of any length");
    mac.update(raw_token.as_bytes());
    to_hex(&mac.finalize().into_bytes())
}

/// Keyed hash stored in place of a raw database session token:
/// `hex(HMAC(key = secret, msg = "session\0" + raw_token))`.
///
/// The store only ever sees this value, so reading the session table does not
/// yield a usable cookie. Same digest and size as [`hash_verification_token`].
/// The prefix keeps it from ever equaling the hash of a verification token.
///
/// To migrate sessions stored in plaintext by an earlier version, either delete
/// them (everyone signs in again) or rewrite each `session_token` to this
/// function's output under your first secret.
pub fn hash_session_token(secret: &[u8], raw_token: &str) -> String {
    hash_verification_token(secret, &format!("session\0{raw_token}"))
}

/// Equality whose running time depends on the lengths only, not the contents.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let difference = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && std::hint::black_box(difference) == 0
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
