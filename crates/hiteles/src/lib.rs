#![warn(missing_docs)]
//! hiteles authentication core.
//!
//! Storage, delivery and policy are expressed as traits; flows are plain async
//! service functions. This crate knows nothing about HTTP.
//!
//! # Crate features
//!
//! - `hmac-sha256` (default): hash verification tokens with HMAC-SHA256.
//! - `hmac-sha512`: hash them with HMAC-SHA512 instead. It takes precedence
//!   over `hmac-sha256`, including when another dependency is what enables it.
//!
//! At least one of the two is required. Changing the algorithm invalidates
//! links already issued. See [`crypto::hash_verification_token`].
//! - `testing`: the in-memory store and the store conformance suite.

#[cfg(not(any(feature = "hmac-sha256", feature = "hmac-sha512")))]
compile_error!(
    "hiteles needs a token hashing algorithm: enable the `hmac-sha256` or `hmac-sha512` feature"
);

pub mod auth;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod email;
pub mod error;
pub mod events;
pub mod flow;
pub mod hooks;
pub mod model;
pub mod store;
pub mod token;

#[cfg(any(test, feature = "testing"))]
pub mod testing;
