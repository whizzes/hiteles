//! Errors returned by authentication flows.

use std::error::Error as StdError;

/// Boxed error from an integrator-supplied component.
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Everything that can make an authentication flow fail.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// The configuration is unusable (for example, no secrets).
    #[error("invalid configuration: {0}")]
    Configuration(String),
    /// The email address is malformed or unsafe.
    #[error("invalid email address")]
    InvalidEmail,
    /// A hook denied the sign-in, or sign-in could not be completed safely.
    #[error("access denied")]
    AccessDenied,
    /// The magic-link token is unknown, used, expired or for another identifier.
    ///
    /// `expired` is for logging only; clients must not be told which case it was.
    #[error("invalid verification token")]
    InvalidVerificationToken {
        /// Whether the token existed but was past its expiry.
        expired: bool,
    },
    /// The credentials were not accepted. Unknown user and wrong secret look identical.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// A store operation failed.
    #[error("store error: {0}")]
    Store(#[source] BoxError),
    /// The magic-link sender failed.
    #[error("sender error: {0}")]
    Sender(#[source] BoxError),
    /// The credentials verifier failed.
    #[error("verifier error: {0}")]
    Verifier(#[source] BoxError),
    /// A session token could not be encoded.
    #[error("token error: {0}")]
    Token(#[source] jsonwebtoken::errors::Error),
}

impl AuthError {
    /// Wraps a store failure.
    pub fn store(err: impl Into<BoxError>) -> Self {
        Self::Store(err.into())
    }
    /// Wraps a sender failure.
    pub fn sender(err: impl Into<BoxError>) -> Self {
        Self::Sender(err.into())
    }
    /// Wraps a verifier failure.
    pub fn verifier(err: impl Into<BoxError>) -> Self {
        Self::Verifier(err.into())
    }
}
