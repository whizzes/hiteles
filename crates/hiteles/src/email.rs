//! Magic-link delivery contracts and email handling.

use std::future::Future;
use std::sync::Arc;

use time::OffsetDateTime;
use unicode_normalization::UnicodeNormalization;

use crate::error::AuthError;

/// Placeholder for "no magic-link delivery configured". The magic-link flows
/// only exist on an `Auth` that was given a sender via
/// [`Auth::with_magic_link`](crate::auth::Auth::with_magic_link).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSender;

/// Everything a sender needs to deliver a sign-in link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationRequest {
    /// Normalized email address to deliver to.
    pub identifier: String,
    /// The raw token. Only ever exists here and in the link; the store keeps a hash.
    pub token: String,
    /// The finished sign-in link, built by the [`LinkBuilder`].
    pub url: String,
    /// When the link stops working.
    pub expires: OffsetDateTime,
}

/// Delivers magic links, typically by email. Implemented by integrators.
pub trait MagicLinkSender: Send + Sync {
    /// Failure type of this sender.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Delivers `request`. A returned error fails the whole link request.
    fn send(
        &self,
        request: VerificationRequest,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Builds the sign-in link from the identifier and raw token.
///
/// Core does not know your routes; the HTTP layer provides the real builder.
/// Any `Fn(&str, &str) -> String` works.
pub trait LinkBuilder: Send + Sync {
    /// The link for `identifier` and `token`. Remember to URL-encode both.
    fn build(&self, identifier: &str, token: &str) -> String;
}

impl<F> LinkBuilder for F
where
    F: Fn(&str, &str) -> String + Send + Sync,
{
    fn build(&self, identifier: &str, token: &str) -> String {
        self(identifier, token)
    }
}

/// A [`MagicLinkSender`] together with its [`LinkBuilder`]. Created by
/// [`Auth::with_magic_link`](crate::auth::Auth::with_magic_link).
pub struct MagicLinkDelivery<S> {
    pub(crate) sender: S,
    pub(crate) links: Arc<dyn LinkBuilder>,
}

/// Function turning user input into the canonical email used for lookups.
pub type EmailNormalizer = Arc<dyn Fn(&str) -> Result<String, AuthError> + Send + Sync>;

/// Canonicalizes an email address, rejecting anything unsafe.
///
/// Applies Unicode NFKC *before* validating, lowercases and trims. NFKC turns
/// look-alikes of `@` (such as U+FF20) into a real `@`, so they are caught by the
/// single-`@` rule instead of being canonicalized later by a downstream mailer
/// into a second recipient.
///
/// Rejected: empty input, `"` anywhere (guards against `"a@evil"@victim`
/// parsing tricks), control characters including CR/LF (header injection),
/// and anything without exactly one `@` and non-empty local and domain parts.
/// A `,` and everything after it in the domain is dropped.
///
/// # Errors
/// [`AuthError::InvalidEmail`].
pub fn normalize_email(input: &str) -> Result<String, AuthError> {
    let email: String = input.nfkc().collect::<String>().to_lowercase();
    let email = email.trim();

    if email.contains('"') || email.chars().any(char::is_control) {
        return Err(AuthError::InvalidEmail);
    }
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(AuthError::InvalidEmail);
    };
    let domain = domain.split(',').next().unwrap_or_default();
    if local.is_empty() || domain.is_empty() {
        return Err(AuthError::InvalidEmail);
    }
    Ok(format!("{local}@{domain}"))
}
