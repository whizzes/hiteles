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

/// Longest address accepted, in bytes (RFC 5321 path limit).
const MAX_EMAIL_LEN: usize = 254;

/// Characters that separate recipients, delimit display names or comments, or
/// quote, in the address syntaxes mailers understand. None of them may appear
/// in an address used as an identifier, because a mailer could read the stored
/// value as something other than a single mailbox.
const FORBIDDEN: [char; 11] = ['"', '<', '>', ';', ',', '\\', '(', ')', '[', ']', ':'];

/// Canonicalizes an email address, rejecting anything unsafe.
///
/// Applies Unicode NFKC *before* validating, lowercases and trims. NFKC turns
/// look-alikes of `@`, `,`, `<` and the like (such as U+FF20) into the real
/// character, so they are caught by the rules below instead of being
/// canonicalized later by a downstream mailer into a second recipient or a
/// display name.
///
/// Rejected, never rewritten: empty input, more than 254 bytes, whitespace or
/// control characters anywhere (CR/LF are header injection), any of
/// `" < > ; , \ ( ) [ ] :` (recipient lists, display names, comments, quoted
/// strings), and anything without exactly one `@` and non-empty local and
/// domain parts.
///
/// # Errors
/// [`AuthError::InvalidEmail`].
pub fn normalize_email(input: &str) -> Result<String, AuthError> {
    let email: String = input.nfkc().collect::<String>().to_lowercase();
    let email = email.trim();

    if email.len() > MAX_EMAIL_LEN
        || email
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || FORBIDDEN.contains(&c))
    {
        return Err(AuthError::InvalidEmail);
    }
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(AuthError::InvalidEmail);
    };
    if local.is_empty() || domain.is_empty() {
        return Err(AuthError::InvalidEmail);
    }
    Ok(email.to_owned())
}
