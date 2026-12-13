//! Data models shared by stores, flows and hooks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Credentials submitted for sign-in, as opaque string key/value pairs
/// (for example `username` and `password`). Only the integrator's
/// [`CredentialsVerifier`](crate::flow::credentials::CredentialsVerifier)
/// interprets them.
pub type Credentials = BTreeMap<String, String>;

/// A person who can sign in.
///
/// Ids are opaque strings; the core never parses them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// Opaque unique identifier.
    pub id: String,
    /// Normalized email address.
    pub email: String,
    /// When the email was first verified, or `None` if it never was.
    pub email_verified: Option<OffsetDateTime>,
    /// Display name, if known.
    pub name: Option<String>,
    /// Avatar URL, if known.
    pub image: Option<String>,
}

impl User {
    /// Builds a user whose email has not been verified.
    pub fn new(id: impl Into<String>, email: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            email: email.into(),
            email_verified: None,
            name: None,
            image: None,
        }
    }
}

/// Partial update applied to a stored [`User`]. `None` fields are left unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserUpdate {
    /// Id of the user to update.
    pub id: String,
    /// New email address.
    pub email: Option<String>,
    /// New email-verified timestamp.
    pub email_verified: Option<OffsetDateTime>,
    /// New display name.
    pub name: Option<String>,
    /// New avatar URL.
    pub image: Option<String>,
}

impl UserUpdate {
    /// An update for `id` that changes nothing yet.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            email: None,
            email_verified: None,
            name: None,
            image: None,
        }
    }
}

/// A stored session, used by the database session strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// What identifies the session. In a store this is the keyed hash of the
    /// token the client holds; in a [`SessionHandle`](crate::flow::session::SessionHandle)
    /// it is the token itself.
    pub session_token: String,
    /// Owner of the session.
    pub user_id: String,
    /// When the session was opened. Never changes, so the absolute session
    /// lifetime can be enforced however often `expires` is extended.
    pub created: OffsetDateTime,
    /// Current expiry. Slides forward while the session is used, but never past
    /// `created` plus the absolute maximum age.
    pub expires: OffsetDateTime,
}

/// A pending magic-link token as stored: only the hash of the raw token is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationToken {
    /// What is being verified, e.g. the normalized email address.
    pub identifier: String,
    /// Keyed hash of the raw token. Never the raw token itself.
    pub token: String,
    /// Absolute expiry.
    pub expires: OffsetDateTime,
}

/// The kind of identity an [`Account`] links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AccountKind {
    /// Email magic link.
    Email,
    /// Integrator-verified credentials.
    Credentials,
    /// OAuth 2 provider.
    Oauth,
    /// OpenID Connect provider.
    Oidc,
}

/// A linked identity belonging to a user. One user may have several.
///
/// Two accounts with the same `provider` and `provider_account_id` denote the
/// same identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Account {
    /// Owner of the account.
    pub user_id: String,
    /// Provider identifier.
    pub provider: String,
    /// Identifier of the account at the provider.
    pub provider_account_id: String,
    /// Kind of identity.
    pub kind: AccountKind,
}
