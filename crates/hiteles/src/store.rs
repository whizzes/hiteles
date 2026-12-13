//! Storage contracts implemented by integrators against their own data layer.
//!
//! Each flow requires only the contracts it uses, so a missing implementation
//! is a build error. One type may implement several (or all) of the traits.
//!
//! General rules for every method:
//! - Looking up something that does not exist is **not an error**: return `None`.
//! - Real failures (connection lost, constraint violated) are returned as `Err`.
//!   The core never retries and never swallows them.
//! - Futures must be `Send`.
//!
//! # Suggested SQL schema
//!
//! hiteles does not prescribe a schema. This is a layout that satisfies the
//! contracts, in generic SQL types. Adapt names and types to your database.
//! Tables map one-to-one to the models in [`crate::model`].
//!
//! ## `users` ([`UserStore`])
//!
//! | Column           | Type        | Constraints                | Maps to               |
//! | ---------------- | ----------- | -------------------------- | --------------------- |
//! | `id`             | text        | primary key                | `User::id`            |
//! | `email`          | text        | not null, **unique**       | `User::email`         |
//! | `email_verified` | timestamp   | nullable                   | `User::email_verified`|
//! | `name`           | text        | nullable                   | `User::name`          |
//! | `image`          | text        | nullable                   | `User::image`         |
//!
//! `email` holds the *normalized* address, so the unique constraint makes
//! lookups by email case-insensitive in effect.
//!
//! ## `sessions` ([`SessionStore`])
//!
//! | Column          | Type      | Constraints                                   | Maps to                |
//! | --------------- | --------- | --------------------------------------------- | ---------------------- |
//! | `session_token` | text      | primary key                                   | `Session::session_token` |
//! | `user_id`       | text      | not null, foreign key `users(id)` on delete cascade | `Session::user_id` |
//! | `created`       | timestamp | not null, never updated                       | `Session::created`     |
//! | `expires`       | timestamp | not null                                      | `Session::expires`     |
//!
//! `session_token` holds a keyed *hash* of the token the client has (see
//! [`hash_session_token`](crate::crypto::hash_session_token)), never the token
//! itself, so a leaked table cannot be replayed as cookies. Size the column for
//! the digest: 64 hex characters, or 128 with the `hmac-sha512` feature.
//! `created` enforces the absolute session lifetime. When adding it to an
//! existing table, backfill `expires` minus the session max age.
//! `delete_user` should remove the user's sessions, which the cascade does.
//! `get_session_and_user` is a join of `sessions` and `users` on `user_id`.
//!
//! ## `verification_tokens` ([`VerificationTokenStore`])
//!
//! | Column       | Type      | Constraints            | Maps to                      |
//! | ------------ | --------- | ---------------------- | ---------------------------- |
//! | `token`      | text      | primary key            | `VerificationToken::token`   |
//! | `identifier` | text      | not null               | `VerificationToken::identifier` |
//! | `expires`    | timestamp | not null               | `VerificationToken::expires` |
//!
//! `token` is the keyed *hash*, never the raw token. Consuming must be a single
//! atomic statement so a token works once, even under concurrent calls, for
//! example `DELETE FROM verification_tokens WHERE token = $1 AND ($2 IS NULL
//! OR identifier = $2) RETURNING identifier, token, expires`. Expired rows are
//! not removed by hiteles on their own, but requesting a new link for an
//! address removes that address's older ones. Index `identifier`: both
//! `latest_verification_token` and `delete_verification_tokens` filter on it.
//!
//! ## `accounts` ([`AccountStore`])
//!
//! | Column                | Type | Constraints                                   | Maps to                    |
//! | --------------------- | ---- | --------------------------------------------- | -------------------------- |
//! | `provider`            | text | not null, part of primary key                 | `Account::provider`        |
//! | `provider_account_id` | text | not null, part of primary key                 | `Account::provider_account_id` |
//! | `user_id`             | text | not null, foreign key `users(id)` on delete cascade | `Account::user_id`  |
//! | `kind`                | text | not null: `email`, `credentials`, `oauth`, `oidc` | `Account::kind`       |
//!
//! The composite primary key `(provider, provider_account_id)` enforces that
//! the same identity is linked only once. Only needed once provider flows exist.
//!
//! ## Notes
//!
//! - Ids and tokens are opaque strings; do not parse them.
//! - Store timestamps in UTC. Any type that round-trips to
//!   [`OffsetDateTime`] works, including integer Unix seconds.
//! - Credentials such as password hashes are not part of hiteles' models. Keep
//!   them in your own table, keyed by `users(id)`.
//!
//! A complete SQLite implementation lives in `examples/magiclink-sqlite`.

use std::future::Future;

use time::OffsetDateTime;

use crate::model::{Account, Session, User, UserUpdate, VerificationToken};

/// A store that stores nothing and implements no store trait.
///
/// Pass it as the store of an `Auth` whose flows need none, such as credentials
/// sign-in under the JWT strategy.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoStore;

/// Persistence of [`User`] records.
pub trait UserStore: Send + Sync {
    /// Failure type of this store.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Stores a new user and returns it as stored.
    fn create_user(&self, user: User) -> impl Future<Output = Result<User, Self::Error>> + Send;

    /// Finds a user by id.
    fn get_user(&self, id: &str) -> impl Future<Output = Result<Option<User>, Self::Error>> + Send;

    /// Finds a user by normalized email address.
    fn get_user_by_email(
        &self,
        email: &str,
    ) -> impl Future<Output = Result<Option<User>, Self::Error>> + Send;

    /// Applies the `Some` fields of `update` and returns the updated user.
    ///
    /// Fields that are `None` must keep their stored value. Updating a user that
    /// does not exist is an error.
    fn update_user(
        &self,
        update: UserUpdate,
    ) -> impl Future<Output = Result<User, Self::Error>> + Send;

    /// Removes a user. Removing an absent user succeeds.
    fn delete_user(&self, id: &str) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Persistence of [`Session`] records for the database session strategy.
pub trait SessionStore: Send + Sync {
    /// Failure type of this store.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Stores a new session and returns it as stored.
    ///
    /// `session.session_token` is already a keyed hash; store it as given.
    fn create_session(
        &self,
        session: Session,
    ) -> impl Future<Output = Result<Session, Self::Error>> + Send;

    /// Returns a session together with its user in one operation.
    ///
    /// Expired sessions are returned as stored; the core decides what to do with them.
    /// Prefer a join where the database supports it.
    fn get_session_and_user(
        &self,
        session_token: &str,
    ) -> impl Future<Output = Result<Option<(Session, User)>, Self::Error>> + Send;

    /// Sets a session's expiry and returns the updated session, or `None` if unknown.
    fn update_session_expiry(
        &self,
        session_token: &str,
        expires: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<Session>, Self::Error>> + Send;

    /// Removes a session and returns it, or `None` if it was unknown.
    fn delete_session(
        &self,
        session_token: &str,
    ) -> impl Future<Output = Result<Option<Session>, Self::Error>> + Send;

    /// Removes every session of `user_id` and returns how many there were. A
    /// user without sessions is not an error: return `0`.
    ///
    /// Must be a single atomic operation, such as
    /// `DELETE FROM sessions WHERE user_id = $1`, so that no session survives
    /// the call.
    fn delete_sessions_for_user(
        &self,
        user_id: &str,
    ) -> impl Future<Output = Result<u64, Self::Error>> + Send;
}

/// Persistence of pending magic-link [`VerificationToken`]s.
pub trait VerificationTokenStore: Send + Sync {
    /// Failure type of this store.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Stores a verification token (already hashed by the core).
    fn create_verification_token(
        &self,
        token: VerificationToken,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// The pending token for `identifier` that expires last, or `None`. Expired
    /// tokens count; the core compares the time. Must not modify anything.
    fn latest_verification_token(
        &self,
        identifier: &str,
    ) -> impl Future<Output = Result<Option<VerificationToken>, Self::Error>> + Send;

    /// Removes every pending token for `identifier`, expired or not, and
    /// returns how many there were. Zero is not an error. For example
    /// `DELETE FROM verification_tokens WHERE identifier = $1`.
    fn delete_verification_tokens(
        &self,
        identifier: &str,
    ) -> impl Future<Output = Result<u64, Self::Error>> + Send;

    /// Returns **and deletes** the token with this hash, atomically, so a token
    /// can be consumed at most once even under concurrent calls.
    ///
    /// When `identifier` is `Some`, only a token issued for that identifier
    /// matches, and a non-matching token must be left in place.
    fn consume_verification_token(
        &self,
        identifier: Option<&str>,
        hashed_token: &str,
    ) -> impl Future<Output = Result<Option<VerificationToken>, Self::Error>> + Send;
}

/// Persistence of linked [`Account`]s. Reserved for provider flows; no flow in
/// this crate calls it yet.
pub trait AccountStore: Send + Sync {
    /// Failure type of this store.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Links an account to its user.
    fn link_account(
        &self,
        account: Account,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Unlinks an account and returns it, or `None` if it was not linked.
    fn unlink_account(
        &self,
        provider: &str,
        provider_account_id: &str,
    ) -> impl Future<Output = Result<Option<Account>, Self::Error>> + Send;

    /// Returns the user owning a linked account.
    fn get_user_by_account(
        &self,
        provider: &str,
        provider_account_id: &str,
    ) -> impl Future<Output = Result<Option<User>, Self::Error>> + Send;
}
