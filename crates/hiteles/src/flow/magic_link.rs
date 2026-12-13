//! Passwordless sign-in through a single-use link sent to an email address.
//!
//! 1. [`Auth::request_magic_link`]: normalize the email, ask the sign-in hook,
//!    generate a token, store its keyed hash and deliver the link.
//! 2. [`Auth::verify_magic_link`]: consume the token, ask the hook again, create
//!    or update the user (marking the email verified) and open a session.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "testing")] {
//! # futures::executor::block_on(async {
//! use hiteles::auth::Auth;
//! use hiteles::config::AuthConfig;
//! use hiteles::flow::session::SignInOutcome;
//! use hiteles::testing::{MemoryStore, RecordingSender};
//!
//! let sender = RecordingSender::new();
//! let config = AuthConfig::builder().secret("change-me-to-a-long-random-value").build().unwrap();
//! let auth = Auth::new(config, MemoryStore::new()).with_magic_link(
//!     sender.clone(),
//!     |email: &str, token: &str| format!("https://example.com/verify?email={email}&token={token}"),
//! );
//!
//! // 1. The person asks for a link; your sender delivers `request.url`.
//! auth.request_magic_link("Alice@Example.com").await.unwrap();
//! let request = sender.last();
//! assert_eq!(request.identifier, "alice@example.com");
//!
//! // 2. They click it; your HTTP layer passes the token and email back.
//! let outcome = auth
//!     .verify_magic_link(&request.token, Some(&request.identifier), None)
//!     .await
//!     .unwrap();
//! let SignInOutcome::SignedIn(signed_in) = outcome else { panic!("expected sign-in") };
//! assert!(signed_in.is_new_user);
//! // Give `signed_in.session.client_token()` to the client (e.g. in a cookie).
//!
//! // The link works once.
//! assert!(auth.verify_magic_link(&request.token, None, None).await.is_err());
//! # });
//! # }
//! ```

use futures::future::try_join;
use time::OffsetDateTime;

use crate::auth::{Auth, SessionMode};
use crate::crypto::{generate_verification_token, hash_verification_token};
use crate::email::{MagicLinkDelivery, MagicLinkSender, VerificationRequest};
use crate::error::AuthError;
use crate::events::{AuthEvents, SignInEvent};
use crate::flow::session::{SignInOutcome, SignedIn};
use crate::hooks::{AuthHooks, SignInContext, SignInDecision, TokenTrigger};
use crate::model::{User, UserUpdate, VerificationToken};
use crate::store::{UserStore, VerificationTokenStore};

/// Result of [`Auth::request_magic_link`].
///
/// Its shape does not reveal whether a user with that email already exists.
/// [`Requested`](Self::Requested) is also returned, with nothing sent, when the
/// sign-in hook answers [`SignInDecision::DenySilently`] and while a link
/// issued less than the resend cooldown ago is still pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagicLinkOutcome {
    /// The request was accepted. A link was issued and handed to the sender,
    /// unless the sign-in hook silently refused it.
    Requested {
        /// The normalized email the link was requested for.
        identifier: String,
        /// When the link stops working.
        expires: OffsetDateTime,
    },
    /// A hook asked to send the person elsewhere. No token was stored or sent.
    Redirect(String),
}

impl<St, M, H, Ev, S, V> Auth<St, M, H, Ev, MagicLinkDelivery<S>, V>
where
    St: UserStore + VerificationTokenStore,
    M: SessionMode<St>,
    H: AuthHooks,
    Ev: AuthEvents,
    S: MagicLinkSender,
{
    /// Starts a magic-link sign-in for `email`.
    ///
    /// This flow needs the store to implement both [`UserStore`] and
    /// [`VerificationTokenStore`]. With only the first, the method does not
    /// exist, and calling it is a compile error:
    ///
    /// ```compile_fail,E0599
    /// # use std::convert::Infallible;
    /// # use hiteles::{auth::Auth, config::AuthConfig, email::*, model::*, store::*};
    /// # struct Sender;
    /// # impl MagicLinkSender for Sender {
    /// #     type Error = Infallible;
    /// #     async fn send(&self, _: VerificationRequest) -> Result<(), Infallible> { Ok(()) }
    /// # }
    /// # struct UsersOnly;
    /// # impl UserStore for UsersOnly {
    /// #     type Error = Infallible;
    /// #     async fn create_user(&self, u: User) -> Result<User, Infallible> { Ok(u) }
    /// #     async fn get_user(&self, _: &str) -> Result<Option<User>, Infallible> { Ok(None) }
    /// #     async fn get_user_by_email(&self, _: &str) -> Result<Option<User>, Infallible> { Ok(None) }
    /// #     async fn update_user(&self, u: UserUpdate) -> Result<User, Infallible> { Ok(User::new(u.id, "")) }
    /// #     async fn delete_user(&self, _: &str) -> Result<(), Infallible> { Ok(()) }
    /// # }
    /// # async fn demo() {
    /// let config = AuthConfig::builder().secret("s-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx").build().unwrap();
    /// let auth = Auth::new(config, UsersOnly).with_magic_link(Sender, |_: &str, _: &str| String::new());
    /// let _ = auth.request_magic_link("a@example.com").await;
    /// # }
    /// ```
    ///
    /// The same code compiles once the store also implements
    /// [`VerificationTokenStore`]:
    ///
    /// ```
    /// # use std::convert::Infallible;
    /// # use hiteles::{auth::Auth, config::AuthConfig, email::*, model::*, store::*};
    /// # struct Sender;
    /// # impl MagicLinkSender for Sender {
    /// #     type Error = Infallible;
    /// #     async fn send(&self, _: VerificationRequest) -> Result<(), Infallible> { Ok(()) }
    /// # }
    /// # struct UsersOnly;
    /// # impl UserStore for UsersOnly {
    /// #     type Error = Infallible;
    /// #     async fn create_user(&self, u: User) -> Result<User, Infallible> { Ok(u) }
    /// #     async fn get_user(&self, _: &str) -> Result<Option<User>, Infallible> { Ok(None) }
    /// #     async fn get_user_by_email(&self, _: &str) -> Result<Option<User>, Infallible> { Ok(None) }
    /// #     async fn update_user(&self, u: UserUpdate) -> Result<User, Infallible> { Ok(User::new(u.id, "")) }
    /// #     async fn delete_user(&self, _: &str) -> Result<(), Infallible> { Ok(()) }
    /// # }
    /// # impl VerificationTokenStore for UsersOnly {
    /// #     type Error = Infallible;
    /// #     async fn create_verification_token(&self, _: VerificationToken) -> Result<(), Infallible> { Ok(()) }
    /// #     async fn latest_verification_token(&self, _: &str)
    /// #         -> Result<Option<VerificationToken>, Infallible> { Ok(None) }
    /// #     async fn delete_verification_tokens(&self, _: &str) -> Result<u64, Infallible> { Ok(0) }
    /// #     async fn consume_verification_token(&self, _: Option<&str>, _: &str)
    /// #         -> Result<Option<VerificationToken>, Infallible> { Ok(None) }
    /// # }
    /// # async fn demo() {
    /// let config = AuthConfig::builder().secret("s-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx").build().unwrap();
    /// let auth = Auth::new(config, UsersOnly).with_magic_link(Sender, |_: &str, _: &str| String::new());
    /// let _ = auth.request_magic_link("a@example.com").await;
    /// # }
    /// ```
    ///
    /// # Errors
    /// - [`AuthError::InvalidEmail`] when the address does not pass normalization.
    /// - [`AuthError::AccessDenied`] when the sign-in hook answers
    ///   [`SignInDecision::Deny`]. Do not show this to the person asking: it
    ///   tells them the address may not sign in. `hiteles-axum` hides it.
    /// - [`AuthError::Store`] / [`AuthError::Sender`] when storing or delivering fails.
    ///
    /// # Repeated requests
    /// Asking again for an address within [`link_resend_cooldown`] of the last
    /// link returns [`MagicLinkOutcome::Requested`] with that link's expiry and
    /// sends nothing; the first link stays valid. After the cooldown a new
    /// request sends a new link and **invalidates every older one** for that
    /// address. Bounding requests per client or per network is up to the
    /// caller: this limit is per address.
    ///
    /// [`link_resend_cooldown`]: crate::config::AuthConfig::link_resend_cooldown
    pub async fn request_magic_link(&self, email: &str) -> Result<MagicLinkOutcome, AuthError> {
        let config = &self.core.config;
        let identifier = (config.normalize_email)(email)?;

        // The hook sees the stored user, or a placeholder if the person is new.
        let user = self
            .store
            .get_user_by_email(&identifier)
            .await
            .map_err(AuthError::store)?
            .unwrap_or_else(|| placeholder_user(&identifier));
        let expires = config.now() + config.link_max_age;
        match self
            .hooks
            .on_sign_in(&user, &SignInContext::MagicLinkRequest)
            .await
        {
            SignInDecision::Allow => {}
            SignInDecision::Deny => return Err(AuthError::AccessDenied),
            SignInDecision::DenySilently => {
                return Ok(MagicLinkOutcome::Requested {
                    identifier,
                    expires,
                });
            }
            SignInDecision::Redirect(to) => return Ok(MagicLinkOutcome::Redirect(to)),
        }

        // A link issued moments ago stands; do not mail again or void it.
        let cooldown = config.link_resend_cooldown;
        if cooldown.is_positive()
            && let Some(pending) = self
                .store
                .latest_verification_token(&identifier)
                .await
                .map_err(AuthError::store)?
        {
            let issued = pending.expires - config.link_max_age;
            let now = config.now();
            if pending.expires > now && now < issued + cooldown {
                return Ok(MagicLinkOutcome::Requested {
                    identifier,
                    expires: pending.expires,
                });
            }
        }

        let raw_token = match &config.generate_verification_token {
            Some(generate) => generate(),
            None => generate_verification_token(),
        };

        let request = VerificationRequest {
            identifier: identifier.clone(),
            url: self.sender.links.build(&identifier, &raw_token),
            token: raw_token.clone(),
            expires,
        };
        let stored = VerificationToken {
            identifier: identifier.clone(),
            token: hash_verification_token(config.primary_secret(), &raw_token),
            expires,
        };

        // Only the newest link works: older ones for this address stop here.
        self.store
            .delete_verification_tokens(&identifier)
            .await
            .map_err(AuthError::store)?;

        // Independent of each other, so run together. If one fails the request
        // fails. A token stored without a delivered link would hold the
        // cooldown against the person's next try, so it is removed again.
        let issued = try_join(
            async {
                self.sender
                    .sender
                    .send(request)
                    .await
                    .map_err(AuthError::sender)
            },
            async {
                self.store
                    .create_verification_token(stored)
                    .await
                    .map_err(AuthError::store)
            },
        )
        .await;
        if let Err(error) = issued {
            let _ = self.store.delete_verification_tokens(&identifier).await;
            return Err(error);
        }

        Ok(MagicLinkOutcome::Requested {
            identifier,
            expires,
        })
    }

    /// Completes a magic-link sign-in.
    ///
    /// `token` is the raw token from the link. `email` is the address carried in
    /// the link, if the link carries one; when given it must match the address
    /// the token was issued for. `current_session` is the client's current
    /// session token, if any: when it belongs to a different user it is ended
    /// before the new session is opened.
    ///
    /// The token is consumed even when a later step (hook, store) fails, so a
    /// link can never be retried.
    ///
    /// # Errors
    /// - [`AuthError::InvalidVerificationToken`] for an unknown, reused, expired
    ///   or mismatched token.
    /// - [`AuthError::AccessDenied`] when the sign-in hook (or the token hook,
    ///   under JWT) denies.
    /// - [`AuthError::Store`] when a store operation fails.
    pub async fn verify_magic_link(
        &self,
        token: &str,
        email: Option<&str>,
        current_session: Option<&str>,
    ) -> Result<SignInOutcome, AuthError> {
        let config = &self.core.config;

        let expected = match email {
            Some(e) => Some(
                (config.normalize_email)(e)
                    .map_err(|_| AuthError::InvalidVerificationToken { expired: false })?,
            ),
            None => None,
        };

        let found = self.consume_token(expected.as_deref(), token).await?;
        let Some(found) = found else {
            return Err(AuthError::InvalidVerificationToken { expired: false });
        };
        if found.expires <= config.now() {
            return Err(AuthError::InvalidVerificationToken { expired: true });
        }
        // Defense in depth: stores are told the identifier but are third-party code.
        if expected.as_deref().is_some_and(|e| e != found.identifier) {
            return Err(AuthError::InvalidVerificationToken { expired: false });
        }
        let identifier = found.identifier;

        let existing = self
            .store
            .get_user_by_email(&identifier)
            .await
            .map_err(AuthError::store)?;

        let candidate = existing
            .clone()
            .unwrap_or_else(|| placeholder_user(&identifier));
        match self
            .hooks
            .on_sign_in(&candidate, &SignInContext::MagicLinkVerify)
            .await
        {
            SignInDecision::Allow => {}
            SignInDecision::Deny | SignInDecision::DenySilently => {
                return Err(AuthError::AccessDenied);
            }
            SignInDecision::Redirect(to) => return Ok(SignInOutcome::Redirect(to)),
        }

        let now = config.now();
        let (user, is_new_user) = match existing {
            Some(user) => {
                let mut update = UserUpdate::new(&user.id);
                update.email_verified = Some(now);
                let user = self
                    .store
                    .update_user(update)
                    .await
                    .map_err(AuthError::store)?;
                self.events.on_user_updated(&user).await;
                (user, false)
            }
            None => {
                let mut user = candidate;
                user.email_verified = Some(now);
                let user = self
                    .store
                    .create_user(user)
                    .await
                    .map_err(AuthError::store)?;
                self.events.on_user_created(&user).await;
                (user, true)
            }
        };

        // Signing in as someone else replaces the current session instead of leaving it behind.
        if let Some(current) = current_session {
            let owner = M::owner(&self.store, &self.core, current).await?;
            if owner.is_some_and(|id| id != user.id) {
                M::revoke(&self.store, &self.core, current).await?;
            }
        }

        let trigger = if is_new_user {
            TokenTrigger::SignUp
        } else {
            TokenTrigger::SignIn
        };
        let session = self.issue_session(&user, trigger).await?;

        self.events
            .on_sign_in(&SignInEvent {
                user: user.clone(),
                is_new_user,
            })
            .await;
        Ok(SignInOutcome::SignedIn(SignedIn {
            user,
            session,
            is_new_user,
        }))
    }

    /// Consumes the stored token matching `raw`, trying every configured secret
    /// so links issued just before a secret rotation keep working.
    async fn consume_token(
        &self,
        identifier: Option<&str>,
        raw: &str,
    ) -> Result<Option<VerificationToken>, AuthError> {
        for secret in &self.core.config.secrets {
            let hashed = hash_verification_token(secret, raw);
            let found = self
                .store
                .consume_verification_token(identifier, &hashed)
                .await
                .map_err(AuthError::store)?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }
}

/// A not-yet-persisted user, so hooks have something to inspect.
fn placeholder_user(email: &str) -> User {
    User::new(uuid::Uuid::new_v4().to_string(), email)
}
