//! Sign-in with credentials (for example username and password) that the
//! integrator verifies.
//!
//! The core does not store passwords, hash them, register users or rate-limit
//! attempts; all of that belongs to your [`CredentialsVerifier`] and your HTTP
//! layer. The core decides what happens *after* a person is recognized: the
//! sign-in hook, the session, the event.
//!
//! Works under both session strategies. Under [`Jwt`](crate::auth::Jwt) no store
//! is involved at all. Under [`Database`](crate::auth::Database) the verified user
//! must already exist in the [`UserStore`](crate::store::UserStore).
//!
//! # Example
//!
//! ```
//! # futures::executor::block_on(async {
//! use std::convert::Infallible;
//!
//! use hiteles::auth::Auth;
//! use hiteles::config::AuthConfig;
//! use hiteles::flow::credentials::CredentialsVerifier;
//! use hiteles::flow::session::SignInOutcome;
//! use hiteles::model::{Credentials, User};
//! use hiteles::store::NoStore;
//!
//! /// Your verifier: look the person up and check the password hash.
//! /// (Hashing and rate limiting are yours to do here.)
//! struct Verifier;
//! impl CredentialsVerifier for Verifier {
//!     type Error = Infallible;
//!     async fn verify(&self, credentials: &Credentials) -> Result<Option<User>, Infallible> {
//!         let ok = credentials.get("username").map(String::as_str) == Some("alice")
//!             && credentials.get("password").map(String::as_str) == Some("correct horse");
//!         Ok(ok.then(|| User::new("user-1", "alice@example.com")))
//!     }
//! }
//!
//! let config = AuthConfig::builder().secret("change-me-to-a-long-random-value").build().unwrap();
//! let auth = Auth::new(config, NoStore).with_verifier(Verifier);
//!
//! let credentials = Credentials::from([
//!     ("username".to_string(), "alice".to_string()),
//!     ("password".to_string(), "correct horse".to_string()),
//! ]);
//! let SignInOutcome::SignedIn(signed_in) = auth.sign_in_with_credentials(credentials).await.unwrap()
//! else { panic!("expected sign-in") };
//! assert!(!signed_in.is_new_user);
//! // Give `signed_in.session.client_token()` to the client (e.g. in a cookie).
//!
//! let wrong = Credentials::from([("username".to_string(), "alice".to_string())]);
//! assert!(auth.sign_in_with_credentials(wrong).await.is_err());
//! # });
//! ```

use std::future::Future;

use crate::auth::{Auth, SessionMode};
use crate::error::AuthError;
use crate::events::{AuthEvents, SignInEvent};
use crate::flow::session::{SignInOutcome, SignedIn};
use crate::hooks::{AuthHooks, SignInContext, SignInDecision, TokenTrigger};
use crate::model::{Credentials, User};

/// Placeholder for "no verifier configured". Credentials sign-in only exists on
/// an `Auth` that was given a verifier via
/// [`Auth::with_verifier`](crate::auth::Auth::with_verifier).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoVerifier;

/// Checks submitted credentials. Implemented by integrators.
pub trait CredentialsVerifier: Send + Sync {
    /// Failure type of this verifier. Return it only for real failures (database
    /// down), never for "wrong password".
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns the matching user, or `None` when the credentials are not valid.
    ///
    /// Treat an unknown user and a wrong secret identically, including in timing
    /// where you can: the core reports both as the same error.
    fn verify(
        &self,
        credentials: &Credentials,
    ) -> impl Future<Output = Result<Option<User>, Self::Error>> + Send;
}

impl<St, M, H, Ev, Se, Vf> Auth<St, M, H, Ev, Se, Vf>
where
    St: Send + Sync,
    M: SessionMode<St>,
    H: AuthHooks,
    Ev: AuthEvents,
    Vf: CredentialsVerifier,
{
    /// Signs a person in with `credentials`.
    ///
    /// The verifier recognizes them, the sign-in hook gets a say, and a session
    /// is opened under the configured strategy. Never creates, updates or links
    /// users; the result is never marked as a new user.
    ///
    /// # Errors
    /// - [`AuthError::InvalidCredentials`] when the verifier returns no user. The
    ///   same error for an unknown user and a wrong secret.
    /// - [`AuthError::Verifier`] when the verifier itself fails.
    /// - [`AuthError::AccessDenied`] when the sign-in hook denies, the token hook
    ///   vetoes (JWT), or the verified user is not in the store (database).
    /// - [`AuthError::Store`] when a store operation fails.
    pub async fn sign_in_with_credentials(
        &self,
        credentials: Credentials,
    ) -> Result<SignInOutcome, AuthError> {
        let verified = self
            .verifier
            .verify(&credentials)
            .await
            .map_err(AuthError::verifier)?
            .ok_or(AuthError::InvalidCredentials)?;

        let user = M::resolve_user(&self.store, verified)
            .await?
            .ok_or(AuthError::AccessDenied)?;

        let context = SignInContext::Credentials {
            credentials: &credentials,
        };
        match self.hooks.on_sign_in(&user, &context).await {
            SignInDecision::Allow => {}
            SignInDecision::Deny | SignInDecision::DenySilently => {
                return Err(AuthError::AccessDenied);
            }
            SignInDecision::Redirect(to) => return Ok(SignInOutcome::Redirect(to)),
        }

        let session = self.issue_session(&user, TokenTrigger::SignIn).await?;
        self.events
            .on_sign_in(&SignInEvent {
                user: user.clone(),
                is_new_user: false,
            })
            .await;
        Ok(SignInOutcome::SignedIn(SignedIn {
            user,
            session,
            is_new_user: false,
        }))
    }
}
