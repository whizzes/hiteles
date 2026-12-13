//! What the HTTP layer needs from [`Auth`], so its type parameters stay here.

use std::future::Future;

use hiteles::auth::{Auth, SessionMode};
use hiteles::config::AuthConfig;
use hiteles::email::{MagicLinkDelivery, MagicLinkSender};
use hiteles::error::AuthError;
use hiteles::events::AuthEvents;
use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::flow::magic_link::MagicLinkOutcome;
use hiteles::flow::session::{SessionLookup, SignInOutcome, SignOutOutcome};
use hiteles::hooks::{AuthHooks, SessionInfo};
use hiteles::model::{Credentials, User};
use hiteles::store::{UserStore, VerificationTokenStore};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

/// A session value (your [`AuthHooks::Session`]) this crate can work with.
/// Implemented for [`SessionInfo`].
pub trait AxumSession: Clone + Send + Sync + 'static {
    /// Id of the signed-in user.
    fn user_id(&self) -> &str;

    /// The user record, if the session already carries it.
    fn user(&self) -> Option<&User> {
        None
    }

    /// What `GET /session` shows the client. Include nothing private.
    fn to_json(&self) -> Value;
}

impl AxumSession for SessionInfo {
    fn user_id(&self) -> &str {
        &self.user_id
    }

    fn user(&self) -> Option<&User> {
        self.user.as_ref()
    }

    fn to_json(&self) -> Value {
        json!({
            "userId": self.user_id,
            "user": self.user.as_ref().map(|u| json!({
                "name": u.name,
                "email": u.email,
                "image": u.image,
            })),
            "expires": self.expires.format(&Rfc3339).ok(),
        })
    }
}

/// Session lookup and sign-out. Implemented by every [`Auth`] whose session
/// value is an [`AxumSession`].
pub trait SessionBackend: Send + Sync + 'static {
    /// The session value.
    type Session: AxumSession;

    /// The auth configuration.
    fn config(&self) -> &AuthConfig;

    /// See [`Auth::session_binding`].
    fn session_binding(&self, token: &str) -> Option<String>;

    /// See [`Auth::get_session`].
    fn get_session(
        &self,
        token: Option<&str>,
    ) -> impl Future<Output = Result<SessionLookup<Self::Session>, AuthError>> + Send;

    /// See [`Auth::sign_out`].
    fn sign_out(
        &self,
        token: Option<&str>,
    ) -> impl Future<Output = Result<SignOutOutcome, AuthError>> + Send;
}

/// Loading user records. Implemented when the store is a [`UserStore`].
pub trait UserBackend: SessionBackend {
    /// The user with this id.
    fn get_user(&self, id: &str) -> impl Future<Output = Result<Option<User>, AuthError>> + Send;
}

/// Magic-link sign-in. Implemented once a sender is configured.
pub trait MagicLinkBackend: SessionBackend {
    /// See [`Auth::request_magic_link`].
    fn request_magic_link(
        &self,
        email: &str,
    ) -> impl Future<Output = Result<MagicLinkOutcome, AuthError>> + Send;

    /// See [`Auth::verify_magic_link`].
    fn verify_magic_link(
        &self,
        token: &str,
        email: Option<&str>,
        current_session: Option<&str>,
    ) -> impl Future<Output = Result<SignInOutcome, AuthError>> + Send;
}

/// Credentials sign-in. Implemented once a verifier is configured.
pub trait CredentialsBackend: SessionBackend {
    /// See [`Auth::sign_in_with_credentials`].
    fn sign_in_with_credentials(
        &self,
        credentials: Credentials,
    ) -> impl Future<Output = Result<SignInOutcome, AuthError>> + Send;
}

impl<St, M, H, Ev, Se, V> SessionBackend for Auth<St, M, H, Ev, Se, V>
where
    St: Send + Sync + 'static,
    M: SessionMode<St>,
    H: AuthHooks + 'static,
    H::Session: AxumSession,
    Ev: AuthEvents + 'static,
    Se: Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    type Session = H::Session;

    fn config(&self) -> &AuthConfig {
        Auth::config(self)
    }

    fn session_binding(&self, token: &str) -> Option<String> {
        Auth::session_binding(self, token)
    }

    fn get_session(
        &self,
        token: Option<&str>,
    ) -> impl Future<Output = Result<SessionLookup<Self::Session>, AuthError>> + Send {
        Auth::get_session(self, token)
    }

    fn sign_out(
        &self,
        token: Option<&str>,
    ) -> impl Future<Output = Result<SignOutOutcome, AuthError>> + Send {
        Auth::sign_out(self, token)
    }
}

impl<St, M, H, Ev, Se, V> UserBackend for Auth<St, M, H, Ev, Se, V>
where
    Self: SessionBackend,
    St: UserStore,
{
    async fn get_user(&self, id: &str) -> Result<Option<User>, AuthError> {
        self.store().get_user(id).await.map_err(AuthError::store)
    }
}

impl<St, M, H, Ev, S, V> MagicLinkBackend for Auth<St, M, H, Ev, MagicLinkDelivery<S>, V>
where
    Self: SessionBackend,
    St: UserStore + VerificationTokenStore,
    M: SessionMode<St>,
    H: AuthHooks,
    Ev: AuthEvents,
    S: MagicLinkSender,
    V: Send + Sync,
{
    fn request_magic_link(
        &self,
        email: &str,
    ) -> impl Future<Output = Result<MagicLinkOutcome, AuthError>> + Send {
        Auth::request_magic_link(self, email)
    }

    fn verify_magic_link(
        &self,
        token: &str,
        email: Option<&str>,
        current_session: Option<&str>,
    ) -> impl Future<Output = Result<SignInOutcome, AuthError>> + Send {
        Auth::verify_magic_link(self, token, email, current_session)
    }
}

impl<St, M, H, Ev, Se, V> CredentialsBackend for Auth<St, M, H, Ev, Se, V>
where
    Self: SessionBackend,
    St: Send + Sync,
    M: SessionMode<St>,
    H: AuthHooks,
    Ev: AuthEvents,
    Se: Send + Sync,
    V: CredentialsVerifier,
{
    fn sign_in_with_credentials(
        &self,
        credentials: Credentials,
    ) -> impl Future<Output = Result<SignInOutcome, AuthError>> + Send {
        Auth::sign_in_with_credentials(self, credentials)
    }
}
