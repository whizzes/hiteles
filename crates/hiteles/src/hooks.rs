//! Policy hooks: where integrators decide, and shape, what the core does.

use std::future::Future;

use time::OffsetDateTime;

use crate::model::{Credentials, User};
use crate::token::Claims;

/// Outcome of [`AuthHooks::on_sign_in`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInDecision {
    /// Let the sign-in proceed.
    Allow,
    /// Refuse it. The flow fails with [`AuthError::AccessDenied`](crate::error::AuthError::AccessDenied).
    Deny,
    /// Stop the flow and send the person elsewhere. Nothing is created or sent.
    /// The HTTP layer decides how to perform the redirect.
    Redirect(String),
}

/// Which flow is asking for a sign-in decision.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum SignInContext<'a> {
    /// A magic link is about to be issued. The user may be a not-yet-persisted placeholder.
    MagicLinkRequest,
    /// A magic link was verified; the user is about to be signed in.
    MagicLinkVerify,
    /// Credentials were accepted by the verifier.
    Credentials {
        /// What was submitted.
        credentials: &'a Credentials,
    },
}

/// Why a token hook is being called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenTrigger {
    /// An existing user signed in.
    SignIn,
    /// A user was created by this sign-in.
    SignUp,
    /// An existing session token is being looked up and re-issued.
    Session,
}

/// What a session lookup knows; input to [`AuthHooks::on_session`].
#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    /// Owner of the session.
    pub user_id: String,
    /// The stored user. Present under the database strategy; under the JWT
    /// strategy no store is consulted, so it is `None`.
    pub user: Option<User>,
    /// Token claims. Present under the JWT strategy only.
    pub claims: Option<Claims>,
    /// When the session expires.
    pub expires: OffsetDateTime,
}

/// Integrator policy. Every method but [`on_session`](Self::on_session) has a
/// permissive default.
pub trait AuthHooks: Send + Sync {
    /// The session value handed back to callers of session lookup.
    type Session: Send;

    /// Decides whether `user` may sign in through this flow. Default: [`SignInDecision::Allow`].
    fn on_sign_in(
        &self,
        user: &User,
        context: &SignInContext<'_>,
    ) -> impl Future<Output = SignInDecision> + Send {
        let _ = (user, context);
        async { SignInDecision::Allow }
    }

    /// Shapes the claims of a session token before it is signed (JWT strategy only).
    ///
    /// Returning `None` vetoes: at sign-in the flow fails with access denied;
    /// at session lookup the session is treated as invalid.
    ///
    /// **Anything added here is readable by the client**: tokens are signed, not
    /// encrypted. Do not put secrets or private data in claims.
    ///
    /// `user` is the signed-in user at sign-in and `None` at session lookup.
    /// Default: pass the claims through unchanged.
    fn on_token(
        &self,
        claims: Claims,
        user: Option<&User>,
        trigger: TokenTrigger,
    ) -> impl Future<Output = Option<Claims>> + Send {
        let _ = (user, trigger);
        async move { Some(claims) }
    }

    /// Builds the session value returned from session lookup.
    fn on_session(&self, info: SessionInfo) -> impl Future<Output = Self::Session> + Send;
}

/// Permissive hooks: allow every sign-in, keep claims, return the plain [`SessionInfo`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultHooks;

impl AuthHooks for DefaultHooks {
    type Session = SessionInfo;

    async fn on_session(&self, info: SessionInfo) -> SessionInfo {
        info
    }
}
