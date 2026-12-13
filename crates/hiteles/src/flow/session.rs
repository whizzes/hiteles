//! Sessions: issuing, looking up, refreshing and ending them, under either strategy.

use std::future::Future;

use time::OffsetDateTime;

use crate::auth::{Auth, Core};
use crate::config::SessionStrategy;
use crate::crypto::{generate_session_token, hash_session_token};
use crate::error::AuthError;
use crate::events::{AuthEvents, SignOutEvent};
use crate::hooks::{AuthHooks, SessionInfo, TokenTrigger};
use crate::model::{Session, User};
use crate::store::{SessionStore, UserStore};
use crate::token::Claims;

/// What a client must hold to prove it is signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionHandle {
    /// A signed session token (JWT strategy).
    Jwt {
        /// The token to hand to the client.
        token: String,
        /// When it stops being valid.
        expires: OffsetDateTime,
    },
    /// A stored session (database strategy). Its `session_token` is the raw
    /// token the client holds; the store only has a keyed hash of it.
    Database(Session),
}

impl SessionHandle {
    /// The opaque value a client should present on later requests.
    pub fn client_token(&self) -> &str {
        match self {
            Self::Jwt { token, .. } => token,
            Self::Database(s) => &s.session_token,
        }
    }

    /// When the session expires.
    pub fn expires(&self) -> OffsetDateTime {
        match self {
            Self::Jwt { expires, .. } => *expires,
            Self::Database(s) => s.expires,
        }
    }
}

/// A successful sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    /// Who signed in.
    pub user: User,
    /// What to hand the client.
    pub session: SessionHandle,
    /// Whether this sign-in created the user.
    pub is_new_user: bool,
}

/// Result of a sign-in attempt that was not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInOutcome {
    /// Signed in.
    SignedIn(SignedIn),
    /// A hook asked to send the person elsewhere instead. Nothing was created.
    Redirect(String),
}

/// Result of a session lookup.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionLookup<S> {
    /// A valid session.
    Active {
        /// The value built by the session hook.
        session: S,
        /// A refreshed handle the client should store in place of the old one:
        /// always set under JWT, set under the database strategy only when the
        /// expiry was extended.
        renewed: Option<SessionHandle>,
    },
    /// No valid session.
    Absent {
        /// `true` when the client presented a token that is no good (unknown,
        /// expired, tampered) and should drop it.
        clear_token: bool,
    },
}

/// Result of [`Auth::sign_out`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignOutOutcome {
    /// Always `true`: the client should drop its token.
    pub clear_token: bool,
}

/// Raw lookup result before hooks run.
#[doc(hidden)]
pub enum RawLookup {
    Absent,
    Jwt(Claims),
    Database {
        session: Session,
        user: User,
        /// Whether the stored expiry was just extended.
        renewed: bool,
    },
}

mod sealed {
    pub trait Sealed {}
}

/// Session strategy marker. Implemented by [`Jwt`] and [`Database`] only.
pub trait SessionMode<St>: sealed::Sealed + Send + Sync + 'static {
    /// The strategy this marker stands for.
    const STRATEGY: SessionStrategy;

    #[doc(hidden)]
    fn issue(
        store: &St,
        core: &Core,
        user: &User,
        claims: Option<Claims>,
    ) -> impl Future<Output = Result<SessionHandle, AuthError>> + Send;

    #[doc(hidden)]
    fn lookup(
        store: &St,
        core: &Core,
        token: &str,
    ) -> impl Future<Output = Result<RawLookup, AuthError>> + Send;

    /// Confirms a user supplied by an integrator component can hold a session.
    ///
    /// JWT: always, as given. Database: the user must exist in the store, and the
    /// stored record is returned. `None` means "not allowed to sign in".
    #[doc(hidden)]
    fn resolve_user(
        store: &St,
        user: User,
    ) -> impl Future<Output = Result<Option<User>, AuthError>> + Send;

    /// The user a session token belongs to, if it is currently valid.
    #[doc(hidden)]
    fn owner(
        store: &St,
        core: &Core,
        token: &str,
    ) -> impl Future<Output = Result<Option<String>, AuthError>> + Send;

    /// A value that identifies the session behind `token` and stays the same
    /// while the session lives, or `None` if the token is no session. Reads no
    /// store: JWT tokens are re-signed on every lookup, so their `jti` is used.
    #[doc(hidden)]
    fn binding(core: &Core, token: &str) -> Option<String>;

    /// Ends the session identified by `token`, returning its owner if known.
    #[doc(hidden)]
    fn revoke(
        store: &St,
        core: &Core,
        token: &str,
    ) -> impl Future<Output = Result<Option<String>, AuthError>> + Send;
}

/// When a JWT session ends no matter how often it is used.
fn absolute_deadline(core: &Core, claims: &Claims) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(claims.iat)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .saturating_add(core.config.session_absolute_max_age)
}

/// Stateless signed-token sessions. Needs no store.
#[derive(Debug, Clone, Copy)]
pub enum Jwt {}

/// Stored sessions. Needs `UserStore + SessionStore`.
#[derive(Debug, Clone, Copy)]
pub enum Database {}

impl sealed::Sealed for Jwt {}
impl sealed::Sealed for Database {}

impl<St: Sync> SessionMode<St> for Jwt {
    const STRATEGY: SessionStrategy = SessionStrategy::Jwt;

    async fn issue(
        _store: &St,
        core: &Core,
        user: &User,
        claims: Option<Claims>,
    ) -> Result<SessionHandle, AuthError> {
        let claims = claims.unwrap_or_else(|| {
            let now = core.config.now();
            Claims::new(&user.id, now, now + core.config.session_max_age)
                .with_audience(core.config.audience.clone())
        });
        let expires = claims.expires();
        let token = core.codec.encode(&claims)?;
        Ok(SessionHandle::Jwt { token, expires })
    }

    async fn lookup(_store: &St, core: &Core, token: &str) -> Result<RawLookup, AuthError> {
        let now = core.config.now();
        Ok(match core.codec.decode(token, now) {
            // Re-signing on every lookup slides `exp`, but `iat` is kept, so
            // the absolute lifetime counts from the sign-in.
            Some(claims) if absolute_deadline(core, &claims) > now => RawLookup::Jwt(claims),
            _ => RawLookup::Absent,
        })
    }

    async fn resolve_user(_store: &St, user: User) -> Result<Option<User>, AuthError> {
        Ok(Some(user))
    }

    async fn owner(_store: &St, core: &Core, token: &str) -> Result<Option<String>, AuthError> {
        Ok(core.codec.decode(token, core.config.now()).map(|c| c.sub))
    }

    fn binding(core: &Core, token: &str) -> Option<String> {
        core.codec
            .decode(token, core.config.now())
            .map(|claims| claims.jti)
    }

    async fn revoke(_store: &St, core: &Core, token: &str) -> Result<Option<String>, AuthError> {
        // Stateless: nothing to delete. Decode only to learn who it was.
        Ok(core.codec.decode(token, core.config.now()).map(|c| c.sub))
    }
}

/// Looks `token` up under every configured secret, so sessions issued just
/// before a secret rotation keep working. Returns the key the session is stored
/// under, which is the hash of `token` and not `token` itself.
async fn find_session<St: UserStore + SessionStore>(
    store: &St,
    core: &Core,
    token: &str,
) -> Result<Option<(String, Session, User)>, AuthError> {
    for secret in &core.config.secrets {
        let key = hash_session_token(secret, token);
        if let Some((session, user)) = store
            .get_session_and_user(&key)
            .await
            .map_err(AuthError::store)?
        {
            return Ok(Some((key, session, user)));
        }
    }
    Ok(None)
}

/// What the client holds is the raw token; the store holds its hash.
fn for_client(mut session: Session, raw_token: &str) -> Session {
    session.session_token = raw_token.to_owned();
    session
}

impl<St: UserStore + SessionStore> SessionMode<St> for Database {
    const STRATEGY: SessionStrategy = SessionStrategy::Database;

    async fn issue(
        store: &St,
        core: &Core,
        user: &User,
        _claims: Option<Claims>,
    ) -> Result<SessionHandle, AuthError> {
        let raw_token = generate_session_token();
        let now = core.config.now();
        let stored = store
            .create_session(Session {
                session_token: hash_session_token(core.config.primary_secret(), &raw_token),
                user_id: user.id.clone(),
                created: now,
                // The absolute age is never shorter than the max age.
                expires: now + core.config.session_max_age,
            })
            .await
            .map_err(AuthError::store)?;
        Ok(SessionHandle::Database(for_client(stored, &raw_token)))
    }

    async fn lookup(store: &St, core: &Core, token: &str) -> Result<RawLookup, AuthError> {
        let Some((key, session, user)) = find_session(store, core, token).await? else {
            return Ok(RawLookup::Absent);
        };
        let mut session = for_client(session, token);

        let now = core.config.now();
        // However active, a session ends a fixed time after sign-in.
        let deadline = session.created + core.config.session_absolute_max_age;
        if session.expires <= now || deadline <= now {
            // Clean up inactive sessions as they are discovered.
            store.delete_session(&key).await.map_err(AuthError::store)?;
            return Ok(RawLookup::Absent);
        }

        // Throttle writes: extend only once update_age has passed since the last extension.
        let max_age = core.config.session_max_age;
        let due = session.expires - max_age + core.config.session_update_age;
        let extended = (now + max_age).min(deadline);
        // Near the deadline the extension shrinks; do not write when it is none.
        let renewed = due <= now && extended > session.expires;
        if renewed {
            let renewed = store
                .update_session_expiry(&key, extended)
                .await
                .map_err(AuthError::store)?;
            match renewed {
                Some(updated) => session = for_client(updated, token),
                // Deleted between lookup and update: treat as gone.
                None => return Ok(RawLookup::Absent),
            }
        }
        Ok(RawLookup::Database {
            session,
            user,
            renewed,
        })
    }

    async fn resolve_user(store: &St, user: User) -> Result<Option<User>, AuthError> {
        store.get_user(&user.id).await.map_err(AuthError::store)
    }

    async fn owner(store: &St, core: &Core, token: &str) -> Result<Option<String>, AuthError> {
        let found = find_session(store, core, token).await?;
        Ok(found
            .filter(|(_, s, _)| s.expires > core.config.now())
            .map(|(_, _, u)| u.id))
    }

    fn binding(_core: &Core, token: &str) -> Option<String> {
        Some(token.to_owned())
    }

    async fn revoke(store: &St, core: &Core, token: &str) -> Result<Option<String>, AuthError> {
        for secret in &core.config.secrets {
            let key = hash_session_token(secret, token);
            if let Some(session) = store.delete_session(&key).await.map_err(AuthError::store)? {
                return Ok(Some(session.user_id));
            }
        }
        Ok(None)
    }
}

impl<St, M, H, Ev, Se, V> Auth<St, M, H, Ev, Se, V>
where
    St: Send + Sync,
    M: SessionMode<St>,
    H: AuthHooks,
    Ev: AuthEvents,
{
    /// Opens a session for `user` under the configured strategy.
    ///
    /// Under JWT the token hook runs first; if it vetoes (returns `None`) the
    /// sign-in fails with [`AuthError::AccessDenied`] and no token is produced.
    pub(crate) async fn issue_session(
        &self,
        user: &User,
        trigger: TokenTrigger,
    ) -> Result<SessionHandle, AuthError> {
        let claims = if M::STRATEGY == SessionStrategy::Jwt {
            let now = self.core.config.now();
            let base = Claims::new(&user.id, now, now + self.core.config.session_max_age)
                .with_audience(self.core.config.audience.clone());
            let (sub, iat, exp, jti, aud) = (
                base.sub.clone(),
                base.iat,
                base.exp,
                base.jti.clone(),
                base.aud.clone(),
            );
            let mut shaped = self
                .hooks
                .on_token(base, Some(user), trigger)
                .await
                .ok_or(AuthError::AccessDenied)?;
            // Identity and lifetime are not the hook's to change.
            (shaped.sub, shaped.iat, shaped.exp, shaped.jti, shaped.aud) =
                (sub, iat, exp, jti, aud);
            Some(shaped)
        } else {
            None
        };
        M::issue(&self.store, &self.core, user, claims).await
    }

    /// Resolves a client's session token into a session.
    ///
    /// Pass `None` when the client sent nothing. Under JWT the token is verified,
    /// passed through the token hook and re-signed with a fresh expiry; under the
    /// database strategy the stored session is checked, cleaned up if expired and
    /// its expiry extended at most once per `session_update_age`.
    ///
    /// # Errors
    /// Store failures are returned, never treated as "no session".
    pub async fn get_session(
        &self,
        session_token: Option<&str>,
    ) -> Result<SessionLookup<H::Session>, AuthError> {
        let Some(token) = session_token else {
            return Ok(SessionLookup::Absent { clear_token: false });
        };
        let absent = Ok(SessionLookup::Absent { clear_token: true });

        let (info, renewed) = match M::lookup(&self.store, &self.core, token).await? {
            RawLookup::Absent => return absent,
            RawLookup::Jwt(claims) => {
                let (sub, iat, jti, aud) = (
                    claims.sub.clone(),
                    claims.iat,
                    claims.jti.clone(),
                    claims.aud.clone(),
                );
                let Some(mut claims) = self
                    .hooks
                    .on_token(claims, None, TokenTrigger::Session)
                    .await
                else {
                    return absent;
                };
                let now = self.core.config.now();
                let expires = (now + self.core.config.session_max_age)
                    .min(absolute_deadline(&self.core, &claims));
                (claims.sub, claims.iat, claims.jti, claims.aud) = (sub, iat, jti, aud);
                claims.exp = expires.unix_timestamp();
                let new_token = self.core.codec.encode(&claims)?;
                let info = SessionInfo {
                    user_id: claims.sub.clone(),
                    user: None,
                    claims: Some(claims),
                    expires,
                };
                (
                    info,
                    Some(SessionHandle::Jwt {
                        token: new_token,
                        expires,
                    }),
                )
            }
            RawLookup::Database {
                session,
                user,
                renewed,
            } => {
                let info = SessionInfo {
                    user_id: user.id.clone(),
                    user: Some(user),
                    claims: None,
                    expires: session.expires,
                };
                (info, renewed.then_some(SessionHandle::Database(session)))
            }
        };

        let session = self.hooks.on_session(info.clone()).await;
        self.events.on_session(&info).await;
        Ok(SessionLookup::Active { session, renewed })
    }

    /// A value that stays the same for as long as the session behind
    /// `session_token` lives, for tying something else to that session, such as
    /// a CSRF token. `None` when the token is not a session (malformed, forged
    /// or, under JWT, expired). Reads no store, so under the database strategy
    /// it does not check that the session exists.
    ///
    /// It is secret: feed it into a signature, never hand it to the client.
    pub fn session_binding(&self, session_token: &str) -> Option<String> {
        M::binding(&self.core, session_token)
    }

    /// Ends the session identified by `session_token`.
    ///
    /// Under the database strategy the stored session is deleted; under JWT the
    /// token is only decoded to report who signed out, since a signed token
    /// cannot be revoked before it expires. Emits the sign-out event when a token
    /// was given. With no token nothing is touched.
    ///
    /// The result always tells the client to drop its token.
    pub async fn sign_out(&self, session_token: Option<&str>) -> Result<SignOutOutcome, AuthError> {
        if let Some(token) = session_token {
            let user_id = M::revoke(&self.store, &self.core, token).await?;
            self.events.on_sign_out(&SignOutEvent { user_id }).await;
        }
        Ok(SignOutOutcome { clear_token: true })
    }
}

impl<St, H, Ev, Se, V> Auth<St, Database, H, Ev, Se, V>
where
    St: UserStore + SessionStore,
    H: AuthHooks,
    Ev: AuthEvents,
{
    /// Ends every session of `user_id`, on every device, and returns how many
    /// there were. Use it when an account may be compromised, after a password
    /// change or when a person asks to be signed out everywhere.
    ///
    /// Only the database strategy has this: a JWT session is stateless and
    /// cannot be revoked before it expires. Emits one sign-out event for the
    /// user, even if they had no sessions.
    ///
    /// # Errors
    /// [`AuthError::Store`] when the store fails; some sessions may then remain.
    pub async fn sign_out_everywhere(&self, user_id: &str) -> Result<u64, AuthError> {
        let ended = self
            .store
            .delete_sessions_for_user(user_id)
            .await
            .map_err(AuthError::store)?;
        self.events
            .on_sign_out(&SignOutEvent {
                user_id: Some(user_id.to_owned()),
            })
            .await;
        Ok(ended)
    }
}
