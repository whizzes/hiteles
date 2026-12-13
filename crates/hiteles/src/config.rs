//! Authentication configuration.

use std::sync::Arc;

use time::Duration;

use crate::clock::{Clock, SystemClock};
use crate::crypto::{constant_time_eq, hash_verification_token};
use crate::email::{EmailNormalizer, normalize_email};
use crate::error::AuthError;

/// How a signed-in state is represented.
///
/// The strategy is chosen at the type level when building `Auth`, so a
/// strategy whose stores are missing fails to compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionStrategy {
    /// Stateless signed token held by the client.
    Jwt,
    /// Session row kept by the integrator's `SessionStore`.
    Database,
}

/// Shortest secret [`AuthConfigBuilder::build`] accepts, in bytes. Matches the
/// 256-bit output of the default HMAC-SHA-256 and HS256 signatures.
pub const MIN_SECRET_LEN: usize = 32;

/// Validated settings shared by all flows.
#[derive(Clone)]
pub struct AuthConfig {
    pub(crate) secrets: Vec<Vec<u8>>,
    /// How long a session lives after sign-in or refresh. Default 30 days.
    pub session_max_age: Duration,
    /// Longest a session may live from sign-in, however often it is used.
    /// `session_max_age` slides forward with use; this does not. Default 90
    /// days, or `session_max_age` if that is longer.
    pub session_absolute_max_age: Duration,
    /// Minimum time between database session expiry extensions. Default 24 hours.
    pub session_update_age: Duration,
    /// How long a magic link stays valid. Default 24 hours.
    pub link_max_age: Duration,
    /// How long after a link was issued for an address a request for the same
    /// address is answered without sending another. Default 60 seconds, or
    /// `link_max_age` if that is shorter; zero turns the cooldown off. Must not exceed `link_max_age`.
    pub link_resend_cooldown: Duration,
    /// Audience (`aud`) stamped on session tokens and required when decoding
    /// them. `None` (default) disables the check. JWT strategy only.
    pub audience: Option<String>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) normalize_email: EmailNormalizer,
    pub(crate) generate_verification_token: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field(
                "secrets",
                &format_args!("[{} redacted]", self.secrets.len()),
            )
            .field("session_max_age", &self.session_max_age)
            .field("session_absolute_max_age", &self.session_absolute_max_age)
            .field("session_update_age", &self.session_update_age)
            .field("link_max_age", &self.link_max_age)
            .field("link_resend_cooldown", &self.link_resend_cooldown)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

impl AuthConfig {
    /// Starts building a configuration.
    pub fn builder() -> AuthConfigBuilder {
        AuthConfigBuilder::default()
    }

    /// The secret used for signing and hashing new values.
    pub(crate) fn primary_secret(&self) -> &[u8] {
        &self.secrets[0]
    }

    /// Signs `value` with the first secret, for integration layers that hand a
    /// value to a client and must recognize it later (a CSRF cookie, say).
    /// `purpose` keeps signatures made for one use from passing as another.
    pub fn sign(&self, purpose: &str, value: &str) -> String {
        hash_verification_token(self.primary_secret(), &format!("{purpose}\0{value}"))
    }

    /// Whether `signature` was made by [`sign`](Self::sign) for `purpose` and
    /// `value` with any configured secret. Compares in constant time.
    pub fn verify_signature(&self, purpose: &str, value: &str, signature: &str) -> bool {
        let message = format!("{purpose}\0{value}");
        self.secrets.iter().any(|secret| {
            let expected = hash_verification_token(secret, &message);
            constant_time_eq(expected.as_bytes(), signature.as_bytes())
        })
    }

    /// Canonicalizes `email` with the configured normalizer, the same one the
    /// flows use. Integration layers use it to compare an address they were
    /// given with the one a flow stored.
    ///
    /// # Errors
    /// [`AuthError::InvalidEmail`] (or whatever a custom normalizer returns).
    pub fn normalize_email(&self, email: &str) -> Result<String, AuthError> {
        (self.normalize_email)(email)
    }

    /// The current time according to the configured clock.
    pub fn now(&self) -> time::OffsetDateTime {
        self.clock.now()
    }
}

/// Builder for [`AuthConfig`].
#[derive(Default)]
pub struct AuthConfigBuilder {
    secrets: Vec<Vec<u8>>,
    session_max_age: Option<Duration>,
    session_update_age: Option<Duration>,
    session_absolute_max_age: Option<Duration>,
    link_max_age: Option<Duration>,
    link_resend_cooldown: Option<Duration>,
    audience: Option<String>,
    clock: Option<Arc<dyn Clock>>,
    normalize_email: Option<EmailNormalizer>,
    generate_verification_token: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

impl AuthConfigBuilder {
    /// Adds a secret. The first one added signs and hashes new values; all of
    /// them are accepted when verifying, which allows rotation.
    ///
    /// Every secret must be at least [`MIN_SECRET_LEN`] bytes of high-entropy
    /// data, such as 32 random bytes from a CSPRNG. [`build`](Self::build)
    /// rejects shorter ones.
    pub fn secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        self.secrets.push(secret.into());
        self
    }

    /// Overrides the session max age.
    pub fn session_max_age(mut self, d: Duration) -> Self {
        self.session_max_age = Some(d);
        self
    }

    /// Overrides the absolute session lifetime: how long after sign-in a session
    /// ends even if it is in constant use. Must not be shorter than
    /// [`session_max_age`](Self::session_max_age).
    pub fn session_absolute_max_age(mut self, d: Duration) -> Self {
        self.session_absolute_max_age = Some(d);
        self
    }

    /// Overrides the database session update age.
    pub fn session_update_age(mut self, d: Duration) -> Self {
        self.session_update_age = Some(d);
        self
    }

    /// Overrides the magic-link lifetime.
    pub fn link_max_age(mut self, d: Duration) -> Self {
        self.link_max_age = Some(d);
        self
    }

    /// Overrides the resend cooldown: while a link issued for an address is
    /// younger than this, another request for it sends nothing and keeps the
    /// first link valid. `Duration::ZERO` disables it. This is per address;
    /// limit requests per client in your HTTP layer.
    pub fn link_resend_cooldown(mut self, d: Duration) -> Self {
        self.link_resend_cooldown = Some(d);
        self
    }

    /// Sets the audience for session tokens. Issued tokens carry it as `aud`;
    /// tokens with another or no audience are treated as invalid.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Replaces the system clock, e.g. with a fixed clock in tests.
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Replaces the default [`normalize_email`]. Your function owns validation,
    /// so keep its safety checks.
    pub fn email_normalizer(
        mut self,
        f: impl Fn(&str) -> Result<String, AuthError> + Send + Sync + 'static,
    ) -> Self {
        self.normalize_email = Some(Arc::new(f));
        self
    }

    /// Replaces the default magic-link token generator (32 random bytes, hex).
    /// The function must return unguessable values of at least 32 characters.
    pub fn verification_token_generator(
        mut self,
        f: impl Fn() -> String + Send + Sync + 'static,
    ) -> Self {
        self.generate_verification_token = Some(Arc::new(f));
        self
    }

    /// Validates and builds the configuration.
    ///
    /// # Errors
    /// [`AuthError::Configuration`] when there is no secret, a secret is shorter
    /// than [`MIN_SECRET_LEN`] bytes, or a duration is not positive.
    pub fn build(self) -> Result<AuthConfig, AuthError> {
        if self.secrets.is_empty() {
            return Err(AuthError::Configuration(
                "at least one secret is required".into(),
            ));
        }
        if self.secrets.iter().any(|s| s.len() < MIN_SECRET_LEN) {
            return Err(AuthError::Configuration(format!(
                "secrets must be at least {MIN_SECRET_LEN} bytes"
            )));
        }
        let session_max_age = self.session_max_age.unwrap_or(Duration::days(30));
        let session_update_age = self.session_update_age.unwrap_or(Duration::hours(24));
        let session_absolute_max_age = self
            .session_absolute_max_age
            .unwrap_or_else(|| Duration::days(90).max(session_max_age));
        let link_max_age = self.link_max_age.unwrap_or(Duration::hours(24));
        for (name, d) in [
            ("session_max_age", session_max_age),
            ("session_update_age", session_update_age),
            ("session_absolute_max_age", session_absolute_max_age),
            ("link_max_age", link_max_age),
        ] {
            if !d.is_positive() {
                return Err(AuthError::Configuration(format!("{name} must be positive")));
            }
        }
        let link_resend_cooldown = self
            .link_resend_cooldown
            .unwrap_or_else(|| Duration::seconds(60).min(link_max_age));
        if link_resend_cooldown.is_negative() || link_resend_cooldown > link_max_age {
            return Err(AuthError::Configuration(
                "link_resend_cooldown must be between zero and link_max_age".into(),
            ));
        }
        if session_absolute_max_age < session_max_age {
            return Err(AuthError::Configuration(
                "session_absolute_max_age must not be shorter than session_max_age".into(),
            ));
        }
        if self.audience.as_deref() == Some("") {
            return Err(AuthError::Configuration(
                "audience must not be empty".into(),
            ));
        }
        Ok(AuthConfig {
            secrets: self.secrets,
            session_max_age,
            session_update_age,
            session_absolute_max_age,
            link_max_age,
            link_resend_cooldown,
            audience: self.audience,
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            normalize_email: self
                .normalize_email
                .unwrap_or_else(|| Arc::new(|e: &str| normalize_email(e))),
            generate_verification_token: self.generate_verification_token,
        })
    }
}
