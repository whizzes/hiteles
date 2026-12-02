//! Signed session tokens for the JWT session strategy.
//!
//! Tokens are signed (HS256), **not encrypted**: anyone holding one can read
//! its claims. The default claims therefore carry no personal data; whatever a
//! hook adds is visible to the client.

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::error::AuthError;

const RESERVED: [&str; 5] = ["sub", "iat", "exp", "jti", "aud"];

/// Claims carried by a session token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    /// User id.
    pub sub: String,
    /// Issued-at, seconds since the Unix epoch.
    pub iat: i64,
    /// Expiry, seconds since the Unix epoch.
    pub exp: i64,
    /// Unique token id.
    pub jti: String,
    /// Audience the token is meant for, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Extra claims added by the token hook. Keys that collide with the
    /// standard claims above are dropped when encoding.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Claims {
    /// Claims for `user_id` issued at `iat` and valid until `exp`.
    pub fn new(user_id: impl Into<String>, iat: OffsetDateTime, exp: OffsetDateTime) -> Self {
        Self {
            sub: user_id.into(),
            iat: iat.unix_timestamp(),
            exp: exp.unix_timestamp(),
            jti: crate::crypto::random_hex(16),
            aud: None,
            extra: Map::new(),
        }
    }

    /// Sets the audience claim.
    pub fn with_audience(mut self, audience: Option<String>) -> Self {
        self.aud = audience;
        self
    }

    /// The expiry as a timestamp.
    pub fn expires(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.exp).unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }
}

/// Turns claims into an opaque token string and back.
pub trait SessionTokenCodec: Send + Sync {
    /// Signs `claims` into a token.
    fn encode(&self, claims: &Claims) -> Result<String, AuthError>;

    /// Returns the claims if the signature is valid and `exp` is after `now`.
    /// Any failure yields `None`; callers must not learn why.
    fn decode(&self, token: &str, now: OffsetDateTime) -> Option<Claims>;
}

/// HS256 JWS codec. Signs with the first secret and accepts any of them.
///
/// With an [audience](Self::audience) set, only tokens carrying that `aud` decode.
pub struct JwsCodec {
    secrets: Vec<Vec<u8>>,
    audience: Option<String>,
}

impl JwsCodec {
    /// Builds a codec. `secrets` must be non-empty; the first one signs.
    pub fn new(secrets: Vec<Vec<u8>>) -> Self {
        assert!(!secrets.is_empty(), "JwsCodec needs at least one secret");
        Self {
            secrets,
            audience: None,
        }
    }

    /// Requires decoded tokens to carry exactly this `aud`. Tokens with a
    /// different or missing audience are rejected.
    pub fn audience(mut self, audience: Option<String>) -> Self {
        self.audience = audience;
        self
    }
}

impl SessionTokenCodec for JwsCodec {
    fn encode(&self, claims: &Claims) -> Result<String, AuthError> {
        let mut claims = claims.clone();
        claims.extra.retain(|k, _| !RESERVED.contains(&k.as_str()));
        let key = EncodingKey::from_secret(&self.secrets[0]).map_err(AuthError::Token)?;
        jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &key)
            .map_err(AuthError::Token)
    }

    fn decode(&self, token: &str, now: OffsetDateTime) -> Option<Claims> {
        let mut validation = Validation::new(Algorithm::HS256);
        // Expiry is checked below against the injected clock, not the system clock.
        validation.validate_exp = false;
        validation.required_spec_claims.clear();
        validation.leeway = 0;
        // Audience is checked below; the library check only knows sets of values.
        validation.validate_aud = false;

        for secret in &self.secrets {
            let Ok(key) = DecodingKey::from_secret(secret) else {
                continue;
            };
            if let Ok(data) = jsonwebtoken::decode::<Claims>(token, &key, &validation) {
                let claims = data.claims;
                if self.audience.is_some() && claims.aud != self.audience {
                    return None;
                }
                return (claims.exp > now.unix_timestamp()).then_some(claims);
            }
        }
        None
    }
}
