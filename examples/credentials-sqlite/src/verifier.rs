//! The piece hiteles delegates to you: deciding whether credentials are valid.

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};

use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::model::{Credentials, User};
use hiteles::store::UserStore;

use crate::store::SqliteStore;

/// Hashes a password into a PHC string (Argon2id, random salt).
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string())
}

/// Infrastructure failures of the verifier. A wrong password is *not* an error:
/// it is `Ok(None)`.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("database error: {0}")]
    Store(#[from] rusqlite::Error),
    #[error("stored password hash is unusable: {0}")]
    Hash(String),
}

/// Looks the user up by name and checks the password against its Argon2 hash.
pub struct PasswordCheck {
    store: SqliteStore,
    /// Verified against when the user does not exist, so an unknown user costs
    /// about as much time as a wrong password.
    dummy_hash: String,
}

impl PasswordCheck {
    pub fn new(store: SqliteStore) -> Result<Self, argon2::password_hash::Error> {
        Ok(Self {
            store,
            dummy_hash: hash_password("dummy password for timing")?,
        })
    }

    fn matches(hash: &str, password: &str) -> Result<bool, VerifyError> {
        let parsed = PasswordHash::new(hash).map_err(|e| VerifyError::Hash(e.to_string()))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }
}

impl CredentialsVerifier for PasswordCheck {
    type Error = VerifyError;

    async fn verify(&self, credentials: &Credentials) -> Result<Option<User>, VerifyError> {
        let (Some(username), Some(password)) =
            (credentials.get("username"), credentials.get("password"))
        else {
            return Ok(None);
        };

        let user = self.store.get_user_by_email(username).await?;
        let stored_hash = match &user {
            Some(user) => self.store.password_hash(&user.id)?,
            None => None,
        };

        match (user, stored_hash) {
            (Some(user), Some(hash)) => Ok(Self::matches(&hash, password)?.then_some(user)),
            _ => {
                // Unknown user (or one with no password): burn the same work, answer "no".
                Self::matches(&self.dummy_hash, password)?;
                Ok(None)
            }
        }
    }
}
