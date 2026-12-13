//! SQLite implementation of hiteles' `UserStore`, `SessionStore` and
//! `VerificationTokenStore`.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, Row, params};
use time::OffsetDateTime;

use hiteles::model::{Session, User, UserUpdate, VerificationToken};
use hiteles::store::{SessionStore, UserStore, VerificationTokenStore};

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id             TEXT PRIMARY KEY,
    email          TEXT NOT NULL UNIQUE,
    email_verified INTEGER,
    name           TEXT,
    image          TEXT
);

CREATE TABLE IF NOT EXISTS verification_tokens (
    token      TEXT PRIMARY KEY,
    identifier TEXT NOT NULL,
    expires    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS verification_tokens_identifier ON verification_tokens (identifier);

CREATE TABLE IF NOT EXISTS sessions (
    session_token TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created       INTEGER NOT NULL,
    expires       INTEGER NOT NULL
);
";

/// One SQLite connection shared behind a mutex. Fine for a CLI; a real service
/// would use a pool. The calls are blocking, which is also fine here.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        f(&self.conn.lock().expect("sqlite mutex poisoned"))
    }
}

fn ts(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

const USER_COLUMNS: &str = "id, email, email_verified, name, image";

fn user_from_row(r: &Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        email: r.get(1)?,
        email_verified: r.get::<_, Option<i64>>(2)?.map(ts),
        name: r.get(3)?,
        image: r.get(4)?,
    })
}

fn session_from_row(r: &Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        session_token: r.get(0)?,
        user_id: r.get(1)?,
        created: ts(r.get(2)?),
        expires: ts(r.get(3)?),
    })
}

fn get_user(c: &Connection, column: &str, value: &str) -> rusqlite::Result<Option<User>> {
    c.query_row(
        &format!("SELECT {USER_COLUMNS} FROM users WHERE {column} = ?1"),
        [value],
        user_from_row,
    )
    .optional()
}

impl UserStore for SqliteStore {
    type Error = rusqlite::Error;

    async fn create_user(&self, user: User) -> Result<User, Self::Error> {
        self.with(|c| {
            c.execute(
                "INSERT INTO users (id, email, email_verified, name, image) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    user.id,
                    user.email,
                    user.email_verified.map(|t| t.unix_timestamp()),
                    user.name,
                    user.image
                ],
            )?;
            Ok(user)
        })
    }

    async fn get_user(&self, id: &str) -> Result<Option<User>, Self::Error> {
        self.with(|c| get_user(c, "id", id))
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, Self::Error> {
        self.with(|c| get_user(c, "email", email))
    }

    async fn update_user(&self, update: UserUpdate) -> Result<User, Self::Error> {
        self.with(|c| {
            let mut user = get_user(c, "id", &update.id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            if let Some(v) = update.email {
                user.email = v;
            }
            if let Some(v) = update.email_verified {
                user.email_verified = Some(v);
            }
            if let Some(v) = update.name {
                user.name = Some(v);
            }
            if let Some(v) = update.image {
                user.image = Some(v);
            }
            c.execute(
                "UPDATE users SET email = ?2, email_verified = ?3, name = ?4, image = ?5 WHERE id = ?1",
                params![
                    user.id,
                    user.email,
                    user.email_verified.map(|t| t.unix_timestamp()),
                    user.name,
                    user.image
                ],
            )?;
            Ok(user)
        })
    }

    async fn delete_user(&self, id: &str) -> Result<(), Self::Error> {
        self.with(|c| {
            c.execute("DELETE FROM users WHERE id = ?1", [id])
                .map(|_| ())
        })
    }
}

impl SessionStore for SqliteStore {
    type Error = rusqlite::Error;

    async fn create_session(&self, session: Session) -> Result<Session, Self::Error> {
        self.with(|c| {
            c.execute(
                "INSERT INTO sessions (session_token, user_id, created, expires) VALUES (?1, ?2, ?3, ?4)",
                params![
                    session.session_token,
                    session.user_id,
                    session.created.unix_timestamp(),
                    session.expires.unix_timestamp()
                ],
            )?;
            Ok(session)
        })
    }

    async fn get_session_and_user(
        &self,
        session_token: &str,
    ) -> Result<Option<(Session, User)>, Self::Error> {
        self.with(|c| {
            c.query_row(
                "SELECT s.session_token, s.user_id, s.created, s.expires,
                        u.id, u.email, u.email_verified, u.name, u.image
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.session_token = ?1",
                [session_token],
                |r| {
                    let session = session_from_row(r)?;
                    let user = User {
                        id: r.get(4)?,
                        email: r.get(5)?,
                        email_verified: r.get::<_, Option<i64>>(6)?.map(ts),
                        name: r.get(7)?,
                        image: r.get(8)?,
                    };
                    Ok((session, user))
                },
            )
            .optional()
        })
    }

    async fn update_session_expiry(
        &self,
        session_token: &str,
        expires: OffsetDateTime,
    ) -> Result<Option<Session>, Self::Error> {
        self.with(|c| {
            c.execute(
                "UPDATE sessions SET expires = ?2 WHERE session_token = ?1",
                params![session_token, expires.unix_timestamp()],
            )?;
            c.query_row(
                "SELECT session_token, user_id, created, expires FROM sessions WHERE session_token = ?1",
                [session_token],
                session_from_row,
            )
            .optional()
        })
    }

    async fn delete_session(&self, session_token: &str) -> Result<Option<Session>, Self::Error> {
        self.with(|c| {
            let found = c
                .query_row(
                    "SELECT session_token, user_id, created, expires FROM sessions WHERE session_token = ?1",
                    [session_token],
                    session_from_row,
                )
                .optional()?;
            c.execute(
                "DELETE FROM sessions WHERE session_token = ?1",
                [session_token],
            )?;
            Ok(found)
        })
    }

    async fn delete_sessions_for_user(&self, user_id: &str) -> Result<u64, Self::Error> {
        self.with(|c| {
            c.execute("DELETE FROM sessions WHERE user_id = ?1", [user_id])
                .map(|deleted| deleted as u64)
        })
    }
}

impl VerificationTokenStore for SqliteStore {
    type Error = rusqlite::Error;

    async fn create_verification_token(&self, token: VerificationToken) -> Result<(), Self::Error> {
        self.with(|c| {
            c.execute(
                "INSERT INTO verification_tokens (token, identifier, expires) VALUES (?1, ?2, ?3)",
                params![
                    token.token,
                    token.identifier,
                    token.expires.unix_timestamp()
                ],
            )
            .map(|_| ())
        })
    }

    async fn latest_verification_token(
        &self,
        identifier: &str,
    ) -> Result<Option<VerificationToken>, Self::Error> {
        self.with(|c| {
            c.query_row(
                "SELECT identifier, token, expires FROM verification_tokens
                 WHERE identifier = ?1 ORDER BY expires DESC LIMIT 1",
                [identifier],
                |r| {
                    Ok(VerificationToken {
                        identifier: r.get(0)?,
                        token: r.get(1)?,
                        expires: ts(r.get(2)?),
                    })
                },
            )
            .optional()
        })
    }

    async fn delete_verification_tokens(&self, identifier: &str) -> Result<u64, Self::Error> {
        self.with(|c| {
            c.execute(
                "DELETE FROM verification_tokens WHERE identifier = ?1",
                [identifier],
            )
            .map(|deleted| deleted as u64)
        })
    }

    /// `DELETE ... RETURNING` is a single statement, so a token is consumed at
    /// most once. With an identifier, a token issued for someone else is not
    /// matched and stays in place.
    async fn consume_verification_token(
        &self,
        identifier: Option<&str>,
        hashed_token: &str,
    ) -> Result<Option<VerificationToken>, Self::Error> {
        self.with(|c| {
            c.query_row(
                "DELETE FROM verification_tokens
                 WHERE token = ?1 AND (?2 IS NULL OR identifier = ?2)
                 RETURNING identifier, token, expires",
                params![hashed_token, identifier],
                |r| {
                    Ok(VerificationToken {
                        identifier: r.get(0)?,
                        token: r.get(1)?,
                        expires: ts(r.get(2)?),
                    })
                },
            )
            .optional()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiteles::testing::conformance;

    fn store() -> SqliteStore {
        SqliteStore::open(":memory:").unwrap()
    }

    fn new_id() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    #[tokio::test]
    async fn user_store_conforms() {
        conformance::user_store(&store(), new_id).await;
    }

    #[tokio::test]
    async fn session_store_conforms() {
        conformance::session_store(&store(), new_id).await;
    }

    #[tokio::test]
    async fn duplicate_email_is_rejected() {
        let store = store();
        store
            .create_user(User::new(new_id(), "a@example.com"))
            .await
            .unwrap();
        assert!(
            store
                .create_user(User::new(new_id(), "a@example.com"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn deleting_a_user_removes_their_sessions() {
        let store = store();
        let user = store
            .create_user(User::new(new_id(), "a@example.com"))
            .await
            .unwrap();
        store
            .create_session(Session {
                session_token: "tok".into(),
                user_id: user.id.clone(),
                created: OffsetDateTime::UNIX_EPOCH,
                expires: OffsetDateTime::UNIX_EPOCH,
            })
            .await
            .unwrap();

        store.delete_user(&user.id).await.unwrap();

        assert!(store.delete_session("tok").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn verification_token_store_conforms() {
        conformance::verification_token_store(&store()).await;
    }
}
