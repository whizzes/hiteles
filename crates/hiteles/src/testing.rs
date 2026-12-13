//! In-memory store and conformance suite, available with the `testing` feature.
//!
//! [`MemoryStore`] implements every store trait and is meant for tests and
//! examples, not production. [`conformance`] holds checks any real store
//! implementation should pass.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use time::OffsetDateTime;

use crate::email::{MagicLinkSender, VerificationRequest};
use crate::model::{Account, Session, User, UserUpdate, VerificationToken};
use crate::store::{AccountStore, SessionStore, UserStore, VerificationTokenStore};

/// Error returned by [`MemoryStore`] while failure injection is on.
#[derive(Debug, thiserror::Error)]
pub enum MemoryStoreError {
    /// Injected through [`MemoryStore::set_failing`].
    #[error("injected store failure")]
    Injected,
    /// `update_user` on an unknown id.
    #[error("user not found")]
    UserNotFound,
}

#[derive(Default)]
struct State {
    users: HashMap<String, User>,
    sessions: HashMap<String, Session>,
    tokens: Vec<VerificationToken>,
    accounts: Vec<Account>,
    failing: bool,
    calls: usize,
}

/// A thread-safe in-memory implementation of every store trait.
#[derive(Clone, Default)]
pub struct MemoryStore(Arc<Mutex<State>>);

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// While `true`, every store call fails with [`MemoryStoreError::Injected`].
    pub fn set_failing(&self, failing: bool) {
        self.0.lock().unwrap().failing = failing;
    }

    /// Number of store trait calls made so far.
    pub fn call_count(&self) -> usize {
        self.0.lock().unwrap().calls
    }

    /// Snapshot of all stored users.
    pub fn users(&self) -> Vec<User> {
        self.0.lock().unwrap().users.values().cloned().collect()
    }

    /// Snapshot of all stored sessions.
    pub fn sessions(&self) -> Vec<Session> {
        self.0.lock().unwrap().sessions.values().cloned().collect()
    }

    /// Snapshot of all pending verification tokens.
    pub fn verification_tokens(&self) -> Vec<VerificationToken> {
        self.0.lock().unwrap().tokens.clone()
    }

    /// Snapshot of all linked accounts.
    pub fn accounts(&self) -> Vec<Account> {
        self.0.lock().unwrap().accounts.clone()
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> Result<T, MemoryStoreError> {
        let mut state = self.0.lock().unwrap();
        state.calls += 1;
        if state.failing {
            return Err(MemoryStoreError::Injected);
        }
        Ok(f(&mut state))
    }
}

impl UserStore for MemoryStore {
    type Error = MemoryStoreError;

    async fn create_user(&self, user: User) -> Result<User, Self::Error> {
        self.with(|s| {
            s.users.insert(user.id.clone(), user.clone());
            user
        })
    }

    async fn get_user(&self, id: &str) -> Result<Option<User>, Self::Error> {
        self.with(|s| s.users.get(id).cloned())
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, Self::Error> {
        self.with(|s| s.users.values().find(|u| u.email == email).cloned())
    }

    async fn update_user(&self, update: UserUpdate) -> Result<User, Self::Error> {
        self.with(|s| {
            let user = s
                .users
                .get_mut(&update.id)
                .ok_or(MemoryStoreError::UserNotFound)?;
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
            Ok(user.clone())
        })?
    }

    async fn delete_user(&self, id: &str) -> Result<(), Self::Error> {
        self.with(|s| {
            s.users.remove(id);
            s.sessions.retain(|_, sess| sess.user_id != id);
        })
    }
}

impl SessionStore for MemoryStore {
    type Error = MemoryStoreError;

    async fn create_session(&self, session: Session) -> Result<Session, Self::Error> {
        self.with(|s| {
            s.sessions
                .insert(session.session_token.clone(), session.clone());
            session
        })
    }

    async fn get_session_and_user(
        &self,
        session_token: &str,
    ) -> Result<Option<(Session, User)>, Self::Error> {
        self.with(|s| {
            let session = s.sessions.get(session_token)?;
            let user = s.users.get(&session.user_id)?;
            Some((session.clone(), user.clone()))
        })
    }

    async fn update_session_expiry(
        &self,
        session_token: &str,
        expires: OffsetDateTime,
    ) -> Result<Option<Session>, Self::Error> {
        self.with(|s| {
            let session = s.sessions.get_mut(session_token)?;
            session.expires = expires;
            Some(session.clone())
        })
    }

    async fn delete_session(&self, session_token: &str) -> Result<Option<Session>, Self::Error> {
        self.with(|s| s.sessions.remove(session_token))
    }

    async fn delete_sessions_for_user(&self, user_id: &str) -> Result<u64, Self::Error> {
        self.with(|s| {
            let before = s.sessions.len();
            s.sessions.retain(|_, session| session.user_id != user_id);
            (before - s.sessions.len()) as u64
        })
    }
}

impl VerificationTokenStore for MemoryStore {
    type Error = MemoryStoreError;

    async fn create_verification_token(&self, token: VerificationToken) -> Result<(), Self::Error> {
        self.with(|s| s.tokens.push(token))
    }

    async fn latest_verification_token(
        &self,
        identifier: &str,
    ) -> Result<Option<VerificationToken>, Self::Error> {
        self.with(|s| {
            s.tokens
                .iter()
                .filter(|t| t.identifier == identifier)
                .max_by_key(|t| t.expires)
                .cloned()
        })
    }

    async fn delete_verification_tokens(&self, identifier: &str) -> Result<u64, Self::Error> {
        self.with(|s| {
            let before = s.tokens.len();
            s.tokens.retain(|t| t.identifier != identifier);
            (before - s.tokens.len()) as u64
        })
    }

    async fn consume_verification_token(
        &self,
        identifier: Option<&str>,
        hashed_token: &str,
    ) -> Result<Option<VerificationToken>, Self::Error> {
        // The whole find-and-remove happens under one lock, so it is atomic.
        self.with(|s| {
            let pos = s.tokens.iter().position(|t| {
                t.token == hashed_token && identifier.is_none_or(|i| t.identifier == i)
            })?;
            Some(s.tokens.remove(pos))
        })
    }
}

impl AccountStore for MemoryStore {
    type Error = MemoryStoreError;

    async fn link_account(&self, account: Account) -> Result<(), Self::Error> {
        self.with(|s| s.accounts.push(account))
    }

    async fn unlink_account(
        &self,
        provider: &str,
        provider_account_id: &str,
    ) -> Result<Option<Account>, Self::Error> {
        self.with(|s| {
            let pos = s.accounts.iter().position(|a| {
                a.provider == provider && a.provider_account_id == provider_account_id
            })?;
            Some(s.accounts.remove(pos))
        })
    }

    async fn get_user_by_account(
        &self,
        provider: &str,
        provider_account_id: &str,
    ) -> Result<Option<User>, Self::Error> {
        self.with(|s| {
            let account = s
                .accounts
                .iter()
                .find(|a| a.provider == provider && a.provider_account_id == provider_account_id)?;
            s.users.get(&account.user_id).cloned()
        })
    }
}

/// Error returned by [`RecordingSender`] while failure injection is on.
#[derive(Debug, thiserror::Error)]
#[error("injected sender failure")]
pub struct SenderFailure;

/// A [`MagicLinkSender`] that records what it was asked to send.
#[derive(Clone, Default)]
pub struct RecordingSender(Arc<Mutex<(Vec<VerificationRequest>, bool)>>);

impl RecordingSender {
    /// A sender that has sent nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// While `true`, [`send`](MagicLinkSender::send) fails with [`SenderFailure`].
    pub fn set_failing(&self, failing: bool) {
        self.0.lock().unwrap().1 = failing;
    }

    /// Everything sent so far, oldest first.
    pub fn sent(&self) -> Vec<VerificationRequest> {
        self.0.lock().unwrap().0.clone()
    }

    /// The most recent request.
    ///
    /// # Panics
    /// If nothing was sent.
    pub fn last(&self) -> VerificationRequest {
        self.sent().pop().expect("nothing was sent")
    }
}

impl MagicLinkSender for RecordingSender {
    type Error = SenderFailure;

    async fn send(&self, request: VerificationRequest) -> Result<(), SenderFailure> {
        let mut state = self.0.lock().unwrap();
        if state.1 {
            return Err(SenderFailure);
        }
        state.0.push(request);
        Ok(())
    }
}

/// Checks any store implementation should pass. Each function panics on violation.
///
/// Call them from your adapter's tests. The suite never makes up user ids: pass a
/// `new_id` generator returning a different id, in your store's format, on every
/// call. Ids your store cannot represent (say, non-UUIDs for a `UUID` column)
/// are therefore never sent to it.
///
/// ```no_run
/// # use hiteles::testing::{MemoryStore, conformance};
/// # async fn demo() {
/// conformance::run_all(
///     || async { MemoryStore::new() },
///     || uuid::Uuid::new_v4().to_string(),
/// )
/// .await;
/// # }
/// ```
pub mod conformance {
    use super::*;
    use std::future::Future;
    use time::Duration;

    fn t0() -> OffsetDateTime {
        time::macros::datetime!(2030-01-01 00:00 UTC)
    }

    /// Runs every check below, each against its own store from `fresh`.
    ///
    /// `fresh` must resolve to an empty store: checks reuse emails and tokens, so
    /// a database-backed store has to be cleared (or isolated) on each call.
    pub async fn run_all<S, F, Fut>(fresh: F, mut new_id: impl FnMut() -> String)
    where
        S: UserStore + SessionStore + VerificationTokenStore + AccountStore,
        F: Fn() -> Fut,
        Fut: Future<Output = S>,
    {
        user_store(&fresh().await, &mut new_id).await;
        session_store(&fresh().await, &mut new_id).await;
        verification_token_store(&fresh().await).await;
        account_store(&fresh().await, &mut new_id).await;
    }

    /// `UserStore` contract.
    pub async fn user_store<S: UserStore>(store: &S, mut new_id: impl FnMut() -> String) {
        // Lookup of unknown email / id is "not found", not an error.
        assert!(
            store
                .get_user_by_email("nobody@example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.get_user(&new_id()).await.unwrap().is_none());

        let id = new_id();

        let created = store
            .create_user(User::new(id.clone(), "a@example.com"))
            .await
            .unwrap();
        assert_eq!(created.id, id);
        assert_eq!(
            store.get_user(&id).await.unwrap().unwrap().email,
            "a@example.com"
        );
        assert_eq!(
            store
                .get_user_by_email("a@example.com")
                .await
                .unwrap()
                .unwrap()
                .id,
            id
        );

        // Partial update: only the given field changes.
        let mut upd = UserUpdate::new(id.clone());
        upd.email_verified = Some(t0());
        let updated = store.update_user(upd).await.unwrap();
        assert_eq!(updated.email_verified, Some(t0()));
        assert_eq!(updated.email, "a@example.com");
        assert_eq!(updated.name, None);

        // Deleting is idempotent.
        store.delete_user(&id).await.unwrap();
        store.delete_user(&id).await.unwrap();
        assert!(store.get_user(&id).await.unwrap().is_none());
    }

    /// `SessionStore` contract (needs users, hence the extra bound).
    pub async fn session_store<S: SessionStore + UserStore>(
        store: &S,
        mut new_id: impl FnMut() -> String,
    ) {
        assert!(
            store
                .get_session_and_user("missing")
                .await
                .unwrap()
                .is_none()
        );
        // Delete of an unknown token: not found, no error.
        assert!(store.delete_session("missing").await.unwrap().is_none());
        assert!(
            store
                .update_session_expiry("missing", t0())
                .await
                .unwrap()
                .is_none()
        );

        let id = new_id();
        store
            .create_user(User::new(id.clone(), "a@example.com"))
            .await
            .unwrap();
        let session = Session {
            session_token: "tok".into(),
            user_id: id.clone(),
            created: t0(),
            expires: t0() + Duration::days(1),
        };
        store.create_session(session.clone()).await.unwrap();

        // Session and user come back together.
        let (s, u) = store.get_session_and_user("tok").await.unwrap().unwrap();
        assert_eq!(s, session);
        assert_eq!(u.id, id);

        let later = t0() + Duration::days(2);
        assert_eq!(
            store
                .update_session_expiry("tok", later)
                .await
                .unwrap()
                .unwrap()
                .expires,
            later
        );

        // Updating the expiry leaves the creation time alone.
        let (s, _) = store.get_session_and_user("tok").await.unwrap().unwrap();
        assert_eq!(s.created, t0());

        assert_eq!(
            store.delete_session("tok").await.unwrap().unwrap().user_id,
            id
        );
        assert!(store.get_session_and_user("tok").await.unwrap().is_none());

        // Deleting by user removes that user's sessions only.
        assert_eq!(store.delete_sessions_for_user(&id).await.unwrap(), 0);
        let other = new_id();
        store
            .create_user(User::new(other.clone(), "b@example.com"))
            .await
            .unwrap();
        for (token, owner) in [("t1", &id), ("t2", &id), ("t3", &other)] {
            let session = Session {
                session_token: token.into(),
                user_id: owner.clone(),
                created: t0(),
                expires: t0() + Duration::days(1),
            };
            store.create_session(session).await.unwrap();
        }
        assert_eq!(store.delete_sessions_for_user(&id).await.unwrap(), 2);
        assert!(store.get_session_and_user("t1").await.unwrap().is_none());
        assert!(store.get_session_and_user("t2").await.unwrap().is_none());
        assert!(store.get_session_and_user("t3").await.unwrap().is_some());
        assert_eq!(store.delete_sessions_for_user(&id).await.unwrap(), 0);
        store.delete_sessions_for_user(&other).await.unwrap();
    }

    /// `VerificationTokenStore` contract.
    pub async fn verification_token_store<S: VerificationTokenStore>(store: &S) {
        let token = VerificationToken {
            identifier: "a@example.com".into(),
            token: "hash".into(),
            expires: t0(),
        };
        store
            .create_verification_token(token.clone())
            .await
            .unwrap();

        // A non-matching identifier does not match and does not burn the token.
        assert!(
            store
                .consume_verification_token(Some("b@example.com"), "hash")
                .await
                .unwrap()
                .is_none()
        );

        // Consumed once: first call returns it, second finds nothing.
        let first = store
            .consume_verification_token(Some("a@example.com"), "hash")
            .await
            .unwrap();
        assert_eq!(first, Some(token.clone()));
        assert!(
            store
                .consume_verification_token(Some("a@example.com"), "hash")
                .await
                .unwrap()
                .is_none()
        );

        // Without an identifier, the hash alone matches.
        store
            .create_verification_token(token.clone())
            .await
            .unwrap();
        assert_eq!(
            store
                .consume_verification_token(None, "hash")
                .await
                .unwrap(),
            Some(token.clone())
        );

        // The latest token of an identifier is the one expiring last, and
        // looking at it changes nothing.
        assert!(
            store
                .latest_verification_token("a@example.com")
                .await
                .unwrap()
                .is_none()
        );
        let later = VerificationToken {
            token: "hash-later".into(),
            expires: t0() + Duration::hours(1),
            ..token.clone()
        };
        let other = VerificationToken {
            identifier: "b@example.com".into(),
            token: "hash-other".into(),
            expires: t0() + Duration::hours(9),
        };
        for t in [&later, &token, &other] {
            store.create_verification_token(t.clone()).await.unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                store
                    .latest_verification_token("a@example.com")
                    .await
                    .unwrap(),
                Some(later.clone())
            );
        }

        // Deleting by identifier removes all of its tokens and none of another's.
        assert_eq!(
            store
                .delete_verification_tokens("a@example.com")
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .delete_verification_tokens("a@example.com")
                .await
                .unwrap(),
            0
        );
        assert!(
            store
                .consume_verification_token(None, "hash-later")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .consume_verification_token(Some("b@example.com"), "hash-other")
                .await
                .unwrap(),
            Some(other)
        );
    }

    /// `AccountStore` contract.
    pub async fn account_store<S: AccountStore + UserStore>(
        store: &S,
        mut new_id: impl FnMut() -> String,
    ) {
        assert!(
            store
                .get_user_by_account("github", "42")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .unlink_account("github", "42")
                .await
                .unwrap()
                .is_none()
        );

        let id = new_id();
        store
            .create_user(User::new(id.clone(), "a@example.com"))
            .await
            .unwrap();
        let account = Account {
            user_id: id.clone(),
            provider: "github".into(),
            provider_account_id: "42".into(),
            kind: crate::model::AccountKind::Oauth,
        };
        store.link_account(account.clone()).await.unwrap();
        assert_eq!(
            store
                .get_user_by_account("github", "42")
                .await
                .unwrap()
                .unwrap()
                .id,
            id
        );
        assert_eq!(
            store.unlink_account("github", "42").await.unwrap(),
            Some(account)
        );
        assert!(
            store
                .get_user_by_account("github", "42")
                .await
                .unwrap()
                .is_none()
        );
    }
}
