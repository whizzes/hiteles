//! Database session tokens reach the store only as keyed hashes.

use std::convert::Infallible;

use hiteles::auth::Auth;
use hiteles::clock::FixedClock;
use hiteles::config::AuthConfig;
use hiteles::crypto::{hash_session_token, hash_verification_token};
use hiteles::email::NoSender;
use hiteles::events::NoEvents;
use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::flow::session::{Database, SessionHandle, SessionLookup, SignInOutcome};
use hiteles::hooks::DefaultHooks;
use hiteles::model::{Credentials, User};
use hiteles::store::{SessionStore, UserStore};
use hiteles::testing::MemoryStore;
use time::Duration;

const OLD: &str = "old-secret-old-secret-old-secret-";
const NEW: &str = "new-secret-new-secret-new-secret-";

struct Anyone;
impl CredentialsVerifier for Anyone {
    type Error = Infallible;
    async fn verify(&self, c: &Credentials) -> Result<Option<User>, Infallible> {
        Ok(c.get("id")
            .map(|id| User::new(id, format!("{id}@example.com"))))
    }
}

type DbAuth = Auth<MemoryStore, Database, DefaultHooks, NoEvents, NoSender, Anyone>;

fn config(clock: &FixedClock, secrets: &[&str]) -> AuthConfig {
    let mut builder = AuthConfig::builder().clock(clock.clone());
    for secret in secrets {
        builder = builder.secret(*secret);
    }
    builder.build().unwrap()
}

async fn auth_with(clock: &FixedClock, store: &MemoryStore, secrets: &[&str]) -> DbAuth {
    store
        .create_user(User::new("u1", "u1@example.com"))
        .await
        .ok();
    Auth::new(config(clock, secrets), store.clone())
        .database_sessions()
        .with_verifier(Anyone)
}

async fn sign_in(auth: &DbAuth, id: &str) -> SessionHandle {
    let credentials = Credentials::from([("id".to_string(), id.to_string())]);
    match auth.sign_in_with_credentials(credentials).await.unwrap() {
        SignInOutcome::SignedIn(s) => s.session,
        other => panic!("expected sign-in, got {other:?}"),
    }
}

async fn active(auth: &DbAuth, token: &str) -> bool {
    matches!(
        auth.get_session(Some(token)).await.unwrap(),
        SessionLookup::Active { .. }
    )
}

#[tokio::test]
async fn the_store_holds_a_keyed_hash_never_the_client_token() {
    let (clock, store) = (FixedClock::epoch(), MemoryStore::new());
    let auth = auth_with(&clock, &store, &[OLD]).await;
    let handle = sign_in(&auth, "u1").await;
    let raw = handle.client_token().to_owned();

    assert_eq!(raw.len(), 64);
    let stored = store.sessions();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0].session_token, raw);
    assert_eq!(
        stored[0].session_token,
        hash_session_token(OLD.as_bytes(), &raw)
    );
    assert!(!stored[0].session_token.contains(&raw));
    assert!(active(&auth, &raw).await);
}

#[tokio::test]
async fn a_leaked_table_row_is_not_a_cookie() {
    let (clock, store) = (FixedClock::epoch(), MemoryStore::new());
    let auth = auth_with(&clock, &store, &[OLD]).await;
    let handle = sign_in(&auth, "u1").await;
    let leaked = store.sessions().pop().unwrap().session_token;

    assert!(
        !active(&auth, &leaked).await,
        "the hash must not log anyone in"
    );
    match auth.get_session(Some(&leaked)).await.unwrap() {
        SessionLookup::Absent { clear_token } => assert!(clear_token),
        other => panic!("{other:?}"),
    }
    assert_eq!(store.sessions().len(), 1, "probing deletes nothing");
    // Signing out with the leaked value does not end the real session either.
    auth.sign_out(Some(&leaked)).await.unwrap();
    assert!(active(&auth, handle.client_token()).await);
}

#[tokio::test]
async fn sessions_are_unlinkable_between_logins_and_hashes_are_unique() {
    let (clock, store) = (FixedClock::epoch(), MemoryStore::new());
    let auth = auth_with(&clock, &store, &[OLD]).await;
    let a = sign_in(&auth, "u1").await;
    let b = sign_in(&auth, "u1").await;
    assert_ne!(a.client_token(), b.client_token());
    let mut hashes: Vec<_> = store
        .sessions()
        .into_iter()
        .map(|s| s.session_token)
        .collect();
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 2);
}

#[tokio::test]
async fn renewal_keeps_the_client_token_and_updates_the_hashed_row() {
    let (clock, store) = (FixedClock::epoch(), MemoryStore::new());
    let auth = auth_with(&clock, &store, &[OLD]).await;
    let handle = sign_in(&auth, "u1").await;
    let raw = handle.client_token().to_owned();

    clock.advance(Duration::days(2));
    let SessionLookup::Active { renewed, .. } = auth.get_session(Some(&raw)).await.unwrap() else {
        panic!("active");
    };
    let renewed = renewed.expect("past session_update_age");
    // What goes back to the client is still the raw token, with the new expiry.
    assert_eq!(renewed.client_token(), raw);
    assert!(renewed.expires() > handle.expires());
    let stored = store.sessions();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].session_token,
        hash_session_token(OLD.as_bytes(), &raw)
    );
    assert_eq!(stored[0].expires, renewed.expires());
}

#[tokio::test]
async fn sign_out_and_expiry_remove_the_hashed_row() {
    let (clock, store) = (FixedClock::epoch(), MemoryStore::new());
    let auth = auth_with(&clock, &store, &[OLD]).await;

    let handle = sign_in(&auth, "u1").await;
    auth.sign_out(Some(handle.client_token())).await.unwrap();
    assert!(store.sessions().is_empty());
    assert!(!active(&auth, handle.client_token()).await);

    let handle = sign_in(&auth, "u1").await;
    clock.advance(Duration::days(31));
    assert!(!active(&auth, handle.client_token()).await);
    assert!(store.sessions().is_empty(), "expired row cleaned up");
}

#[tokio::test]
async fn sessions_survive_secret_rotation_and_die_when_their_secret_is_dropped() {
    let (clock, store) = (FixedClock::epoch(), MemoryStore::new());
    let before = auth_with(&clock, &store, &[OLD]).await;
    let handle = sign_in(&before, "u1").await;
    let raw = handle.client_token().to_owned();

    // Rotation: the new secret signs, the old one is still accepted.
    let rotated = auth_with(&clock, &store, &[NEW, OLD]).await;
    assert!(active(&rotated, &raw).await);
    let fresh = sign_in(&rotated, "u1").await;
    assert_eq!(
        store
            .sessions()
            .iter()
            .filter(|s| s.session_token == hash_session_token(NEW.as_bytes(), fresh.client_token()))
            .count(),
        1,
        "new sessions are keyed with the first secret"
    );
    // Renewal of an old-secret session keeps working and keeps its row.
    clock.advance(Duration::days(2));
    assert!(active(&rotated, &raw).await);
    assert_eq!(store.sessions().len(), 2);
    // Sign-out finds the row under the older secret.
    rotated.sign_out(Some(&raw)).await.unwrap();
    assert_eq!(store.sessions().len(), 1);
    assert!(!active(&rotated, &raw).await);

    // Dropping the old secret strands only the sessions it keyed.
    let old_only = sign_in(&before, "u1").await;
    let rotated_out = auth_with(&clock, &store, &[NEW]).await;
    assert!(!active(&rotated_out, old_only.client_token()).await);
}

#[tokio::test]
async fn session_hashes_are_keyed_deterministic_and_domain_separated() {
    let token = "t".repeat(64);
    let h = hash_session_token(OLD.as_bytes(), &token);
    assert_eq!(h, hash_session_token(OLD.as_bytes(), &token));
    assert_ne!(h, hash_session_token(NEW.as_bytes(), &token));
    assert_ne!(h, hash_session_token(OLD.as_bytes(), &format!("{token}x")));
    assert_ne!(h, token);
    // A magic-link token hashed with the same key and text is a different value.
    assert_ne!(h, hash_verification_token(OLD.as_bytes(), &token));
    assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
}

#[tokio::test]
async fn a_store_that_only_has_the_hash_still_passes_its_own_contract() {
    // The store never learns what is hashed: opaque strings in, opaque strings out.
    let store = MemoryStore::new();
    store
        .create_user(User::new("u1", "a@example.com"))
        .await
        .unwrap();
    let session = hiteles::model::Session {
        session_token: hash_session_token(OLD.as_bytes(), "raw"),
        user_id: "u1".into(),
        created: time::macros::datetime!(2030-12-01 00:00 UTC),
        expires: time::macros::datetime!(2031-01-01 00:00 UTC),
    };
    store.create_session(session.clone()).await.unwrap();
    assert_eq!(
        store
            .get_session_and_user(&session.session_token)
            .await
            .unwrap()
            .unwrap()
            .0,
        session
    );
    assert!(store.get_session_and_user("raw").await.unwrap().is_none());
}
