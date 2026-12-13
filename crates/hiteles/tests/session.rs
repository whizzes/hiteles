//! Session behavior, exercised through the public API only: sessions are
//! opened with credentials sign-in and then looked up, refreshed and ended.

use std::convert::Infallible;

use hiteles::auth::{Auth, SessionMode};
use hiteles::clock::{Clock, FixedClock};
use hiteles::config::{AuthConfig, SessionStrategy};
use hiteles::email::NoSender;
use hiteles::error::AuthError;
use hiteles::events::{AuthEvents, RecordingEvents};
use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::flow::session::{Database, SessionHandle, SessionLookup, SignInOutcome};
use hiteles::hooks::{AuthHooks, SessionInfo, TokenTrigger};
use hiteles::model::{Credentials, User};
use hiteles::store::{NoStore, UserStore};
use hiteles::testing::MemoryStore;
use hiteles::token::{Claims, JwsCodec, SessionTokenCodec};
use time::Duration;

/// Recognizes anyone: the `id` credential becomes the user id.
struct Anyone;
impl CredentialsVerifier for Anyone {
    type Error = Infallible;
    async fn verify(&self, c: &Credentials) -> Result<Option<User>, Infallible> {
        Ok(c.get("id")
            .map(|id| User::new(id, format!("{id}@example.com"))))
    }
}

fn config(clock: &FixedClock) -> AuthConfig {
    AuthConfig::builder()
        .secret("s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock.clone())
        .build()
        .unwrap()
}

fn who(id: &str) -> Credentials {
    Credentials::from([("id".to_string(), id.to_string())])
}

/// Opens a session for `id` through the public sign-in flow.
async fn sign_in<St, M, H, Ev, Se>(
    auth: &Auth<St, M, H, Ev, Se, Anyone>,
    id: &str,
) -> Result<SessionHandle, AuthError>
where
    St: Send + Sync,
    M: SessionMode<St>,
    H: AuthHooks,
    Ev: AuthEvents,
{
    match auth.sign_in_with_credentials(who(id)).await? {
        SignInOutcome::SignedIn(s) => Ok(s.session),
        other => panic!("expected sign-in, got {other:?}"),
    }
}

fn jwt_auth(
    clock: &FixedClock,
) -> Auth<
    NoStore,
    hiteles::auth::Jwt,
    hiteles::hooks::DefaultHooks,
    hiteles::events::NoEvents,
    NoSender,
    Anyone,
> {
    Auth::new(config(clock), NoStore).with_verifier(Anyone)
}

type DbAuth<H = hiteles::hooks::DefaultHooks, Ev = hiteles::events::NoEvents> =
    Auth<MemoryStore, Database, H, Ev, NoSender, Anyone>;

async fn db_auth(clock: &FixedClock) -> (DbAuth, MemoryStore) {
    let store = MemoryStore::new();
    store
        .create_user(User::new("u1", "u1@example.com"))
        .await
        .unwrap();
    let auth = Auth::new(config(clock), store.clone())
        .database_sessions()
        .with_verifier(Anyone);
    (auth, store)
}

/// Vetoes every token (JWT strategy).
struct Veto;
impl AuthHooks for Veto {
    type Session = ();
    async fn on_token(&self, _: Claims, _: Option<&User>, _: TokenTrigger) -> Option<Claims> {
        None
    }
    async fn on_session(&self, _: SessionInfo) {}
}

// ---- issuance ----

#[tokio::test]
async fn database_sign_in_result_expires_now_plus_max_age() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    let handle = sign_in(&auth, "u1").await.unwrap();
    match &handle {
        SessionHandle::Database(s) => {
            assert_eq!(s.expires, clock.now() + Duration::days(30));
            assert_eq!(s.user_id, "u1");
            assert_eq!(s.session_token.len(), 64);
        }
        other => panic!("expected database session, got {other:?}"),
    }
    assert_eq!(store.sessions().len(), 1);
}

#[tokio::test]
async fn distinct_sessions_have_distinct_tokens() {
    let clock = FixedClock::epoch();
    let (auth, _store) = db_auth(&clock).await;
    let a = sign_in(&auth, "u1").await.unwrap();
    let b = sign_in(&auth, "u1").await.unwrap();
    assert_ne!(a.client_token(), b.client_token());
}

#[tokio::test]
async fn token_hook_veto_at_sign_in_denies_access_and_issues_nothing() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock).with_hooks(Veto);
    let err = sign_in(&auth, "u1").await.unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
}

#[tokio::test]
async fn jwt_hook_may_add_claims_but_cannot_change_identity_or_lifetime() {
    struct Tweak;
    impl AuthHooks for Tweak {
        type Session = ();
        async fn on_token(
            &self,
            mut c: Claims,
            _: Option<&User>,
            _: TokenTrigger,
        ) -> Option<Claims> {
            c.sub = "attacker".into();
            c.exp += 10_000_000;
            c.extra.insert("role".into(), "admin".into());
            Some(c)
        }
        async fn on_session(&self, _: SessionInfo) {}
    }
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock).with_hooks(Tweak);
    let handle = sign_in(&auth, "u1").await.unwrap();
    assert_eq!(handle.expires(), clock.now() + Duration::days(30));

    let claims = JwsCodec::new(vec![b"s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_vec()])
        .decode(handle.client_token(), clock.now())
        .unwrap();
    assert_eq!(claims.sub, "u1");
    assert_eq!(claims.extra["role"], "admin");
}

// ---- JWT lookup ----

#[tokio::test]
async fn valid_jwt_is_refreshed_with_new_expiry() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock);
    let first = sign_in(&auth, "u1").await.unwrap();
    clock.advance(Duration::days(10));

    let SessionLookup::Active { session, renewed } =
        auth.get_session(Some(first.client_token())).await.unwrap()
    else {
        panic!("expected active session");
    };
    assert_eq!(session.user_id, "u1");
    let renewed = renewed.expect("jwt lookups always re-issue");
    assert_eq!(renewed.expires(), clock.now() + Duration::days(30));
    assert!(matches!(
        auth.get_session(Some(renewed.client_token()))
            .await
            .unwrap(),
        SessionLookup::Active { .. }
    ));
}

#[tokio::test]
async fn tampered_jwt_yields_no_session_and_clear_signal() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock);
    let handle = sign_in(&auth, "u1").await.unwrap();
    let mut bad = handle.client_token().to_string();
    bad.push('x');
    assert_eq!(
        auth.get_session(Some(&bad)).await.unwrap(),
        SessionLookup::Absent { clear_token: true }
    );
}

#[tokio::test]
async fn expired_jwt_yields_no_session() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock);
    let handle = sign_in(&auth, "u1").await.unwrap();
    clock.advance(Duration::days(31));
    assert_eq!(
        auth.get_session(Some(handle.client_token())).await.unwrap(),
        SessionLookup::Absent { clear_token: true }
    );
}

#[tokio::test]
async fn no_token_means_absent_without_clear() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock);
    assert_eq!(
        auth.get_session(None).await.unwrap(),
        SessionLookup::Absent { clear_token: false }
    );
}

#[tokio::test]
async fn token_hook_returning_none_at_lookup_invalidates_session() {
    let clock = FixedClock::epoch();
    let handle = sign_in(&jwt_auth(&clock), "u1").await.unwrap();
    let vetoing = jwt_auth(&clock).with_hooks(Veto);
    assert_eq!(
        vetoing
            .get_session(Some(handle.client_token()))
            .await
            .unwrap(),
        SessionLookup::Absent { clear_token: true }
    );
}

#[tokio::test]
async fn session_hook_can_add_a_field() {
    struct WithRole;
    #[derive(Debug, PartialEq)]
    struct Shaped {
        user_id: String,
        role: &'static str,
    }
    impl AuthHooks for WithRole {
        type Session = Shaped;
        async fn on_session(&self, info: SessionInfo) -> Shaped {
            Shaped {
                user_id: info.user_id,
                role: "admin",
            }
        }
    }
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock).with_hooks(WithRole);
    let handle = sign_in(&auth, "u1").await.unwrap();
    let SessionLookup::Active { session, .. } =
        auth.get_session(Some(handle.client_token())).await.unwrap()
    else {
        panic!("expected active");
    };
    assert_eq!(
        session,
        Shaped {
            user_id: "u1".into(),
            role: "admin"
        }
    );
}

#[tokio::test]
async fn session_event_is_emitted_on_successful_lookup() {
    let clock = FixedClock::epoch();
    let events = RecordingEvents::new();
    let auth = jwt_auth(&clock).with_events(events.clone());
    let handle = sign_in(&auth, "u1").await.unwrap();
    auth.get_session(Some(handle.client_token())).await.unwrap();
    assert_eq!(events.events(), ["sign_in:u1:existing", "session:u1"]);
}

// ---- database lookup ----

#[tokio::test]
async fn expired_stored_session_is_deleted_and_absent() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    let handle = sign_in(&auth, "u1").await.unwrap();
    clock.advance(Duration::days(31));
    assert_eq!(
        auth.get_session(Some(handle.client_token())).await.unwrap(),
        SessionLookup::Absent { clear_token: true }
    );
    assert!(store.sessions().is_empty());
}

#[tokio::test]
async fn unknown_database_token_is_absent_with_clear() {
    let clock = FixedClock::epoch();
    let (auth, _store) = db_auth(&clock).await;
    assert_eq!(
        auth.get_session(Some("nope")).await.unwrap(),
        SessionLookup::Absent { clear_token: true }
    );
}

#[tokio::test]
async fn recently_refreshed_session_causes_no_store_write() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    let handle = sign_in(&auth, "u1").await.unwrap();
    let before = handle.expires();
    clock.advance(Duration::minutes(10));
    let calls = store.call_count();

    let SessionLookup::Active { renewed, .. } =
        auth.get_session(Some(handle.client_token())).await.unwrap()
    else {
        panic!("expected active");
    };
    assert!(renewed.is_none());
    // Exactly one store call: the combined session+user read.
    assert_eq!(store.call_count(), calls + 1);
    assert_eq!(store.sessions()[0].expires, before);
}

#[tokio::test]
async fn session_due_for_refresh_is_extended_to_now_plus_max_age() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    let handle = sign_in(&auth, "u1").await.unwrap();
    clock.advance(Duration::hours(25));

    let SessionLookup::Active { session, renewed } =
        auth.get_session(Some(handle.client_token())).await.unwrap()
    else {
        panic!("expected active");
    };
    let new_expiry = clock.now() + Duration::days(30);
    assert_eq!(store.sessions()[0].expires, new_expiry);
    assert_eq!(session.expires, new_expiry);
    assert_eq!(renewed.unwrap().expires(), new_expiry);
    assert_eq!(session.user.unwrap().id, "u1");
}

#[tokio::test]
async fn store_failure_during_lookup_is_an_error_not_absence() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    store.set_failing(true);
    assert!(matches!(
        auth.get_session(Some("tok")).await,
        Err(AuthError::Store(_))
    ));
}

// ---- sign-out ----

#[tokio::test]
async fn database_sign_out_deletes_session_and_emits_event() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    store
        .create_user(User::new("u1", "u1@example.com"))
        .await
        .unwrap();
    let events = RecordingEvents::new();
    let auth = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_events(events.clone())
        .with_verifier(Anyone);
    let handle = sign_in(&auth, "u1").await.unwrap();

    let out = auth.sign_out(Some(handle.client_token())).await.unwrap();
    assert!(out.clear_token);
    assert!(store.sessions().is_empty());
    assert_eq!(events.events().last().unwrap(), "sign_out:u1");
}

#[tokio::test]
async fn jwt_sign_out_only_decodes_for_the_event() {
    let clock = FixedClock::epoch();
    let events = RecordingEvents::new();
    let auth = jwt_auth(&clock).with_events(events.clone());
    let handle = sign_in(&auth, "u1").await.unwrap();
    assert!(
        auth.sign_out(Some(handle.client_token()))
            .await
            .unwrap()
            .clear_token
    );
    assert_eq!(events.events().last().unwrap(), "sign_out:u1");
}

#[tokio::test]
async fn sign_out_without_token_touches_no_store_but_signals_clear() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    let calls = store.call_count();
    let out = auth.sign_out(None).await.unwrap();
    assert!(out.clear_token);
    assert_eq!(store.call_count(), calls);
}

#[tokio::test]
async fn strategy_follows_the_type() {
    let clock = FixedClock::epoch();
    assert_eq!(jwt_auth(&clock).strategy(), SessionStrategy::Jwt);
    let (db, _) = db_auth(&clock).await;
    assert_eq!(db.strategy(), SessionStrategy::Database);
}

#[tokio::test]
async fn jwt_audience_is_stamped_kept_on_refresh_and_enforced() {
    struct Tweak;
    impl AuthHooks for Tweak {
        type Session = ();
        async fn on_token(
            &self,
            mut c: Claims,
            _: Option<&User>,
            _: TokenTrigger,
        ) -> Option<Claims> {
            c.aud = Some("evil".into());
            Some(c)
        }
        async fn on_session(&self, _: SessionInfo) {}
    }
    let clock = FixedClock::epoch();
    let cfg = |aud: &str| {
        AuthConfig::builder()
            .secret("s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
            .audience(aud)
            .clock(clock.clone())
            .build()
            .unwrap()
    };
    let auth = Auth::new(cfg("api"), NoStore)
        .with_verifier(Anyone)
        .with_hooks(Tweak);
    let handle = sign_in(&auth, "u1").await.unwrap();
    let token = handle.client_token().to_string();

    let claims = JwsCodec::new(vec![b"s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_vec()])
        .decode(&token, clock.now())
        .unwrap();
    assert_eq!(claims.aud.as_deref(), Some("api"));

    // Refresh keeps the audience.
    let SessionLookup::Active { renewed, .. } = auth.get_session(Some(&token)).await.unwrap()
    else {
        panic!("expected active session");
    };
    let renewed = renewed.unwrap();
    let claims = JwsCodec::new(vec![b"s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_vec()])
        .decode(renewed.client_token(), clock.now())
        .unwrap();
    assert_eq!(claims.aud.as_deref(), Some("api"));

    // Another service with the same secret but a different audience rejects it.
    let other = Auth::new(cfg("web"), NoStore).with_verifier(Anyone);
    assert!(matches!(
        other.get_session(Some(&token)).await.unwrap(),
        SessionLookup::Absent { clear_token: true }
    ));
}

// ---- session binding ----

#[tokio::test]
async fn database_binding_is_the_token_and_reads_no_store() {
    let clock = FixedClock::epoch();
    let (auth, store) = db_auth(&clock).await;
    let handle = sign_in(&auth, "u1").await.unwrap();
    let calls = store.call_count();

    let binding = auth.session_binding(handle.client_token()).unwrap();
    assert_eq!(binding, handle.client_token());
    assert_ne!(binding, auth.session_binding("another").unwrap());
    assert_eq!(store.call_count(), calls, "no store access");
}

#[tokio::test]
async fn jwt_binding_survives_reissue_and_differs_between_sessions() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock);
    let first = sign_in(&auth, "u1").await.unwrap();
    let other = sign_in(&auth, "u1").await.unwrap();
    let binding = auth.session_binding(first.client_token()).unwrap();
    assert_ne!(binding, auth.session_binding(other.client_token()).unwrap());

    clock.advance(Duration::hours(2));
    let SessionLookup::Active { renewed, .. } =
        auth.get_session(Some(first.client_token())).await.unwrap()
    else {
        panic!("session should be active");
    };
    let renewed = renewed.expect("JWT sessions are re-signed on lookup");
    assert_ne!(renewed.client_token(), first.client_token());
    assert_eq!(auth.session_binding(renewed.client_token()), Some(binding));
}

#[tokio::test]
async fn jwt_binding_is_none_for_garbage_forged_and_expired_tokens() {
    let clock = FixedClock::epoch();
    let auth = jwt_auth(&clock);
    let handle = sign_in(&auth, "u1").await.unwrap();
    assert_eq!(auth.session_binding(""), None);
    assert_eq!(auth.session_binding("a.b.c"), None);
    let forged = format!("{}x", handle.client_token());
    assert_eq!(auth.session_binding(&forged), None);

    clock.advance(Duration::days(31));
    assert_eq!(auth.session_binding(handle.client_token()), None);
}
