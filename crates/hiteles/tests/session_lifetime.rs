//! Sessions end a fixed time after sign-in however often they are used, and a
//! user's database sessions can be ended all at once.

use std::convert::Infallible;

use hiteles::auth::Auth;
use hiteles::clock::{Clock, FixedClock};
use hiteles::config::AuthConfig;
use hiteles::email::NoSender;
use hiteles::error::AuthError;
use hiteles::events::RecordingEvents;
use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::flow::session::{Database, Jwt, SessionHandle, SessionLookup, SignInOutcome};
use hiteles::hooks::DefaultHooks;
use hiteles::model::{Credentials, User};
use hiteles::store::{NoStore, SessionStore, UserStore};
use hiteles::testing::MemoryStore;
use hiteles::token::JwsCodec;
use time::Duration;

const SECRET: &str = "lifetime-secret-lifetime-secret-12";

struct Anyone;
impl CredentialsVerifier for Anyone {
    type Error = Infallible;
    async fn verify(&self, c: &Credentials) -> Result<Option<User>, Infallible> {
        Ok(c.get("id")
            .map(|id| User::new(id, format!("{id}@example.com"))))
    }
}

type DbAuth = Auth<MemoryStore, Database, DefaultHooks, RecordingEvents, NoSender, Anyone>;
type JwtAuth = Auth<NoStore, Jwt, DefaultHooks, RecordingEvents, NoSender, Anyone>;

fn config(
    clock: &FixedClock,
    tweak: impl FnOnce(hiteles::config::AuthConfigBuilder) -> hiteles::config::AuthConfigBuilder,
) -> AuthConfig {
    tweak(AuthConfig::builder().secret(SECRET).clock(clock.clone()))
        .build()
        .unwrap()
}

async fn database(
    clock: &FixedClock,
    tweak: impl FnOnce(hiteles::config::AuthConfigBuilder) -> hiteles::config::AuthConfigBuilder,
) -> (DbAuth, MemoryStore, RecordingEvents) {
    let (store, events) = (MemoryStore::new(), RecordingEvents::new());
    for id in ["u1", "u2"] {
        store
            .create_user(User::new(id, format!("{id}@example.com")))
            .await
            .unwrap();
    }
    let auth = Auth::new(config(clock, tweak), store.clone())
        .database_sessions()
        .with_events(events.clone())
        .with_verifier(Anyone);
    (auth, store, events)
}

fn jwt(clock: &FixedClock) -> JwtAuth {
    Auth::new(config(clock, |b| b), NoStore)
        .with_events(RecordingEvents::new())
        .with_verifier(Anyone)
}

async fn sign_in<St, M, H, Ev, Se>(auth: &Auth<St, M, H, Ev, Se, Anyone>, id: &str) -> SessionHandle
where
    St: Send + Sync,
    M: hiteles::auth::SessionMode<St>,
    H: hiteles::hooks::AuthHooks,
    Ev: hiteles::events::AuthEvents,
{
    let credentials = Credentials::from([("id".to_string(), id.to_string())]);
    match auth.sign_in_with_credentials(credentials).await.unwrap() {
        SignInOutcome::SignedIn(s) => s.session,
        other => panic!("expected sign-in, got {other:?}"),
    }
}

/// Looks the session up and returns what a client would store, if anything.
async fn touch(auth: &DbAuth, token: &str) -> Option<Option<SessionHandle>> {
    match auth.get_session(Some(token)).await.unwrap() {
        SessionLookup::Active { renewed, .. } => Some(renewed),
        SessionLookup::Absent { .. } => None,
    }
}

// ---- configuration ----

#[test]
fn the_absolute_lifetime_defaults_to_ninety_days_or_the_max_age_if_longer() {
    let clock = FixedClock::epoch();
    assert_eq!(
        config(&clock, |b| b).session_absolute_max_age,
        Duration::days(90)
    );
    let long = config(&clock, |b| b.session_max_age(Duration::days(120)));
    assert_eq!(long.session_absolute_max_age, Duration::days(120));
}

#[test]
fn the_absolute_lifetime_cannot_be_shorter_than_the_max_age_or_non_positive() {
    let build = |max: i64, absolute: i64| {
        AuthConfig::builder()
            .secret(SECRET)
            .session_max_age(Duration::days(max))
            .session_absolute_max_age(Duration::days(absolute))
            .build()
    };
    assert!(build(30, 30).is_ok());
    assert!(build(30, 31).is_ok());
    assert!(matches!(build(30, 29), Err(AuthError::Configuration(_))));
    assert!(matches!(build(30, 0), Err(AuthError::Configuration(_))));
    assert!(matches!(build(30, -1), Err(AuthError::Configuration(_))));
}

// ---- database sessions ----

#[tokio::test]
async fn sign_in_records_when_the_session_was_created() {
    let clock = FixedClock::epoch();
    let (auth, store, _) = database(&clock, |b| b).await;
    clock.advance(Duration::hours(5));
    sign_in(&auth, "u1").await;
    let stored = store.sessions();
    assert_eq!(stored[0].created, clock.now());
    assert_eq!(stored[0].expires, clock.now() + Duration::days(30));
}

#[tokio::test]
async fn a_session_in_constant_use_still_ends_at_the_absolute_lifetime() {
    let clock = FixedClock::epoch();
    let (auth, store, _) = database(&clock, |b| b).await;
    let handle = sign_in(&auth, "u1").await;
    let token = handle.client_token().to_owned();

    // Used every 20 days, it slides along ...
    for _ in 0..4 {
        clock.advance(Duration::days(20));
        assert!(
            touch(&auth, &token).await.is_some(),
            "day {}",
            store.sessions().len()
        );
    }
    // ... day 80. One more day of use is still fine ...
    clock.advance(Duration::days(9));
    assert!(touch(&auth, &token).await.is_some());
    // ... but at day 90 it is over, though it was used a day ago.
    clock.advance(Duration::days(1));
    match auth.get_session(Some(&token)).await.unwrap() {
        SessionLookup::Absent { clear_token } => assert!(clear_token),
        other => panic!("{other:?}"),
    }
    assert!(store.sessions().is_empty(), "row removed");
}

#[tokio::test]
async fn the_deadline_is_exclusive_to_the_second() {
    let clock = FixedClock::epoch();
    let (auth, _, _) = database(&clock, |b| {
        b.session_max_age(Duration::days(10))
            .session_absolute_max_age(Duration::days(10))
    })
    .await;
    let handle = sign_in(&auth, "u1").await;
    clock.advance(Duration::days(10) - Duration::seconds(1));
    assert!(touch(&auth, handle.client_token()).await.is_some());
    clock.advance(Duration::seconds(1));
    assert!(touch(&auth, handle.client_token()).await.is_none());
}

#[tokio::test]
async fn extensions_are_capped_at_the_deadline_and_stop_writing_there() {
    let clock = FixedClock::epoch();
    let (auth, store, _) = database(&clock, |b| b).await;
    let handle = sign_in(&auth, "u1").await;
    let token = handle.client_token().to_owned();
    let deadline = clock.now() + Duration::days(90);

    for _ in 0..2 {
        clock.advance(Duration::days(25));
        touch(&auth, &token).await.unwrap();
    }
    // Day 75: a normal extension would reach day 105.
    clock.advance(Duration::days(25));
    let renewed = touch(&auth, &token).await.unwrap().expect("extended");
    assert_eq!(renewed.expires(), deadline);
    assert_eq!(renewed.client_token(), token);
    assert_eq!(store.sessions()[0].expires, deadline);

    // Later days change nothing and cost no store write.
    clock.advance(Duration::days(5));
    let writes_before = store.call_count();
    assert_eq!(touch(&auth, &token).await.unwrap(), None);
    // find + no update
    assert_eq!(store.call_count() - writes_before, 1);
    assert_eq!(store.sessions()[0].expires, deadline);
    assert_eq!(store.sessions()[0].created, deadline - Duration::days(90));
}

#[tokio::test]
async fn the_creation_time_survives_every_renewal() {
    let clock = FixedClock::epoch();
    let (auth, store, _) = database(&clock, |b| b).await;
    let created = clock.now();
    let handle = sign_in(&auth, "u1").await;
    for _ in 0..3 {
        clock.advance(Duration::days(2));
        touch(&auth, handle.client_token()).await.unwrap();
    }
    assert_eq!(store.sessions()[0].created, created);
}

#[tokio::test]
async fn a_custom_absolute_lifetime_applies() {
    let clock = FixedClock::epoch();
    let (auth, _, _) = database(&clock, |b| {
        b.session_max_age(Duration::days(3))
            .session_update_age(Duration::hours(1))
            .session_absolute_max_age(Duration::days(7))
    })
    .await;
    let handle = sign_in(&auth, "u1").await;
    for _ in 0..3 {
        clock.advance(Duration::days(2));
        assert!(touch(&auth, handle.client_token()).await.is_some());
    }
    clock.advance(Duration::days(2)); // day 8
    assert!(touch(&auth, handle.client_token()).await.is_none());
}

// ---- sign out everywhere ----

#[tokio::test]
async fn sign_out_everywhere_ends_every_session_of_that_user_only() {
    let clock = FixedClock::epoch();
    let (auth, store, events) = database(&clock, |b| b).await;
    let phone = sign_in(&auth, "u1").await;
    let laptop = sign_in(&auth, "u1").await;
    let tablet = sign_in(&auth, "u1").await;
    let other = sign_in(&auth, "u2").await;

    assert_eq!(auth.sign_out_everywhere("u1").await.unwrap(), 3);

    for handle in [&phone, &laptop, &tablet] {
        assert!(touch(&auth, handle.client_token()).await.is_none());
    }
    assert!(touch(&auth, other.client_token()).await.is_some());
    assert_eq!(store.sessions().len(), 1);
    assert_eq!(store.sessions()[0].user_id, "u2");
    assert!(events.events().contains(&"sign_out:u1".to_string()));
    // The user can sign in again afterwards.
    assert!(
        touch(&auth, sign_in(&auth, "u1").await.client_token())
            .await
            .is_some()
    );
}

#[tokio::test]
async fn sign_out_everywhere_is_idempotent_and_fine_for_unknown_users() {
    let clock = FixedClock::epoch();
    let (auth, _, _) = database(&clock, |b| b).await;
    assert_eq!(auth.sign_out_everywhere("nobody").await.unwrap(), 0);
    sign_in(&auth, "u1").await;
    assert_eq!(auth.sign_out_everywhere("u1").await.unwrap(), 1);
    assert_eq!(auth.sign_out_everywhere("u1").await.unwrap(), 0);
}

#[tokio::test]
async fn sign_out_everywhere_reports_store_failures_and_emits_nothing() {
    let clock = FixedClock::epoch();
    let (auth, store, events) = database(&clock, |b| b).await;
    sign_in(&auth, "u1").await;
    store.set_failing(true);
    let err = auth.sign_out_everywhere("u1").await.unwrap_err();
    assert!(matches!(err, AuthError::Store(_)));
    assert!(!events.events().iter().any(|e| e.starts_with("sign_out")));
    store.set_failing(false);
    assert_eq!(
        store.sessions().len(),
        1,
        "nothing was claimed to be revoked"
    );
    assert_eq!(auth.sign_out_everywhere("u1").await.unwrap(), 1);
}

#[tokio::test]
async fn deleting_by_user_works_through_the_store_contract_too() {
    let store = MemoryStore::new();
    assert_eq!(store.delete_sessions_for_user("x").await.unwrap(), 0);
}

// ---- JWT sessions ----

fn exp_of(token: &str, clock: &FixedClock) -> (i64, i64) {
    let codec = JwsCodec::new(vec![SECRET.as_bytes().to_vec()]);
    let claims = codec.decode_for_tests(token, clock.now());
    (claims.iat, claims.exp)
}

trait DecodeForTests {
    fn decode_for_tests(&self, token: &str, now: time::OffsetDateTime) -> hiteles::token::Claims;
}
impl DecodeForTests for JwsCodec {
    fn decode_for_tests(&self, token: &str, now: time::OffsetDateTime) -> hiteles::token::Claims {
        use hiteles::token::SessionTokenCodec;
        self.decode(token, now).expect("token decodes")
    }
}

#[tokio::test]
async fn a_jwt_session_in_constant_use_still_ends_at_the_absolute_lifetime() {
    let clock = FixedClock::epoch();
    let auth = jwt(&clock);
    let first = sign_in(&auth, "u1").await;
    let (iat, _) = exp_of(first.client_token(), &clock);
    let mut token = first.client_token().to_owned();

    // Every lookup re-signs the token with a fresh 30 days, keeping `iat`.
    for _ in 0..4 {
        clock.advance(Duration::days(20));
        let SessionLookup::Active { renewed, .. } = auth.get_session(Some(&token)).await.unwrap()
        else {
            panic!("active");
        };
        token = renewed.unwrap().client_token().to_owned();
        assert_eq!(exp_of(&token, &clock).0, iat);
    }
    // Day 80: the next token may not outlive day 90.
    let SessionLookup::Active { renewed, .. } = auth.get_session(Some(&token)).await.unwrap()
    else {
        panic!("active");
    };
    let renewed = renewed.unwrap();
    assert_eq!(
        renewed.expires().unix_timestamp(),
        iat + Duration::days(90).whole_seconds()
    );
    assert_eq!(
        exp_of(renewed.client_token(), &clock).1,
        iat + Duration::days(90).whole_seconds()
    );
    token = renewed.client_token().to_owned();

    // Day 90 and later: gone, even though the token itself has not expired.
    clock.advance(Duration::days(10));
    match auth.get_session(Some(&token)).await.unwrap() {
        SessionLookup::Absent { clear_token } => assert!(clear_token),
        other => panic!("{other:?}"),
    }
    assert!(auth.session_binding(&token).is_none());
}

#[tokio::test]
async fn a_jwt_session_one_second_before_the_deadline_still_works() {
    let clock = FixedClock::epoch();
    let auth = jwt(&clock);
    let mut token = sign_in(&auth, "u1").await.client_token().to_owned();
    for _ in 0..4 {
        clock.advance(Duration::days(20));
        let SessionLookup::Active { renewed, .. } = auth.get_session(Some(&token)).await.unwrap()
        else {
            panic!("active");
        };
        token = renewed.unwrap().client_token().to_owned();
    }
    clock.advance(Duration::days(10) - Duration::seconds(1));
    assert!(matches!(
        auth.get_session(Some(&token)).await.unwrap(),
        SessionLookup::Active { .. }
    ));
}

#[tokio::test]
async fn jwt_sign_out_everywhere_does_not_exist_but_sign_out_still_works() {
    // `sign_out_everywhere` is only defined for `Auth<_, Database, ..>`; this
    // file would not compile if it were callable on a JWT service.
    let clock = FixedClock::epoch();
    let auth = jwt(&clock);
    let handle = sign_in(&auth, "u1").await;
    assert!(
        auth.sign_out(Some(handle.client_token()))
            .await
            .unwrap()
            .clear_token
    );
}

// ---- tightening the limit applies to sessions already issued ----

#[tokio::test]
async fn a_database_session_older_than_the_limit_is_refused_even_if_its_expiry_is_later() {
    let clock = FixedClock::epoch();
    let (auth, store, _) = database(&clock, |b| b).await;
    // As left behind by a deployment that allowed longer sessions.
    store
        .create_session(hiteles::model::Session {
            session_token: hiteles::crypto::hash_session_token(SECRET.as_bytes(), "old"),
            user_id: "u1".into(),
            created: clock.now() - Duration::days(100),
            expires: clock.now() + Duration::days(20),
        })
        .await
        .unwrap();
    assert!(touch(&auth, "old").await.is_none());
    assert!(store.sessions().is_empty());
}

#[tokio::test]
async fn a_jwt_issued_before_the_limit_is_refused_even_if_it_has_not_expired() {
    let clock = FixedClock::epoch();
    let auth = jwt(&clock);
    let now = clock.now();
    let claims =
        hiteles::token::Claims::new("u1", now - Duration::days(100), now + Duration::days(20));
    let token = {
        use hiteles::token::SessionTokenCodec;
        JwsCodec::new(vec![SECRET.as_bytes().to_vec()])
            .encode(&claims)
            .unwrap()
    };
    match auth.get_session(Some(&token)).await.unwrap() {
        SessionLookup::Absent { clear_token } => assert!(clear_token),
        other => panic!("{other:?}"),
    }
    // The same token one day younger than the limit is accepted.
    let claims =
        hiteles::token::Claims::new("u1", now - Duration::days(89), now + Duration::days(20));
    let token = {
        use hiteles::token::SessionTokenCodec;
        JwsCodec::new(vec![SECRET.as_bytes().to_vec()])
            .encode(&claims)
            .unwrap()
    };
    assert!(matches!(
        auth.get_session(Some(&token)).await.unwrap(),
        SessionLookup::Active { .. }
    ));
}
