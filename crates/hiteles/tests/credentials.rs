use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use hiteles::auth::Auth;
use hiteles::clock::{Clock, FixedClock};
use hiteles::config::AuthConfig;
use hiteles::error::AuthError;
use hiteles::events::RecordingEvents;
use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::flow::session::{Database, Jwt, SessionHandle, SessionLookup};
use hiteles::flow::session::{SignInOutcome, SignedIn};
use hiteles::hooks::{AuthHooks, SignInContext, SignInDecision, TokenTrigger};
use hiteles::hooks::{DefaultHooks, SessionInfo};
use hiteles::model::{Credentials, User};
use hiteles::store::{NoStore, UserStore};
use hiteles::testing::MemoryStore;
use hiteles::token::Claims;

#[derive(Debug, thiserror::Error)]
#[error("verifier backend down")]
struct Down;

/// username -> (password, user)
#[derive(Clone, Default)]
struct TableVerifier {
    users: Arc<HashMap<String, (String, User)>>,
    failing: Arc<Mutex<bool>>,
}
impl TableVerifier {
    fn with(user: User, password: &str) -> Self {
        let mut m = HashMap::new();
        m.insert(user.email.clone(), (password.to_string(), user));
        Self {
            users: Arc::new(m),
            failing: Arc::default(),
        }
    }
}
impl CredentialsVerifier for TableVerifier {
    type Error = Down;
    async fn verify(&self, c: &Credentials) -> Result<Option<User>, Down> {
        if *self.failing.lock().unwrap() {
            return Err(Down);
        }
        let (Some(name), Some(pw)) = (c.get("username"), c.get("password")) else {
            return Ok(None);
        };
        Ok(self
            .users
            .get(name)
            .filter(|(expected, _)| expected == pw)
            .map(|(_, u)| u.clone()))
    }
}

fn creds(name: &str, pw: &str) -> Credentials {
    Credentials::from([
        ("username".to_string(), name.to_string()),
        ("password".to_string(), pw.to_string()),
    ])
}

fn alice() -> User {
    User::new("u1", "alice@example.com")
}

fn config(clock: &FixedClock) -> AuthConfig {
    AuthConfig::builder()
        .secret("s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock.clone())
        .build()
        .unwrap()
}

fn signed_in(o: SignInOutcome) -> SignedIn {
    match o {
        SignInOutcome::SignedIn(s) => s,
        other => panic!("expected sign-in, got {other:?}"),
    }
}

// ---------- 8.2 Jwt ----------

#[tokio::test]
async fn valid_credentials_sign_in_under_jwt_without_touching_any_store() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    let auth =
        Auth::new(config(&clock), store.clone()).with_verifier(TableVerifier::with(alice(), "pw"));
    let out = signed_in(
        auth.sign_in_with_credentials(creds("alice@example.com", "pw"))
            .await
            .unwrap(),
    );
    assert!(matches!(out.session, SessionHandle::Jwt { .. }));
    assert_eq!(
        out.session.expires(),
        clock.now() + time::Duration::days(30)
    );
    assert_eq!(store.call_count(), 0);
    // And the token really is a session.
    assert!(matches!(
        auth.get_session(Some(out.session.client_token()))
            .await
            .unwrap(),
        SessionLookup::Active { .. }
    ));
}

#[tokio::test]
async fn credentials_with_jwt_need_no_store_type_at_all() {
    let clock = FixedClock::epoch();
    let auth = Auth::new(config(&clock), NoStore).with_verifier(TableVerifier::with(alice(), "pw"));
    assert!(
        auth.sign_in_with_credentials(creds("alice@example.com", "pw"))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn wrong_password_is_invalid_credentials_and_issues_nothing() {
    let clock = FixedClock::epoch();
    let events = RecordingEvents::new();
    let auth = Auth::new(config(&clock), NoStore)
        .with_events(events.clone())
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "nope"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
    assert!(events.events().is_empty());
}

#[tokio::test]
async fn unknown_user_and_wrong_password_are_the_same_error() {
    let clock = FixedClock::epoch();
    let auth = Auth::new(config(&clock), NoStore).with_verifier(TableVerifier::with(alice(), "pw"));
    let unknown = auth
        .sign_in_with_credentials(creds("ghost@example.com", "pw"))
        .await
        .unwrap_err();
    let wrong = auth
        .sign_in_with_credentials(creds("alice@example.com", "bad"))
        .await
        .unwrap_err();
    assert!(matches!(unknown, AuthError::InvalidCredentials));
    assert!(matches!(wrong, AuthError::InvalidCredentials));
    assert_eq!(unknown.to_string(), wrong.to_string());
}

#[tokio::test]
async fn verifier_failure_is_a_verifier_error_not_invalid_credentials() {
    let clock = FixedClock::epoch();
    let verifier = TableVerifier::with(alice(), "pw");
    *verifier.failing.lock().unwrap() = true;
    let auth = Auth::new(config(&clock), NoStore).with_verifier(verifier);
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Verifier(_)));
}

struct Policy {
    decision: SignInDecision,
    saw: Arc<Mutex<Option<Credentials>>>,
    veto_token: bool,
}
impl AuthHooks for Policy {
    type Session = ();
    async fn on_sign_in(&self, _: &User, ctx: &SignInContext<'_>) -> SignInDecision {
        if let SignInContext::Credentials { credentials } = ctx {
            *self.saw.lock().unwrap() = Some((*credentials).clone());
        }
        self.decision.clone()
    }
    async fn on_token(&self, c: Claims, _: Option<&User>, _: TokenTrigger) -> Option<Claims> {
        (!self.veto_token).then_some(c)
    }
    async fn on_session(&self, _: SessionInfo) {}
}

fn policy(decision: SignInDecision) -> Policy {
    Policy {
        decision,
        saw: Arc::default(),
        veto_token: false,
    }
}

#[tokio::test]
async fn hook_deny_blocks_sign_in_and_sees_the_credentials() {
    let clock = FixedClock::epoch();
    let hooks = policy(SignInDecision::Deny);
    let saw = hooks.saw.clone();
    let auth = Auth::new(config(&clock), NoStore)
        .with_hooks(hooks)
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
    assert_eq!(
        saw.lock().unwrap().as_ref().unwrap()["username"],
        "alice@example.com"
    );
}

#[tokio::test]
async fn silent_deny_is_access_denied_for_credentials() {
    let clock = FixedClock::epoch();
    let auth = Auth::new(config(&clock), NoStore)
        .with_hooks(policy(SignInDecision::DenySilently))
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
}

#[tokio::test]
async fn hook_redirect_returns_it_without_a_session() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    store.create_user(alice()).await.unwrap();
    let auth = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_hooks(policy(SignInDecision::Redirect("/verify-email".into())))
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let out = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap();
    assert_eq!(out, SignInOutcome::Redirect("/verify-email".into()));
    assert!(store.sessions().is_empty());
}

#[tokio::test]
async fn token_hook_veto_denies_credentials_sign_in_too() {
    let clock = FixedClock::epoch();
    let hooks = Policy {
        veto_token: true,
        ..policy(SignInDecision::Allow)
    };
    let auth = Auth::new(config(&clock), NoStore)
        .with_hooks(hooks)
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
}

// ---------- 8.3 Database ----------

#[tokio::test]
async fn database_sign_in_creates_a_stored_session_for_the_stored_user() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    store.create_user(alice()).await.unwrap();
    let auth: Auth<_, Database, _, _, _, _> = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let out = signed_in(
        auth.sign_in_with_credentials(creds("alice@example.com", "pw"))
            .await
            .unwrap(),
    );
    let SessionHandle::Database(session) = &out.session else {
        panic!("expected database handle");
    };
    assert_eq!(session.user_id, "u1");
    // The store holds a hash of the client's token, not the token.
    let stored = store.sessions();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0].session_token, session.session_token);
    assert_eq!(
        (&stored[0].user_id, stored[0].expires),
        (&session.user_id, session.expires)
    );
    assert_eq!(session.expires, clock.now() + time::Duration::days(30));
}

#[tokio::test]
async fn verifier_returning_an_unstored_user_is_denied_under_database() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new(); // alice is NOT stored
    let auth = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
    assert!(store.sessions().is_empty());
}

#[tokio::test]
async fn store_failure_under_database_is_surfaced() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    store.create_user(alice()).await.unwrap();
    let auth = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_verifier(TableVerifier::with(alice(), "pw"));
    store.set_failing(true);
    let err = auth
        .sign_in_with_credentials(creds("alice@example.com", "pw"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Store(_)));
}

// ---------- 8.4 no provisioning ----------

#[tokio::test]
async fn successful_sign_in_provisions_nothing_and_emits_the_event() {
    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    store.create_user(alice()).await.unwrap();
    let before = store.users();
    let events = RecordingEvents::new();
    let auth = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_events(events.clone())
        .with_verifier(TableVerifier::with(alice(), "pw"));
    let out = signed_in(
        auth.sign_in_with_credentials(creds("alice@example.com", "pw"))
            .await
            .unwrap(),
    );
    assert!(!out.is_new_user);
    assert_eq!(store.users(), before, "no user written");
    assert!(store.accounts().is_empty());
    assert_eq!(events.events(), ["sign_in:u1:existing"]);
}

#[tokio::test]
async fn default_hooks_type_still_allows() {
    // Guards the DefaultHooks + Jwt + NoStore combination used in the docs.
    let clock = FixedClock::epoch();
    let auth: Auth<NoStore, Jwt, DefaultHooks, _, _, _> =
        Auth::new(config(&clock), NoStore).with_verifier(TableVerifier::with(alice(), "pw"));
    assert!(
        auth.sign_in_with_credentials(creds("alice@example.com", "pw"))
            .await
            .is_ok()
    );
}
