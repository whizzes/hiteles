use std::sync::{Arc, Mutex};

use time::Duration;

use hiteles::auth::Auth;
use hiteles::clock::{Clock, FixedClock};
use hiteles::config::AuthConfig;
use hiteles::crypto::hash_verification_token;
use hiteles::email::MagicLinkDelivery;
use hiteles::error::AuthError;
use hiteles::events::RecordingEvents;
use hiteles::flow::credentials::NoVerifier;
use hiteles::flow::magic_link::MagicLinkOutcome;
use hiteles::flow::session::{Database, Jwt, SessionHandle};
use hiteles::flow::session::{SignInOutcome, SignedIn};
use hiteles::hooks::{AuthHooks, SignInContext, SignInDecision, TokenTrigger};
use hiteles::hooks::{DefaultHooks, SessionInfo};
use hiteles::model::User;
use hiteles::store::UserStore;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles::token::Claims;

type TestAuth<M, H = DefaultHooks> =
    Auth<MemoryStore, M, H, RecordingEvents, MagicLinkDelivery<RecordingSender>, NoVerifier>;

struct Fixture<M, H = DefaultHooks> {
    auth: TestAuth<M, H>,
    store: MemoryStore,
    sender: RecordingSender,
    events: RecordingEvents,
    clock: FixedClock,
}

fn config(clock: &FixedClock) -> AuthConfig {
    AuthConfig::builder()
        .secret("s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock.clone())
        .build()
        .unwrap()
}

fn links() -> impl Fn(&str, &str) -> String + Send + Sync + 'static {
    |id, token| format!("https://app.test/callback?email={id}&token={token}")
}

fn jwt() -> Fixture<Jwt> {
    jwt_with(DefaultHooks)
}

fn jwt_with<H: AuthHooks>(hooks: H) -> Fixture<Jwt, H> {
    let clock = FixedClock::epoch();
    let (store, sender, events) = (
        MemoryStore::new(),
        RecordingSender::new(),
        RecordingEvents::new(),
    );
    let auth = Auth::new(config(&clock), store.clone())
        .with_hooks(hooks)
        .with_events(events.clone())
        .with_magic_link(sender.clone(), links());
    Fixture {
        auth,
        store,
        sender,
        events,
        clock,
    }
}

fn database() -> Fixture<Database> {
    let clock = FixedClock::epoch();
    let (store, sender, events) = (
        MemoryStore::new(),
        RecordingSender::new(),
        RecordingEvents::new(),
    );
    let auth = Auth::new(config(&clock), store.clone())
        .database_sessions()
        .with_events(events.clone())
        .with_magic_link(sender.clone(), links());
    Fixture {
        auth,
        store,
        sender,
        events,
        clock,
    }
}

fn signed_in(outcome: SignInOutcome) -> SignedIn {
    match outcome {
        SignInOutcome::SignedIn(s) => s,
        other => panic!("expected sign-in, got {other:?}"),
    }
}

/// Hooks deciding per context; remembers token triggers.
#[derive(Clone, Default)]
struct Policy {
    on_request: Option<SignInDecision>,
    on_verify: Option<SignInDecision>,
    triggers: Arc<Mutex<Vec<TokenTrigger>>>,
    seen_request_user: Arc<Mutex<Vec<User>>>,
}
impl AuthHooks for Policy {
    type Session = ();
    async fn on_sign_in(&self, user: &User, ctx: &SignInContext<'_>) -> SignInDecision {
        match ctx {
            SignInContext::MagicLinkRequest => {
                self.seen_request_user.lock().unwrap().push(user.clone());
                self.on_request.clone().unwrap_or(SignInDecision::Allow)
            }
            SignInContext::MagicLinkVerify => {
                self.on_verify.clone().unwrap_or(SignInDecision::Allow)
            }
            _ => SignInDecision::Allow,
        }
    }
    async fn on_token(&self, c: Claims, _: Option<&User>, t: TokenTrigger) -> Option<Claims> {
        self.triggers.lock().unwrap().push(t);
        Some(c)
    }
    async fn on_session(&self, _: SessionInfo) {}
}

// ---------- 7.3 request ----------

#[tokio::test]
async fn request_returns_identifier_and_expiry_and_sends_link() {
    let f = jwt();
    let out = f
        .auth
        .request_magic_link(" Alice@Example.COM ")
        .await
        .unwrap();
    let expires = f.clock.now() + Duration::hours(24);
    assert_eq!(
        out,
        MagicLinkOutcome::Requested {
            identifier: "alice@example.com".into(),
            expires
        }
    );
    let sent = f.sender.last();
    assert_eq!(sent.identifier, "alice@example.com");
    assert_eq!(sent.expires, expires);
    assert!(sent.url.contains(&sent.token));
    assert!(
        sent.url
            .starts_with("https://app.test/callback?email=alice@example.com&token=")
    );
}

#[tokio::test]
async fn only_the_hash_is_stored() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let raw = f.sender.last().token;
    let stored = f.store.verification_tokens();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0].token, raw);
    assert_eq!(
        stored[0].token,
        hash_verification_token(b"s1-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx", &raw)
    );
    assert_eq!(stored[0].identifier, "a@example.com");
}

#[tokio::test]
async fn default_lifetime_is_24_hours_and_configurable() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    assert_eq!(
        f.store.verification_tokens()[0].expires,
        f.clock.now() + Duration::hours(24)
    );

    let clock = FixedClock::epoch();
    let store = MemoryStore::new();
    let cfg = AuthConfig::builder()
        .secret("s-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock.clone())
        .link_max_age(Duration::minutes(15))
        .build()
        .unwrap();
    let auth = Auth::new(cfg, store.clone()).with_magic_link(RecordingSender::new(), links());
    auth.request_magic_link("a@example.com").await.unwrap();
    assert_eq!(
        store.verification_tokens()[0].expires,
        clock.now() + Duration::minutes(15)
    );
}

#[tokio::test]
async fn invalid_email_fails_before_anything_happens() {
    let f = jwt();
    let err = f.auth.request_magic_link("not-an-email").await.unwrap_err();
    assert!(matches!(err, AuthError::InvalidEmail));
    assert_eq!(f.store.call_count(), 0);
    assert!(f.sender.sent().is_empty());
}

#[tokio::test]
async fn hook_deny_at_request_stores_and_sends_nothing() {
    let f = jwt_with(Policy {
        on_request: Some(SignInDecision::Deny),
        ..Policy::default()
    });
    let err = f
        .auth
        .request_magic_link("a@example.com")
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
    assert!(f.store.verification_tokens().is_empty());
    assert!(f.sender.sent().is_empty());
}

#[tokio::test]
async fn silent_deny_at_request_looks_requested_but_stores_and_sends_nothing() {
    let f = jwt_with(Policy {
        on_request: Some(SignInDecision::DenySilently),
        ..Policy::default()
    });
    let out = f.auth.request_magic_link(" A@Example.com ").await.unwrap();
    assert_eq!(
        out,
        MagicLinkOutcome::Requested {
            identifier: "a@example.com".into(),
            expires: f.clock.now() + Duration::hours(24),
        }
    );
    assert!(f.store.verification_tokens().is_empty());
    assert!(f.sender.sent().is_empty());
}

#[tokio::test]
async fn hook_redirect_at_request_returns_it_and_sends_nothing() {
    let f = jwt_with(Policy {
        on_request: Some(SignInDecision::Redirect("/waitlist".into())),
        ..Policy::default()
    });
    let out = f.auth.request_magic_link("a@example.com").await.unwrap();
    assert_eq!(out, MagicLinkOutcome::Redirect("/waitlist".into()));
    assert!(f.store.verification_tokens().is_empty());
    assert!(f.sender.sent().is_empty());
}

#[tokio::test]
async fn request_hook_sees_stored_user_or_a_placeholder() {
    let policy = Policy::default();
    let f = jwt_with(policy.clone());
    f.store
        .create_user(User::new("u1", "known@example.com"))
        .await
        .unwrap();
    f.auth
        .request_magic_link("known@example.com")
        .await
        .unwrap();
    f.auth.request_magic_link("new@example.com").await.unwrap();
    let seen = policy.seen_request_user.lock().unwrap().clone();
    assert_eq!(seen[0].id, "u1");
    assert_eq!(seen[1].email, "new@example.com");
    assert_ne!(seen[1].id, "u1");
    // The placeholder is never persisted by a request.
    assert_eq!(f.store.users().len(), 1);
}

#[tokio::test]
async fn sender_failure_fails_the_request() {
    let f = jwt();
    f.sender.set_failing(true);
    let err = f
        .auth
        .request_magic_link("a@example.com")
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Sender(_)));
}

#[tokio::test]
async fn store_failure_fails_the_request() {
    let f = jwt();
    f.store.set_failing(true);
    let err = f
        .auth
        .request_magic_link("a@example.com")
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Store(_)));
    assert!(f.sender.sent().is_empty());
}

#[tokio::test]
async fn unknown_and_known_emails_get_the_same_shape() {
    let f = jwt();
    f.store
        .create_user(User::new("u1", "known@example.com"))
        .await
        .unwrap();
    let a = f
        .auth
        .request_magic_link("known@example.com")
        .await
        .unwrap();
    let b = f
        .auth
        .request_magic_link("stranger@example.com")
        .await
        .unwrap();
    assert!(matches!(a, MagicLinkOutcome::Requested { .. }));
    assert!(matches!(b, MagicLinkOutcome::Requested { .. }));
    assert_eq!(f.sender.sent().len(), 2);
}

#[tokio::test]
async fn custom_token_generator_and_normalizer_are_used() {
    let clock = FixedClock::epoch();
    let sender = RecordingSender::new();
    let cfg = AuthConfig::builder()
        .secret("s-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock)
        .verification_token_generator(|| "fixed-token".to_string())
        .email_normalizer(|e| Ok(e.trim().to_uppercase()))
        .build()
        .unwrap();
    let auth = Auth::new(cfg, MemoryStore::new()).with_magic_link(sender.clone(), links());
    auth.request_magic_link("a@example.com").await.unwrap();
    assert_eq!(sender.last().token, "fixed-token");
    assert_eq!(sender.last().identifier, "A@EXAMPLE.COM");
}

// ---------- 7.4 verification ----------

#[tokio::test]
async fn valid_link_verifies_once_and_reuse_fails() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let sent = f.sender.last();

    let first = f
        .auth
        .verify_magic_link(&sent.token, Some("a@example.com"), None)
        .await;
    assert!(matches!(first, Ok(SignInOutcome::SignedIn(_))));

    let again = f
        .auth
        .verify_magic_link(&sent.token, Some("a@example.com"), None)
        .await;
    assert!(matches!(
        again,
        Err(AuthError::InvalidVerificationToken { expired: false })
    ));
}

#[tokio::test]
async fn expired_link_is_rejected_and_consumed() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let token = f.sender.last().token;
    f.clock.advance(Duration::hours(25));

    let err = f
        .auth
        .verify_magic_link(&token, None, None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        AuthError::InvalidVerificationToken { expired: true }
    ));
    assert!(f.store.verification_tokens().is_empty());
    assert!(f.store.users().is_empty());
}

#[tokio::test]
async fn identifier_mismatch_is_rejected_without_burning_the_token() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let token = f.sender.last().token;

    let err = f
        .auth
        .verify_magic_link(&token, Some("b@example.com"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidVerificationToken { .. }));
    assert!(f.store.users().is_empty());
    // The real owner can still use the link.
    assert!(
        f.auth
            .verify_magic_link(&token, Some("a@example.com"), None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn link_without_email_param_verifies_by_token_alone() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let token = f.sender.last().token;
    let out = signed_in(f.auth.verify_magic_link(&token, None, None).await.unwrap());
    assert_eq!(out.user.email, "a@example.com");
}

#[tokio::test]
async fn unknown_token_and_malformed_email_param_are_the_same_error() {
    let f = jwt();
    let unknown = f
        .auth
        .verify_magic_link("nope", None, None)
        .await
        .unwrap_err();
    let bad_email = f
        .auth
        .verify_magic_link("nope", Some("not-an-email"), None)
        .await
        .unwrap_err();
    assert!(matches!(
        unknown,
        AuthError::InvalidVerificationToken { expired: false }
    ));
    assert!(matches!(
        bad_email,
        AuthError::InvalidVerificationToken { expired: false }
    ));
}

#[tokio::test]
async fn email_param_is_normalized_before_matching() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let token = f.sender.last().token;
    assert!(
        f.auth
            .verify_magic_link(&token, Some(" A@Example.com "), None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn link_issued_before_secret_rotation_still_verifies() {
    let clock = FixedClock::epoch();
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let old = AuthConfig::builder()
        .secret("old-xxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock.clone())
        .build()
        .unwrap();
    Auth::new(old, store.clone())
        .with_magic_link(sender.clone(), links())
        .request_magic_link("a@example.com")
        .await
        .unwrap();

    let rotated = AuthConfig::builder()
        .secret("new-xxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .secret("old-xxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        .clock(clock)
        .build()
        .unwrap();
    let auth = Auth::new(rotated, store).with_magic_link(sender.clone(), links());
    assert!(
        auth.verify_magic_link(&sender.last().token, None, None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn store_failure_during_verify_is_surfaced() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let token = f.sender.last().token;
    f.store.set_failing(true);
    let err = f
        .auth
        .verify_magic_link(&token, None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Store(_)));
}

// ---------- 7.5 sign-in ----------

#[tokio::test]
async fn hook_deny_after_valid_link_creates_nothing() {
    let f = jwt_with(Policy {
        on_verify: Some(SignInDecision::Deny),
        ..Policy::default()
    });
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let err = f
        .auth
        .verify_magic_link(&f.sender.last().token, None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
    assert!(f.store.users().is_empty());
    assert!(f.store.sessions().is_empty());
    assert!(f.events.events().is_empty());
}

#[tokio::test]
async fn silent_deny_after_valid_link_is_access_denied() {
    let f = jwt_with(Policy {
        on_verify: Some(SignInDecision::DenySilently),
        ..Policy::default()
    });
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let err = f
        .auth
        .verify_magic_link(&f.sender.last().token, None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AccessDenied));
    assert!(f.store.users().is_empty());
}

#[tokio::test]
async fn hook_redirect_after_valid_link_creates_nothing() {
    let f = jwt_with(Policy {
        on_verify: Some(SignInDecision::Redirect("/blocked".into())),
        ..Policy::default()
    });
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let out = f
        .auth
        .verify_magic_link(&f.sender.last().token, None, None)
        .await
        .unwrap();
    assert_eq!(out, SignInOutcome::Redirect("/blocked".into()));
    assert!(f.store.users().is_empty());
}

#[tokio::test]
async fn first_sign_in_creates_a_verified_user() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let out = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, Some("a@example.com"), None)
            .await
            .unwrap(),
    );
    assert!(out.is_new_user);
    assert_eq!(out.user.email, "a@example.com");
    assert_eq!(out.user.email_verified, Some(f.clock.now()));
    assert_eq!(f.store.users(), vec![out.user.clone()]);
    assert_eq!(
        f.events.events(),
        [
            format!("user_created:{0}", out.user.id),
            format!("sign_in:{0}:new", out.user.id)
        ]
    );
}

#[tokio::test]
async fn returning_user_is_updated_not_recreated() {
    let f = jwt();
    let mut existing = User::new("u1", "a@example.com");
    existing.name = Some("Alice".into());
    f.store.create_user(existing).await.unwrap();

    f.auth.request_magic_link("a@example.com").await.unwrap();
    let out = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, None, None)
            .await
            .unwrap(),
    );
    assert!(!out.is_new_user);
    assert_eq!(out.user.id, "u1");
    assert_eq!(out.user.name.as_deref(), Some("Alice"));
    assert_eq!(out.user.email_verified, Some(f.clock.now()));
    assert_eq!(f.store.users().len(), 1);
    assert_eq!(
        f.events.events(),
        ["user_updated:u1", "sign_in:u1:existing"]
    );
}

#[tokio::test]
async fn jwt_sign_in_returns_a_working_token() {
    let f = jwt();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let out = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, None, None)
            .await
            .unwrap(),
    );
    let SessionHandle::Jwt { token, expires } = &out.session else {
        panic!("expected jwt handle");
    };
    assert_eq!(*expires, f.clock.now() + Duration::days(30));
    let looked_up = f.auth.get_session(Some(token)).await.unwrap();
    assert!(matches!(
        looked_up,
        hiteles::flow::session::SessionLookup::Active { .. }
    ));
    assert!(f.store.sessions().is_empty());
}

#[tokio::test]
async fn token_hook_gets_sign_up_for_new_users_and_sign_in_otherwise() {
    let policy = Policy::default();
    let f = jwt_with(policy.clone());

    f.auth.request_magic_link("a@example.com").await.unwrap();
    f.auth
        .verify_magic_link(&f.sender.last().token, None, None)
        .await
        .unwrap();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    f.auth
        .verify_magic_link(&f.sender.last().token, None, None)
        .await
        .unwrap();

    assert_eq!(
        *policy.triggers.lock().unwrap(),
        [TokenTrigger::SignUp, TokenTrigger::SignIn]
    );
}

#[tokio::test]
async fn database_sign_in_stores_a_session() {
    let f = database();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let out = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, None, None)
            .await
            .unwrap(),
    );
    let SessionHandle::Database(session) = &out.session else {
        panic!("expected database handle");
    };
    assert_eq!(session.user_id, out.user.id);
    let stored = f.store.sessions();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].user_id, session.user_id);
    assert_eq!(stored[0].expires, session.expires);
    assert_ne!(
        stored[0].session_token, session.session_token,
        "hashed at rest"
    );
}

#[tokio::test]
async fn signing_in_as_someone_else_ends_the_current_session() {
    let f = database();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let a = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, None, None)
            .await
            .unwrap(),
    );

    f.auth.request_magic_link("b@example.com").await.unwrap();
    let b = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, None, Some(a.session.client_token()))
            .await
            .unwrap(),
    );

    assert_ne!(a.user.id, b.user.id);
    let sessions = f.store.sessions();
    assert_eq!(sessions.len(), 1, "A's session must be gone");
    assert_eq!(sessions[0].user_id, b.user.id);
}

#[tokio::test]
async fn signing_in_as_the_same_user_keeps_the_old_session() {
    let f = database();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    let first = signed_in(
        f.auth
            .verify_magic_link(&f.sender.last().token, None, None)
            .await
            .unwrap(),
    );
    f.auth.request_magic_link("a@example.com").await.unwrap();
    f.auth
        .verify_magic_link(
            &f.sender.last().token,
            None,
            Some(first.session.client_token()),
        )
        .await
        .unwrap();
    assert_eq!(f.store.sessions().len(), 2);
}

#[tokio::test]
async fn email_identity_is_not_stored_as_an_account() {
    let f = database();
    f.auth.request_magic_link("a@example.com").await.unwrap();
    f.auth
        .verify_magic_link(&f.sender.last().token, None, None)
        .await
        .unwrap();
    assert!(f.store.accounts().is_empty());
}
