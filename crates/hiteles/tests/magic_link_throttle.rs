//! Repeated link requests: a per-address cooldown, and only the newest link works.

use hiteles::auth::{Auth, Jwt};
use hiteles::clock::{Clock, FixedClock};
use hiteles::config::AuthConfig;
use hiteles::email::MagicLinkDelivery;
use hiteles::error::AuthError;
use hiteles::events::NoEvents;
use hiteles::flow::credentials::NoVerifier;
use hiteles::flow::magic_link::MagicLinkOutcome;
use hiteles::hooks::{AuthHooks, DefaultHooks, SessionInfo, SignInContext, SignInDecision};
use hiteles::model::{User, VerificationToken};
use hiteles::store::VerificationTokenStore;
use hiteles::testing::{MemoryStore, RecordingSender};
use time::Duration;

const SECRET: &str = "throttle-secret-throttle-secret-12";

type TestAuth<H = DefaultHooks> =
    Auth<MemoryStore, Jwt, H, NoEvents, MagicLinkDelivery<RecordingSender>, NoVerifier>;

struct Fixture<H = DefaultHooks> {
    auth: TestAuth<H>,
    store: MemoryStore,
    sender: RecordingSender,
    clock: FixedClock,
}

fn fixture_with<H: AuthHooks>(
    hooks: H,
    tweak: impl FnOnce(hiteles::config::AuthConfigBuilder) -> hiteles::config::AuthConfigBuilder,
) -> Fixture<H> {
    let (clock, store, sender) = (
        FixedClock::epoch(),
        MemoryStore::new(),
        RecordingSender::new(),
    );
    let config = tweak(AuthConfig::builder().secret(SECRET).clock(clock.clone()))
        .build()
        .unwrap();
    let auth = Auth::new(config, store.clone())
        .with_hooks(hooks)
        .with_magic_link(sender.clone(), |id: &str, t: &str| {
            format!("https://app.test/cb?email={id}&token={t}")
        });
    Fixture {
        auth,
        store,
        sender,
        clock,
    }
}

fn fixture() -> Fixture {
    fixture_with(DefaultHooks, |b| b)
}

async fn request(f: &Fixture<impl AuthHooks>, email: &str) -> MagicLinkOutcome {
    f.auth.request_magic_link(email).await.unwrap()
}

async fn works(f: &Fixture<impl AuthHooks>, token: &str) -> bool {
    f.auth.verify_magic_link(token, None, None).await.is_ok()
}

fn expires(outcome: &MagicLinkOutcome) -> time::OffsetDateTime {
    match outcome {
        MagicLinkOutcome::Requested { expires, .. } => *expires,
        other => panic!("{other:?}"),
    }
}

// ---- configuration ----

#[test]
fn the_cooldown_defaults_to_a_minute_and_is_validated() {
    let build = |cooldown: Duration, max: Duration| {
        AuthConfig::builder()
            .secret(SECRET)
            .link_resend_cooldown(cooldown)
            .link_max_age(max)
            .build()
    };
    assert_eq!(
        AuthConfig::builder()
            .secret(SECRET)
            .build()
            .unwrap()
            .link_resend_cooldown,
        Duration::seconds(60)
    );
    assert!(build(Duration::ZERO, Duration::hours(1)).is_ok());
    assert!(build(Duration::hours(1), Duration::hours(1)).is_ok());
    assert!(matches!(
        build(Duration::seconds(-1), Duration::hours(1)),
        Err(AuthError::Configuration(_))
    ));
    assert!(matches!(
        build(Duration::minutes(61), Duration::hours(1)),
        Err(AuthError::Configuration(_))
    ));
    // A short link lifetime with the default cooldown must not be a trap.
    let short = AuthConfig::builder()
        .secret(SECRET)
        .link_max_age(Duration::seconds(30))
        .build()
        .unwrap();
    assert_eq!(short.link_resend_cooldown, Duration::seconds(30));
}

// ---- cooldown ----

#[tokio::test]
async fn a_second_request_within_the_cooldown_sends_nothing_and_keeps_the_first_link() {
    let f = fixture();
    let first = request(&f, "a@example.com").await;
    let token = f.sender.last().token;

    f.clock.advance(Duration::seconds(30));
    let second = request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 1, "no second message");
    assert_eq!(f.store.verification_tokens().len(), 1);
    // Same answer, naming the link that is really pending.
    assert_eq!(second, first);
    assert_eq!(expires(&second), f.sender.last().expires);
    assert!(works(&f, &token).await, "the first link was not voided");
}

#[tokio::test]
async fn the_cooldown_ends_exactly_at_its_length() {
    let f = fixture();
    request(&f, "a@example.com").await;
    f.clock.advance(Duration::seconds(59));
    request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 1);
    f.clock.advance(Duration::seconds(1));
    request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 2);
}

#[tokio::test]
async fn after_the_cooldown_a_new_link_replaces_the_older_ones() {
    let f = fixture();
    request(&f, "a@example.com").await;
    let old = f.sender.last().token;
    f.clock.advance(Duration::seconds(61));
    request(&f, "a@example.com").await;
    let new = f.sender.last().token;
    assert_ne!(old, new);

    assert_eq!(f.store.verification_tokens().len(), 1);
    assert!(matches!(
        f.auth.verify_magic_link(&old, None, None).await,
        Err(AuthError::InvalidVerificationToken { .. })
    ));
    assert!(works(&f, &new).await);
}

#[tokio::test]
async fn a_hundred_requests_leave_one_usable_token_not_a_hundred() {
    // The reproduction from the report.
    let f = fixture();
    for _ in 0..100 {
        request(&f, "a@example.com").await;
    }
    assert_eq!(f.sender.sent().len(), 1, "one message, not one hundred");
    assert_eq!(f.store.verification_tokens().len(), 1);

    // Spread over time, every message goes out but only the last link lives.
    let f = fixture();
    let mut tokens = Vec::new();
    for _ in 0..100 {
        request(&f, "a@example.com").await;
        tokens.push(f.sender.last().token);
        f.clock.advance(Duration::seconds(61));
    }
    assert_eq!(f.sender.sent().len(), 100);
    assert_eq!(f.store.verification_tokens().len(), 1);
    let (last, older) = tokens.split_last().unwrap();
    for token in older {
        assert!(!works(&f, token).await);
    }
    assert!(works(&f, last).await);
}

#[tokio::test]
async fn the_cooldown_is_per_address_and_sees_through_spelling() {
    let f = fixture();
    request(&f, "a@example.com").await;
    request(&f, "b@example.com").await;
    assert_eq!(f.sender.sent().len(), 2);
    assert_eq!(f.store.verification_tokens().len(), 2);

    request(&f, " A@Example.COM ").await;
    assert_eq!(f.sender.sent().len(), 2, "same address, different spelling");
    // Invalidation is per address too.
    f.clock.advance(Duration::seconds(61));
    request(&f, "a@example.com").await;
    assert_eq!(f.store.verification_tokens().len(), 2);
}

#[tokio::test]
async fn a_zero_cooldown_sends_every_time_but_still_keeps_only_the_newest_link() {
    let f = fixture_with(DefaultHooks, |b| b.link_resend_cooldown(Duration::ZERO));
    let mut tokens = Vec::new();
    for _ in 0..5 {
        request(&f, "a@example.com").await;
        tokens.push(f.sender.last().token);
    }
    assert_eq!(f.sender.sent().len(), 5);
    assert_eq!(f.store.verification_tokens().len(), 1);
    assert!(!works(&f, &tokens[0]).await);
    assert!(works(&f, &tokens[4]).await);
}

#[tokio::test]
async fn a_used_link_does_not_hold_the_next_request_back_beyond_the_cooldown() {
    let f = fixture();
    request(&f, "a@example.com").await;
    assert!(works(&f, &f.sender.last().token).await);
    // Nothing is pending any more, so there is nothing to protect.
    request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 2);
}

#[tokio::test]
async fn an_expired_pending_token_never_blocks_a_request_and_is_cleaned_up() {
    let f = fixture();
    f.store
        .create_verification_token(VerificationToken {
            identifier: "a@example.com".into(),
            token: "stale".into(),
            expires: f.clock.now() - Duration::seconds(1),
        })
        .await
        .unwrap();
    request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 1);
    let stored = f.store.verification_tokens();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0].token, "stale");
}

#[tokio::test]
async fn the_cooldown_follows_the_configured_link_lifetime() {
    let f = fixture_with(DefaultHooks, |b| {
        b.link_max_age(Duration::minutes(10))
            .link_resend_cooldown(Duration::minutes(2))
    });
    request(&f, "a@example.com").await;
    f.clock.advance(Duration::seconds(119));
    request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 1);
    f.clock.advance(Duration::seconds(1));
    request(&f, "a@example.com").await;
    assert_eq!(f.sender.sent().len(), 2);
}

// ---- failures and hooks ----

#[tokio::test]
async fn a_failed_delivery_leaves_no_token_to_block_the_retry() {
    let f = fixture();
    f.sender.set_failing(true);
    assert!(matches!(
        f.auth.request_magic_link("a@example.com").await,
        Err(AuthError::Sender(_))
    ));
    assert!(f.store.verification_tokens().is_empty());

    f.sender.set_failing(false);
    request(&f, "a@example.com").await;
    assert_eq!(
        f.sender.sent().len(),
        1,
        "retry is not held back by the failed try"
    );
    assert_eq!(f.store.verification_tokens().len(), 1);
}

#[tokio::test]
async fn store_failures_while_checking_or_replacing_fail_the_request_and_send_nothing() {
    let f = fixture();
    f.store.set_failing(true);
    assert!(matches!(
        f.auth.request_magic_link("a@example.com").await,
        Err(AuthError::Store(_))
    ));
    assert!(f.sender.sent().is_empty());
}

struct Gate(SignInDecision);
impl AuthHooks for Gate {
    type Session = SessionInfo;
    async fn on_sign_in(&self, _: &User, c: &SignInContext<'_>) -> SignInDecision {
        match c {
            SignInContext::MagicLinkRequest => self.0.clone(),
            _ => SignInDecision::Allow,
        }
    }
    async fn on_session(&self, info: SessionInfo) -> SessionInfo {
        info
    }
}

#[tokio::test]
async fn refused_requests_touch_no_token_and_do_not_void_a_pending_link() {
    let f = fixture();
    request(&f, "a@example.com").await;
    let token = f.sender.last().token;
    f.clock.advance(Duration::seconds(61));

    // Same store, same address, but now the hook refuses.
    for decision in [
        SignInDecision::Deny,
        SignInDecision::DenySilently,
        SignInDecision::Redirect("/x".into()),
    ] {
        let (clock, sender) = (f.clock.clone(), RecordingSender::new());
        let config = AuthConfig::builder()
            .secret(SECRET)
            .clock(clock)
            .build()
            .unwrap();
        let gated: TestAuth<Gate> = Auth::new(config, f.store.clone())
            .with_hooks(Gate(decision))
            .with_magic_link(sender.clone(), |_: &str, _: &str| String::new());
        let _ = gated.request_magic_link("a@example.com").await;
        assert!(sender.sent().is_empty());
    }
    assert_eq!(f.store.verification_tokens().len(), 1);
    assert!(
        works(&f, &token).await,
        "a refused request must not cancel the real link"
    );
}
