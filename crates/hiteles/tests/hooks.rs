use hiteles::hooks::*;
use hiteles::model::User;
use hiteles::token::Claims;
use time::macros::datetime;

fn info() -> SessionInfo {
    SessionInfo {
        user_id: "u1".into(),
        user: None,
        claims: None,
        expires: datetime!(2030-01-01 00:00 UTC),
    }
}

#[tokio::test]
async fn defaults_allow_and_pass_through() {
    let hooks = DefaultHooks;
    let user = User::new("u1", "a@example.com");
    assert_eq!(
        hooks
            .on_sign_in(&user, &SignInContext::MagicLinkVerify)
            .await,
        SignInDecision::Allow
    );
    let claims = Claims::new(
        "u1",
        datetime!(2030-01-01 00:00 UTC),
        datetime!(2030-02-01 00:00 UTC),
    );
    assert_eq!(
        hooks
            .on_token(claims.clone(), Some(&user), TokenTrigger::SignIn)
            .await,
        Some(claims)
    );
    assert_eq!(hooks.on_session(info()).await, info());
}

#[tokio::test]
async fn defaults_can_be_overridden_individually() {
    struct DenyAll;
    impl AuthHooks for DenyAll {
        type Session = ();
        async fn on_sign_in(&self, _: &User, _: &SignInContext<'_>) -> SignInDecision {
            SignInDecision::Deny
        }
        async fn on_session(&self, _: SessionInfo) {}
    }
    let user = User::new("u1", "a@example.com");
    assert_eq!(
        DenyAll
            .on_sign_in(&user, &SignInContext::MagicLinkRequest)
            .await,
        SignInDecision::Deny
    );
    // on_token still has its default.
    let claims = Claims::new(
        "u1",
        datetime!(2030-01-01 00:00 UTC),
        datetime!(2030-02-01 00:00 UTC),
    );
    assert!(
        DenyAll
            .on_token(claims, None, TokenTrigger::Session)
            .await
            .is_some()
    );
}
