//! A magic link only signs in the browser that asked for it.

mod common;

use axum::Router;
use axum::http::{StatusCode, header};
use common::*;
use hiteles::auth::Auth;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{Hiteles, magic_link_url};

async fn csrf_in(app: &Router, jar: &mut Jar) -> String {
    let response = send(app, get_with("/auth/csrf", &jar.header())).await;
    jar.absorb(&response);
    json(response).await["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn ask(app: &Router, jar: &mut Jar, email: &str) -> Response {
    let token = csrf_in(app, jar).await;
    let response = request_link(app, &jar.header(), &token, email).await;
    jar.absorb(&response);
    response
}

use axum::response::Response;

#[tokio::test]
async fn the_request_sets_a_signed_host_cookie_that_names_no_one() {
    let (app, _, sender) = database_app();
    let mut jar = Jar::new();
    let response = ask(&app, &mut jar, "Alice@Example.com").await;
    let cookie = set_cookie_named(&response, LINK_COOKIE).expect("link cookie");
    for attribute in [
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=86400",
    ] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    assert!(!cookie.to_ascii_lowercase().contains("domain="), "{cookie}");
    // Only a signature: neither the address nor the token leak into it.
    let value = pair(&cookie);
    assert!(!value.contains("alice") && !value.contains(&sender.last().token));
}

#[tokio::test]
async fn the_requesting_browser_signs_in_and_the_binding_is_then_dropped() {
    let (app, store, sender) = database_app();
    let mut jar = Jar::new();
    let response = sign_in_as(&app, &sender, &mut jar, "a@example.com").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(jar.get(SESSION_COOKIE).is_some());
    assert!(jar.get(LINK_COOKIE).is_none(), "binding cleared after use");
    assert_eq!(store.sessions().len(), 1);
}

#[tokio::test]
async fn another_browser_opening_the_link_is_refused_and_the_token_survives() {
    let (app, store, sender) = database_app();
    let mut attacker = Jar::new();
    ask(&app, &mut attacker, "attacker@example.com").await;
    let path = last_link_path(&sender);

    // The victim's browser has no binding at all, or one for someone else.
    let mut other = Jar::new();
    ask(&app, &mut other, "someone-else@example.com").await;
    for jar in ["", other.header().as_str()] {
        let response = send(&app, get_with(&path, jar)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{jar}");
        assert!(
            set_cookies(&response).is_empty(),
            "no session for the victim"
        );
        assert_eq!(
            json(response).await["error"],
            "open the link in the browser that asked for it"
        );
    }
    assert!(store.sessions().is_empty());
    assert!(store.users().is_empty());
    // Both pending tokens are still there: nothing was spent.
    assert_eq!(store.verification_tokens().len(), 2);

    // The attacker's own browser still completes the sign-in.
    let response = send(&app, get_with(&path, &attacker.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.sessions().len(), 1);
}

#[tokio::test]
async fn a_scanner_without_cookies_cannot_burn_the_link() {
    let (app, store, sender) = database_app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "a@example.com").await;
    let path = last_link_path(&sender);

    for _ in 0..3 {
        let response = send(&app, get_with(&path, "")).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(store.verification_tokens().len(), 1);
    let response = send(&app, get_with(&path, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn forged_tampered_and_misrouted_bindings_are_refused() {
    let (app, store, sender) = database_app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "a@example.com").await;
    let path = last_link_path(&sender);
    let real = jar.get(LINK_COOKIE).unwrap().to_owned();

    let flipped = format!(
        "{}{}",
        &real[..real.len() - 1],
        if real.ends_with('0') { '1' } else { '0' }
    );
    let attempts = [
        format!("{LINK_COOKIE}={flipped}"),
        format!("{LINK_COOKIE}=deadbeef"),
        format!("{LINK_COOKIE}=."),
        format!("{LINK_COOKIE}="),
        // Right value, wrong (unprefixed) name: a sibling could set this one.
        format!("hiteles.link-binding={real}"),
        format!("__Secure-hiteles.link-binding={real}"),
        // Two disagreeing copies are ambiguous, so neither counts.
        format!("{LINK_COOKIE}={real}; {LINK_COOKIE}=deadbeef"),
    ];
    for jar in attempts {
        let response = send(&app, get_with(&path, &jar)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{jar}");
    }
    assert_eq!(store.verification_tokens().len(), 1);
    assert!(store.sessions().is_empty());
}

#[tokio::test]
async fn the_binding_is_for_the_address_in_the_link_not_any_address() {
    let (app, store, sender) = database_app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "a@example.com").await;
    let path = last_link_path(&sender);

    // Same browser, but the link's email is rewritten, or dropped.
    let swapped = path.replace("a%40example.com", "b%40example.com");
    assert_ne!(swapped, path);
    let response = send(&app, get_with(&swapped, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let without_email = path.split("&email").next().unwrap().to_owned();
    let response = send(&app, get_with(&without_email, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.verification_tokens().len(), 1);

    // The address may be spelled differently: it is normalized like the request's.
    let shouty = path.replace("a%40example.com", "A%40EXAMPLE.COM");
    let response = send(&app, get_with(&shouty, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn several_links_in_flight_in_one_browser_all_work() {
    let (app, _, sender) = database_app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "first@example.com").await;
    let first = last_link_path(&sender);
    ask(&app, &mut jar, "second@example.com").await;
    let second = last_link_path(&sender);

    let response = send(&app, get_with(&first, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let response = send(&app, get_with(&second, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn the_cookie_keeps_a_bounded_number_of_bindings() {
    let (app, _, sender) = database_app();
    let mut jar = Jar::new();
    let mut paths = Vec::new();
    for i in 0..6 {
        ask(&app, &mut jar, &format!("user{i}@example.com")).await;
        paths.push(last_link_path(&sender));
    }
    assert!(jar.get(LINK_COOKIE).unwrap().split('.').count() <= 4);
    // The newest still works; the oldest was pushed out.
    let response = send(&app, get_with(paths.last().unwrap(), &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let response = send(&app, get_with(&paths[0], &jar.header())).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_failed_attempt_in_the_right_browser_keeps_the_binding() {
    let (app, _, sender) = database_app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "a@example.com").await;
    let path = last_link_path(&sender);
    let bad = path.replace("token=", "token=0");
    let response = send(&app, get_with(&bad, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookies(&response).is_empty());
    let response = send(&app, get_with(&path, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn refused_and_accepted_requests_both_set_the_binding() {
    // Otherwise the cookie would say whether the address may sign in.
    use hiteles::hooks::{AuthHooks, SessionInfo, SignInContext, SignInDecision};
    use hiteles::model::User;
    struct DenyAll;
    impl AuthHooks for DenyAll {
        type Session = SessionInfo;
        async fn on_sign_in(&self, _: &User, c: &SignInContext<'_>) -> SignInDecision {
            match c {
                SignInContext::MagicLinkRequest => SignInDecision::Deny,
                _ => SignInDecision::Allow,
            }
        }
        async fn on_session(&self, info: SessionInfo) -> SessionInfo {
            info
        }
    }
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let auth = Auth::new(config(), store)
        .database_sessions()
        .with_hooks(DenyAll)
        .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth"));
    let app = router(Hiteles::new(auth));
    let mut jar = Jar::new();
    let response = ask(&app, &mut jar, "a@example.com").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(set_cookie_named(&response, LINK_COOKIE).is_some());
    assert!(sender.sent().is_empty());
}

#[tokio::test]
async fn no_binding_for_requests_that_were_not_accepted() {
    let (app, _, _) = database_app();
    let mut jar = Jar::new();
    let response = ask(&app, &mut jar, "not an email").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(set_cookie_named(&response, LINK_COOKIE).is_none());
}

#[tokio::test]
async fn cross_browser_links_are_an_explicit_opt_out() {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let hiteles = Hiteles::new(db_auth(&store, &sender)).allow_cross_browser_links();
    let app = router(hiteles);
    let mut jar = Jar::new();
    let response = ask(&app, &mut jar, "a@example.com").await;
    assert!(set_cookie_named(&response, LINK_COOKIE).is_none());
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .all(|v| !v.to_str().unwrap().contains("link-binding"))
    );
}

#[tokio::test]
async fn the_cookie_name_is_configurable_and_unprefixed_when_insecure() {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let hiteles = Hiteles::new(db_auth(&store, &sender)).link_cookie_name("lb");
    let app = router(hiteles);
    let mut jar = Jar::new();
    let response = ask(&app, &mut jar, "a@example.com").await;
    assert!(set_cookie_named(&response, "__Host-lb").is_some());

    let hiteles = Hiteles::new(db_auth(&store, &sender))
        .insecure_cookies()
        .link_cookie_name("lb");
    let app = router(hiteles);
    let mut jar = Jar::new();
    let response = send(&app, get_with("/auth/csrf", "")).await;
    jar.absorb(&response);
    let response = sign_in_as(&app, &sender, &mut jar, "a@example.com").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(jar.get("lb").is_none());
}
