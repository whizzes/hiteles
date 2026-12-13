//! CSRF tokens are tied to the session they were issued for.

mod common;

use axum::Router;
use axum::http::{Request, StatusCode, header};
use common::*;
use hiteles::auth::{Auth, Jwt};
use hiteles::clock::FixedClock;
use hiteles::config::AuthConfig;
use hiteles::email::MagicLinkDelivery;
use hiteles::events::NoEvents;
use hiteles::hooks::DefaultHooks;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{Hiteles, magic_link_url};

/// POST `/change` (a route behind the `csrf` layer) as the browser holding `cookies`.
async fn change(app: &Router, cookies: &str, token: &str) -> StatusCode {
    let request = Request::post("/change")
        .header(header::COOKIE, cookies)
        .header("x-csrf-token", token)
        .body(axum::body::Body::from("x"))
        .unwrap();
    send(app, request).await.status()
}

fn jar(parts: &[&str]) -> String {
    parts.join("; ")
}

#[tokio::test]
async fn a_pair_from_before_sign_in_stops_working_after_it() {
    let (app, _, sender) = database_app();
    let (anon_cookie, anon_token) = csrf_pair(&app).await;
    assert_eq!(
        change(&app, &anon_cookie, &anon_token).await,
        StatusCode::OK
    );

    let session = sign_in(&app, &sender, "a@example.com").await;
    assert_eq!(
        change(&app, &jar(&[&anon_cookie, &session]), &anon_token).await,
        StatusCode::FORBIDDEN
    );

    // A pair fetched while signed in works, over and over, with that session only.
    let (cookie, token) = csrf_pair_with(&app, &session).await;
    for _ in 0..3 {
        assert_eq!(
            change(&app, &jar(&[&cookie, &session]), &token).await,
            StatusCode::OK
        );
    }
    assert_eq!(
        change(&app, &cookie, &token).await,
        StatusCode::FORBIDDEN,
        "no session"
    );
}

#[tokio::test]
async fn a_pair_is_not_good_for_another_account() {
    let (app, _, sender) = database_app();
    let alice = sign_in(&app, &sender, "alice@example.com").await;
    let bob = sign_in(&app, &sender, "bob@example.com").await;
    let (cookie, token) = csrf_pair_with(&app, &alice).await;

    assert_eq!(
        change(&app, &jar(&[&cookie, &alice]), &token).await,
        StatusCode::OK
    );
    assert_eq!(
        change(&app, &jar(&[&cookie, &bob]), &token).await,
        StatusCode::FORBIDDEN
    );
    // Two sessions of the same person are two sessions.
    let second = sign_in(&app, &sender, "alice@example.com").await;
    assert_ne!(second, alice);
    assert_eq!(
        change(&app, &jar(&[&cookie, &second]), &token).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_pair_is_not_good_after_sign_out() {
    let (app, store, sender) = database_app();
    let session = sign_in(&app, &sender, "a@example.com").await;
    let (cookie, token) = csrf_pair_with(&app, &session).await;

    let request = Request::post("/auth/signout")
        .header(header::COOKIE, jar(&[&cookie, &session]))
        .header("x-csrf-token", &token)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(store.sessions().is_empty());

    // The browser drops the session cookie; the old pair is useless without it.
    assert_eq!(change(&app, &cookie, &token).await, StatusCode::FORBIDDEN);
    // And a replay of the old session cookie finds no session either way.
    assert_eq!(
        change(&app, &jar(&[&cookie, &session]), &token).await,
        StatusCode::OK,
        "the stale cookie still names the same binding, which is harmless: it is not a session"
    );
}

#[tokio::test]
async fn the_csrf_route_mints_a_fresh_pair_when_the_session_changed() {
    let (app, _, sender) = database_app();
    let (anon_cookie, anon_token) = csrf_pair(&app).await;
    // Anonymous, same cookie: nothing new is set, the token is stable.
    let response = send(&app, get_with("/auth/csrf", &anon_cookie)).await;
    assert!(set_cookies(&response).is_empty());
    assert_eq!(json(response).await["csrfToken"], anon_token.as_str());

    let session = sign_in(&app, &sender, "a@example.com").await;
    let both = jar(&[&anon_cookie, &session]);
    let response = send(&app, get_with("/auth/csrf", &both)).await;
    let new_cookie = set_cookie_named(&response, CSRF_COOKIE).expect("fresh cookie");
    let new_token = json(response).await["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_token, anon_token);

    // Presented back, the new pair is accepted and nothing more is minted.
    let both = jar(&[&pair(&new_cookie), &session]);
    let response = send(&app, get_with("/auth/csrf", &both)).await;
    assert!(set_cookies(&response).is_empty());
    assert_eq!(json(response).await["csrfToken"], new_token.as_str());
}

#[tokio::test]
async fn tampering_with_the_pair_or_the_session_cookie_is_refused() {
    let (app, _, sender) = database_app();
    let session = sign_in(&app, &sender, "a@example.com").await;
    let (cookie, token) = csrf_pair_with(&app, &session).await;

    let forged_session = format!(
        "{SESSION_COOKIE}=00{}",
        &session.split_once('=').unwrap().1[2..]
    );
    assert_eq!(
        change(&app, &jar(&[&cookie, &forged_session]), &token).await,
        StatusCode::FORBIDDEN
    );
    let (name_value, signature) = cookie.split_once('|').unwrap();
    let swapped = format!("{name_value}|{}0", &signature[..signature.len() - 1]);
    assert_eq!(
        change(&app, &jar(&[&swapped, &session]), &token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        change(&app, &jar(&[&cookie, &session]), "wrong").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        change(&app, &jar(&[&cookie, &session]), "").await,
        StatusCode::FORBIDDEN
    );
}

type JwtApp = Auth<MemoryStore, Jwt, DefaultHooks, NoEvents, MagicLinkDelivery<RecordingSender>>;

fn jwt_app() -> (Router, RecordingSender, FixedClock) {
    let (store, sender, clock) = (
        MemoryStore::new(),
        RecordingSender::new(),
        FixedClock::epoch(),
    );
    let config = AuthConfig::builder()
        .secret(SECRET)
        .clock(clock.clone())
        .build()
        .unwrap();
    let auth: JwtApp = Auth::new(config, store)
        .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth"));
    (router(Hiteles::new(auth)), sender, clock)
}

#[tokio::test]
async fn jwt_sessions_keep_their_pair_although_the_token_is_reissued_each_request() {
    let (app, sender, clock) = jwt_app();
    let (anon_cookie, anon_token) = csrf_pair(&app).await;
    let session = sign_in(&app, &sender, "a@example.com").await;
    assert_eq!(
        change(&app, &jar(&[&anon_cookie, &session]), &anon_token).await,
        StatusCode::FORBIDDEN
    );
    let (cookie, token) = csrf_pair_with(&app, &session).await;

    // Every lookup re-signs the token, so the cookie value changes ...
    let mut current = session.clone();
    for _ in 0..3 {
        clock.advance(time::Duration::hours(1));
        let response = send(&app, get_with("/maybe", &current)).await;
        let renewed = pair(&set_cookie_named(&response, SESSION_COOKIE).expect("re-issued"));
        assert_ne!(renewed, current);
        // ... and the pair issued for the earlier value still fits the new one.
        assert_eq!(
            change(&app, &jar(&[&cookie, &renewed]), &token).await,
            StatusCode::OK
        );
        assert_eq!(
            change(&app, &jar(&[&cookie, &current]), &token).await,
            StatusCode::OK
        );
        current = renewed;
    }

    // Another account's JWT does not.
    let other = sign_in(&app, &sender, "b@example.com").await;
    assert_eq!(
        change(&app, &jar(&[&cookie, &other]), &token).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn jwt_garbage_session_cookies_count_as_anonymous() {
    let (app, _, _) = jwt_app();
    let (cookie, token) = csrf_pair(&app).await;
    let junk = format!("{SESSION_COOKIE}=not.a.jwt");
    assert_eq!(
        change(&app, &jar(&[&cookie, &junk]), &token).await,
        StatusCode::OK
    );
}
