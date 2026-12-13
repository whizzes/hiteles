//! Over HTTP: repeated requests send one message, and only the newest link works.

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::*;
use hiteles::auth::Auth;
use hiteles::clock::FixedClock;
use hiteles::config::AuthConfig;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{Hiteles, magic_link_url};
use time::Duration;

fn app() -> (Router, MemoryStore, RecordingSender, FixedClock) {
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
    let auth = Auth::new(config, store.clone())
        .database_sessions()
        .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth"));
    (router(Hiteles::new(auth)), store, sender, clock)
}

async fn ask(app: &Router, jar: &mut Jar, email: &str) -> (StatusCode, String) {
    let response = send(app, get_with("/auth/csrf", &jar.header())).await;
    jar.absorb(&response);
    let token = json(response).await["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = request_link(app, &jar.header(), &token, email).await;
    jar.absorb(&response);
    (response.status(), text(response).await)
}

#[tokio::test]
async fn hammering_the_request_route_sends_one_email_and_stores_one_token() {
    let (app, store, sender, _) = app();
    let mut jar = Jar::new();
    let mut answers = Vec::new();
    for _ in 0..50 {
        answers.push(ask(&app, &mut jar, "victim@example.com").await);
    }
    assert!(
        answers.iter().all(|a| *a == answers[0]),
        "every answer is the same 200"
    );
    assert_eq!(answers[0].0, StatusCode::OK);
    assert_eq!(sender.sent().len(), 1);
    assert_eq!(store.verification_tokens().len(), 1);
}

#[tokio::test]
async fn the_throttled_request_looks_like_any_other_to_the_client() {
    let (app, _, sender, _) = app();
    let mut jar = Jar::new();
    let first = ask(&app, &mut jar, "a@example.com").await;
    let again = ask(&app, &mut jar, "a@example.com").await;
    let other = ask(&app, &mut jar, "b@example.com").await;
    assert_eq!(first, again);
    assert_eq!(first, other);
    assert_eq!(sender.sent().len(), 2, "a and b, not a twice");
}

#[tokio::test]
async fn only_the_newest_link_signs_in() {
    let (app, store, sender, clock) = app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "a@example.com").await;
    let first = last_link_path(&sender);

    clock.advance(Duration::seconds(61));
    ask(&app, &mut jar, "a@example.com").await;
    let second = last_link_path(&sender);
    assert_ne!(first, second);

    let response = send(&app, get_with(&first, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(store.sessions().is_empty());
    let response = send(&app, get_with(&second, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.sessions().len(), 1);
}

#[tokio::test]
async fn a_link_requested_inside_the_cooldown_is_still_the_one_that_works() {
    let (app, _, sender, _) = app();
    let mut jar = Jar::new();
    ask(&app, &mut jar, "a@example.com").await;
    let link = last_link_path(&sender);
    ask(&app, &mut jar, "a@example.com").await;
    ask(&app, &mut jar, "a@example.com").await;
    let response = send(&app, get_with(&link, &jar.header())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}
