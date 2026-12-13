//! The session cookie is `__Host-` prefixed, so a sibling subdomain cannot plant one.

mod common;

use axum::http::StatusCode;
use common::*;
use hiteles::auth::Auth;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{Hiteles, magic_link_url};

const NAME: &str = "__Host-hiteles.session-token";

#[tokio::test]
async fn sign_in_sets_a_host_prefixed_cookie_with_the_attributes_the_prefix_demands() {
    let (app, _, sender) = database_app();
    let (csrf_cookie, token) = csrf_pair(&app).await;
    request_link(&app, &csrf_cookie, &token, "a@example.com").await;
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;

    let cookie = set_cookie(&response);
    assert!(cookie.starts_with(&format!("{NAME}=")), "{cookie}");
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    // `__Host-` forbids a Domain attribute.
    assert!(!cookie.to_ascii_lowercase().contains("domain="), "{cookie}");
}

#[tokio::test]
async fn sign_out_and_stale_cookie_removal_use_the_same_prefixed_name() {
    let (app, _, sender) = database_app();
    let session = sign_in(&app, &sender, "a@example.com").await;
    let (csrf_cookie, token) = csrf_pair_with(&app, &session).await;

    let both = format!("{csrf_cookie}; {session}");
    let response = send(
        &app,
        form("/auth/signout", &both, format!("csrfToken={token}")),
    )
    .await;
    let removal = set_cookie_named(&response, NAME).expect("session removal cookie");
    assert!(removal.contains("Max-Age=0") && removal.contains("Secure"));
    assert!(removal.contains("Path=/"));

    let response = send(&app, get_with("/maybe", &format!("{NAME}=stale"))).await;
    assert!(set_cookie(&response).starts_with(&format!("{NAME}=")));
}

#[tokio::test]
async fn a_planted_second_session_cookie_is_not_trusted() {
    let (app, _, sender) = database_app();
    let victim = sign_in(&app, &sender, "victim@example.com").await;
    let attacker = sign_in(&app, &sender, "attacker@example.com").await;

    // What a browser sends when a sibling domain planted a longer-path cookie
    // with the same name: both, the more specific one first.
    for jar in [
        format!("{attacker}; {victim}"),
        format!("{victim}; {attacker}"),
    ] {
        let response = send(&app, get_with("/maybe", &jar)).await;
        assert_eq!(text(response).await, "anonymous", "{jar}");
        let response = send(&app, get_with("/private", &jar)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{jar}");
    }

    // The same cookie twice is not ambiguous.
    let jar = format!("{victim}; {victim}");
    assert_eq!(
        text(send(&app, get_with("/me", &jar)).await).await,
        "victim@example.com"
    );
    // Neither is it across two Cookie headers.
    let request = axum::http::Request::get("/me")
        .header(axum::http::header::COOKIE, &victim)
        .header(axum::http::header::COOKIE, &victim)
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(text(send(&app, request).await).await, "victim@example.com");
    let request = axum::http::Request::get("/maybe")
        .header(axum::http::header::COOKIE, &victim)
        .header(axum::http::header::COOKIE, &attacker)
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(text(send(&app, request).await).await, "anonymous");
}

#[tokio::test]
async fn cookies_under_the_old_or_unprefixed_names_are_not_sessions() {
    let (app, _, sender) = database_app();
    let session = sign_in(&app, &sender, "a@example.com").await;
    let value = session.split_once('=').unwrap().1;

    for name in ["__Secure-hiteles.session-token", "hiteles.session-token"] {
        let jar = format!("{name}={value}");
        assert_eq!(
            text(send(&app, get_with("/maybe", &jar)).await).await,
            "anonymous"
        );
        assert_eq!(
            send(&app, get_with("/private", &jar)).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    // A planted look-alike next to the real cookie changes nothing.
    let jar = format!("__Secure-hiteles.session-token=evil; {session}");
    assert_eq!(
        text(send(&app, get_with("/me", &jar)).await).await,
        "a@example.com"
    );
}

#[tokio::test]
async fn custom_names_get_the_host_prefix_and_insecure_mode_gets_none() {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let build = |insecure: bool| {
        let auth = Auth::new(config(), store.clone())
            .database_sessions()
            .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth"));
        let hiteles = Hiteles::new(auth).session_cookie_name("sid");
        router(if insecure {
            hiteles.insecure_cookies()
        } else {
            hiteles
        })
    };

    let app = build(false);
    let (csrf_cookie, token) = csrf_pair(&app).await;
    request_link(&app, &csrf_cookie, &token, "a@example.com").await;
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;
    let cookie = set_cookie(&response);
    assert!(cookie.starts_with("__Host-sid="), "{cookie}");
    assert_eq!(
        text(send(&app, get_with("/me", &pair(&cookie))).await).await,
        "a@example.com"
    );

    let app = build(true);
    let response = send(&app, get_with("/auth/csrf", "")).await;
    let csrf_cookie = pair(&set_cookie(&response));
    let token = json(response).await["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned();
    request_link(&app, &csrf_cookie, &token, "b@example.com").await;
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;
    let cookie = set_cookie(&response);
    assert!(cookie.starts_with("sid="), "{cookie}");
    assert!(!cookie.contains("Secure"), "{cookie}");
    assert_eq!(
        text(send(&app, get_with("/me", &pair(&cookie))).await).await,
        "b@example.com"
    );
}
