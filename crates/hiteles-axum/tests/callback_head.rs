//! HEAD (and other safe probes) on the callback must not spend the link.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;

async fn link(app: &axum::Router, sender: &hiteles::testing::RecordingSender) -> (String, String) {
    let (csrf_cookie, token) = csrf_pair(app).await;
    let response = request_link(app, &csrf_cookie, &token, "a@example.com").await;
    assert_eq!(response.status(), StatusCode::OK);
    (
        last_link_path(sender),
        pair(&set_cookie_named(&response, LINK_COOKIE).unwrap()),
    )
}

fn head(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::HEAD)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn head_does_not_consume_the_token_or_open_a_session() {
    let (app, store, sender) = database_app();
    let (path, link_cookie) = link(&app, &sender).await;

    for _ in 0..3 {
        let response = send(&app, head(&path)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(text(response).await.is_empty());
    }
    assert_eq!(store.verification_tokens().len(), 1, "token still pending");
    assert!(store.sessions().is_empty());
    assert!(store.users().is_empty());

    // The real visit afterwards still works, once.
    let response = send(&app, get_with(&path, &link_cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.sessions().len(), 1);
    assert!(store.verification_tokens().is_empty());
    let again = send(&app, get_with(&path, &link_cookie)).await;
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn head_ignores_the_link_contents_entirely() {
    let (app, store, sender) = database_app();
    let _ = link(&app, &sender).await;
    for uri in [
        "/auth/callback/email",
        "/auth/callback/email?token=garbage",
        "/auth/callback/email?token=&email=nobody%40example.com",
    ] {
        let response = send(&app, head(uri)).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }
    assert_eq!(store.verification_tokens().len(), 1);
}

#[tokio::test]
async fn get_still_reports_bad_links() {
    let (app, _, _) = database_app();
    let response = send(&app, get_with("/auth/callback/email", "")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // Without the cookie of the browser that asked, the link is refused up front.
    for uri in [
        "/auth/callback/email?token=garbage",
        "/auth/callback/email?token=garbage&email=a%40example.com",
    ] {
        let response = send(&app, get_with(uri, "")).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn other_methods_on_the_callback_are_refused() {
    let (app, store, sender) = database_app();
    let (path, _) = link(&app, &sender).await;
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        let request = Request::builder()
            .method(method.clone())
            .uri(&path)
            .body(Body::empty())
            .unwrap();
        let response = send(&app, request).await;
        // CSRF layer or method router: either way the token is untouched.
        assert!(
            matches!(
                response.status(),
                StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{method}: {}",
            response.status()
        );
    }
    assert_eq!(store.verification_tokens().len(), 1);
}
