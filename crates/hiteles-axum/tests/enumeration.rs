//! The link request route answers every well-formed address the same way.

mod common;

use axum::Router;
use axum::http::{Request, StatusCode, header};
use common::*;
use hiteles::auth::{Auth, Database};
use hiteles::email::MagicLinkDelivery;
use hiteles::events::NoEvents;
use hiteles::hooks::{AuthHooks, SessionInfo, SignInContext, SignInDecision};
use hiteles::model::User;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{Hiteles, magic_link_url};

/// Lets `allowed*` addresses in; refuses everything else the way `deny` says.
struct Gate {
    deny: SignInDecision,
}

impl AuthHooks for Gate {
    type Session = SessionInfo;

    async fn on_sign_in(&self, user: &User, context: &SignInContext<'_>) -> SignInDecision {
        match context {
            SignInContext::MagicLinkRequest if !user.email.starts_with("allowed") => {
                self.deny.clone()
            }
            _ => SignInDecision::Allow,
        }
    }

    async fn on_session(&self, info: SessionInfo) -> SessionInfo {
        info
    }
}

type Gated = Auth<MemoryStore, Database, Gate, NoEvents, MagicLinkDelivery<RecordingSender>>;

fn gated(deny: SignInDecision) -> (Router, MemoryStore, RecordingSender, Hiteles<Gated>) {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let auth: Gated = Auth::new(config(), store.clone())
        .database_sessions()
        .with_hooks(Gate { deny })
        .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth"));
    let hiteles = Hiteles::new(auth);
    (router(hiteles.clone()), store, sender, hiteles)
}

/// Everything a client can observe about a response.
async fn observe(
    response: axum::response::Response,
) -> (StatusCode, Vec<(String, String)>, String) {
    let status = response.status();
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        // Cookies carry random values; their presence is compared separately.
        .filter(|(k, _)| k != "set-cookie")
        .collect();
    headers.sort();
    (status, headers, text(response).await)
}

#[tokio::test]
async fn deny_looks_exactly_like_an_accepted_request() {
    let (app, store, sender, _) = gated(SignInDecision::Deny);
    let (csrf_cookie, token) = csrf_pair(&app).await;

    let allowed = request_link(&app, &csrf_cookie, &token, "allowed@example.com").await;
    let denied = request_link(&app, &csrf_cookie, &token, "stranger@example.com").await;
    assert_eq!(denied.status(), StatusCode::OK);

    let (allowed_set, denied_set) = (set_cookies(&allowed).len(), set_cookies(&denied).len());
    assert_eq!(allowed_set, denied_set, "cookies must not differ either");
    assert_eq!(observe(allowed).await, observe(denied).await);

    // Only the allowed address got a link and a stored token.
    assert_eq!(sender.sent().len(), 1);
    assert_eq!(sender.last().identifier, "allowed@example.com");
    assert_eq!(store.verification_tokens().len(), 1);
}

#[tokio::test]
async fn every_way_of_refusing_silently_is_indistinguishable() {
    for decision in [SignInDecision::Deny, SignInDecision::DenySilently] {
        let (app, _, sender, _) = gated(decision.clone());
        let (csrf_cookie, token) = csrf_pair(&app).await;
        let allowed =
            observe(request_link(&app, &csrf_cookie, &token, "allowed@x.test").await).await;
        let denied = observe(request_link(&app, &csrf_cookie, &token, "nope@x.test").await).await;
        assert_eq!(allowed, denied, "{decision:?}");
        assert_eq!(sender.sent().len(), 1, "{decision:?}");
    }
}

#[tokio::test]
async fn json_clients_get_the_same_answer_too() {
    let (app, _, sender, _) = gated(SignInDecision::Deny);
    let (csrf_cookie, token) = csrf_pair(&app).await;
    let mut seen = Vec::new();
    for email in ["allowed@example.com", "stranger@example.com"] {
        let request = Request::post("/auth/signin/email")
            .header(header::COOKIE, &csrf_cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "email": email, "csrfToken": token }).to_string(),
            ))
            .unwrap();
        seen.push(observe(send(&app, request).await).await);
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0].2, r#"{"ok":true}"#);
    assert_eq!(sender.sent().len(), 1);
}

#[tokio::test]
async fn redirects_and_malformed_input_keep_their_own_answers() {
    // A redirect decision is the integrator's explicit choice.
    let (app, _, sender, _) = gated(SignInDecision::Redirect("/waitlist".into()));
    let (csrf_cookie, token) = csrf_pair(&app).await;
    let response = request_link(&app, &csrf_cookie, &token, "stranger@example.com").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/waitlist");
    assert!(sender.sent().is_empty());

    // Syntax errors say nothing about who is registered.
    for email in ["", "not-an-email", "a@b@c", "x <a@b.c>"] {
        let response = request_link(&app, &csrf_cookie, &token, email).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{email:?}");
    }
}

#[tokio::test]
async fn the_callback_can_be_mounted_without_the_request_route() {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let hiteles = Hiteles::new(db_auth(&store, &sender));
    let app: Router = Router::new()
        .nest(
            "/auth",
            hiteles.routes().merge(hiteles.magic_link_callback_routes()),
        )
        .with_state(State(hiteles.clone()));

    // The request route does not exist, whatever the method or CSRF state.
    let (csrf_cookie, token) = csrf_pair(&app).await;
    let response = request_link(&app, &csrf_cookie, &token, "a@example.com").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(sender.sent().is_empty());

    // The application asks for links itself. With no request route there is no
    // binding cookie, so the same-browser check refuses the link ...
    hiteles
        .auth()
        .request_magic_link("a@example.com")
        .await
        .unwrap();
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(store.sessions().is_empty());

    // ... unless the application opts out of it.
    let hiteles = hiteles.allow_cross_browser_links();
    let app: Router = Router::new()
        .nest("/auth", hiteles.magic_link_callback_routes())
        .with_state(State(hiteles));
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.sessions().len(), 1);
}

#[tokio::test]
async fn the_request_route_alone_has_no_callback() {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let hiteles = Hiteles::new(db_auth(&store, &sender));
    let app: Router = Router::new()
        .nest(
            "/auth",
            hiteles.routes().merge(hiteles.magic_link_request_routes()),
        )
        .with_state(State(hiteles));
    let (csrf_cookie, token) = csrf_pair(&app).await;
    assert_eq!(
        request_link(&app, &csrf_cookie, &token, "a@example.com")
            .await
            .status(),
        StatusCode::OK
    );
    let response = send(&app, get_with(&last_link_path(&sender), "")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
