use std::convert::Infallible;

use axum::body::{Body, to_bytes};
use axum::extract::FromRef;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Router, middleware};
use hiteles::auth::{Auth, Database, Jwt};
use hiteles::config::AuthConfig;
use hiteles::email::MagicLinkDelivery;
use hiteles::events::NoEvents;
use hiteles::flow::credentials::CredentialsVerifier;
use hiteles::hooks::{DefaultHooks, SessionInfo};
use hiteles::model::{Credentials, User};
use hiteles::store::UserStore;
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{
    CurrentSession, CurrentUser, Hiteles, csrf, magic_link_url, require_session, session,
};
use serde_json::Value;
use tower::ServiceExt;

struct Verifier;
impl CredentialsVerifier for Verifier {
    type Error = Infallible;
    async fn verify(&self, c: &Credentials) -> Result<Option<User>, Infallible> {
        // The CSRF field must not reach the verifier.
        let ok = c.len() == 1 && c.get("password").is_some_and(|p| p == "pw");
        Ok(ok.then(|| User::new("u1", "a@example.com")))
    }
}

type Db = Auth<MemoryStore, Database, DefaultHooks, NoEvents, MagicLinkDelivery<RecordingSender>>;
type Stateless = Auth<MemoryStore, Jwt, DefaultHooks, NoEvents, hiteles::email::NoSender, Verifier>;

struct State<A>(Hiteles<A>);
// Not derived: that would demand `A: Clone`.
impl<A> Clone for State<A> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl FromRef<State<Db>> for Hiteles<Db> {
    fn from_ref(s: &State<Db>) -> Self {
        s.0.clone()
    }
}
impl FromRef<State<Stateless>> for Hiteles<Stateless> {
    fn from_ref(s: &State<Stateless>) -> Self {
        s.0.clone()
    }
}

fn config() -> AuthConfig {
    AuthConfig::builder()
        .secret("test-secret-xxxxxxxxxxxxxxxxxxxx")
        .build()
        .unwrap()
}

async fn me(user: CurrentUser<Db>) -> String {
    user.user.email
}

async fn maybe(session: Option<CurrentSession<SessionInfo>>) -> String {
    session.map_or("anonymous".into(), |s| s.0.user_id)
}

fn database_app() -> (Router, MemoryStore, RecordingSender) {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let hiteles = Hiteles::new(
        Auth::new(config(), store.clone())
            .database_sessions()
            .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth/")),
    );
    let private = Router::new()
        .route("/private", get(|| async { "secret" }))
        .route_layer(middleware::from_fn(require_session::<SessionInfo>));
    let app = Router::new()
        .route("/me", get(me))
        .route("/maybe", get(maybe))
        .route(
            "/change",
            post(|body: String| async move { body })
                .route_layer(middleware::from_fn_with_state(hiteles.clone(), csrf::<Db>)),
        )
        .merge(private)
        .nest("/auth", hiteles.routes().merge(hiteles.magic_link_routes()))
        .layer(middleware::from_fn_with_state(
            hiteles.clone(),
            session::<Db>,
        ))
        .with_state(State(hiteles));
    (app, store, sender)
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn set_cookie(response: &Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned()
}

/// `name=value`, as a browser would send it back.
fn pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_owned()
}

fn get_with(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

fn form(uri: &str, cookie: &str, body: String) -> Request<Body> {
    Request::post(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

/// The CSRF cookie and its token.
async fn csrf_pair(app: &Router) -> (String, String) {
    let response = send(app, get_with("/auth/csrf", "")).await;
    let cookie = set_cookie(&response);
    for attribute in ["__Host-", "HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    let body: Value = serde_json::from_str(&text(response).await).unwrap();
    (
        pair(&cookie),
        body["csrfToken"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn posts_without_a_matching_signed_csrf_token_are_refused() {
    let (app, _, sender) = database_app();
    let (cookie, token) = csrf_pair(&app).await;
    let forged = "__Host-hiteles.csrf-token=abc|def";

    for (cookie, body) in [
        ("", format!("email=a@example.com&csrfToken={token}")),
        (cookie.as_str(), "email=a@example.com".into()),
        (
            cookie.as_str(),
            "email=a@example.com&csrfToken=wrong".into(),
        ),
        (forged, "email=a@example.com&csrfToken=abc".into()),
    ] {
        let response = send(&app, form("/auth/signin/email", cookie, body)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert!(sender.sent().is_empty());
}

#[tokio::test]
async fn csrf_middleware_accepts_the_header_and_leaves_the_body_intact() {
    let (app, _, _) = database_app();
    let (cookie, token) = csrf_pair(&app).await;

    let body = format!("a=1&csrfToken={token}");
    let response = send(&app, form("/change", &cookie, body.clone())).await;
    assert_eq!(text(response).await, body);

    let request = Request::post("/change")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &token)
        .body(Body::from("raw"))
        .unwrap();
    assert_eq!(text(send(&app, request).await).await, "raw");
}

#[tokio::test]
async fn magic_link_sign_in_session_access_and_sign_out() {
    let (app, store, sender) = database_app();
    let (csrf_cookie, token) = csrf_pair(&app).await;

    let request = form(
        "/auth/signin/email",
        &csrf_cookie,
        format!("email=a%40example.com&csrfToken={token}"),
    );
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let link_cookie = pair(&set_cookie(&response));

    let link = sender.last().url;
    let path = link.strip_prefix("https://app.test").unwrap();
    let response = send(&app, get_with(path, &link_cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let session_cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.starts_with("__Host-hiteles.session-token="))
        .unwrap();
    assert!(session_cookie.starts_with("__Host-hiteles.session-token="));
    assert!(session_cookie.contains("HttpOnly") && session_cookie.contains("Expires="));
    let signed = pair(&session_cookie);

    let me = send(&app, get_with("/me", &signed)).await;
    assert_eq!(text(me).await, "a@example.com");
    let private = send(&app, get_with("/private", &signed)).await;
    assert_eq!(private.status(), StatusCode::OK);

    let response = send(&app, get_with("/auth/session", &signed)).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body: Value = serde_json::from_str(&text(response).await).unwrap();
    assert_eq!(body["user"]["email"], "a@example.com");

    // The token fetched before signing in belongs to the anonymous browser.
    let both = format!("{csrf_cookie}; {signed}");
    let request = form("/auth/signout", &both, format!("csrfToken={token}"));
    assert_eq!(send(&app, request).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.sessions().len(), 1);

    let response = send(&app, get_with("/auth/csrf", &both)).await;
    let csrf_cookie = pair(&set_cookie(&response));
    let body: Value = serde_json::from_str(&text(response).await).unwrap();
    let token = body["csrfToken"].as_str().unwrap();
    let both = format!("{csrf_cookie}; {signed}");
    let request = form("/auth/signout", &both, format!("csrfToken={token}"));
    let response = send(&app, request).await;
    assert!(set_cookie(&response).contains("Max-Age=0"));
    assert!(store.sessions().is_empty());
}

#[tokio::test]
async fn signed_out_requests_are_rejected_and_bad_cookies_cleared() {
    let (app, _, _) = database_app();
    for uri in ["/me", "/private"] {
        let response = send(&app, get_with(uri, "")).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        text(send(&app, get_with("/maybe", "")).await).await,
        "anonymous"
    );

    let response = send(
        &app,
        get_with("/maybe", "__Host-hiteles.session-token=nope"),
    )
    .await;
    assert!(set_cookie(&response).contains("Max-Age=0"));
}

#[tokio::test]
async fn store_failure_is_a_server_error_not_a_sign_out() {
    let (app, store, _) = database_app();
    store.set_failing(true);
    let response = send(&app, get_with("/maybe", "__Host-hiteles.session-token=x")).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn jwt_credentials_sign_in_loads_the_user_from_state() {
    let store = MemoryStore::new();
    store
        .create_user(User::new("u1", "a@example.com"))
        .await
        .unwrap();
    let hiteles = Hiteles::new(Auth::new(config(), store).with_verifier(Verifier))
        .insecure_cookies()
        .session_cookie_name("my-session")
        .csrf_cookie_name("my-csrf")
        .signed_in_redirect("/home");
    let app = Router::new()
        .route(
            "/me",
            get(|user: CurrentUser<Stateless>| async move { user.user.email }),
        )
        .nest(
            "/auth",
            hiteles.routes().merge(hiteles.credentials_routes()),
        )
        .layer(middleware::from_fn_with_state(
            hiteles.clone(),
            session::<Stateless>,
        ))
        .with_state(State(hiteles));

    let response = send(&app, get_with("/auth/csrf", "")).await;
    let csrf_cookie = set_cookie(&response);
    assert!(!csrf_cookie.contains("Secure"));
    assert!(csrf_cookie.starts_with("my-csrf="));
    let body: Value = serde_json::from_str(&text(response).await).unwrap();

    let request = Request::post("/auth/callback/credentials")
        .header(header::COOKIE, pair(&csrf_cookie))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "password": "pw", "csrfToken": body["csrfToken"] }).to_string(),
        ))
        .unwrap();
    let response = send(&app, request).await;
    let session_cookie = pair(&set_cookie(&response));
    assert_eq!(text(response).await, r#"{"url":"/home"}"#);

    let response = send(&app, get_with("/me", &session_cookie)).await;
    // JWT sessions are re-issued on every lookup.
    assert!(set_cookie(&response).starts_with("my-session="));
    assert_eq!(text(response).await, "a@example.com");
}
