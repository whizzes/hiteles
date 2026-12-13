//! Helpers shared by the end-to-end tests. Requests go through the real axum
//! routers with `tower::ServiceExt::oneshot`; nothing is mocked but the store
//! and the mail sender.
#![allow(dead_code)]

use axum::body::{Body, to_bytes};
use axum::extract::FromRef;
use axum::http::{Request, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Router, middleware};
use hiteles::auth::{Auth, Database};
use hiteles::config::AuthConfig;
use hiteles::email::MagicLinkDelivery;
use hiteles::events::NoEvents;
use hiteles::hooks::{DefaultHooks, SessionInfo};
use hiteles::testing::{MemoryStore, RecordingSender};
use hiteles_axum::{
    CurrentSession, CurrentUser, Hiteles, MagicLinkBackend, UserBackend, csrf, magic_link_url,
    require_session, session,
};
use serde_json::Value;
use tower::ServiceExt;

pub const SECRET: &str = "test-secret-test-secret-test-secret";

pub type Db =
    Auth<MemoryStore, Database, DefaultHooks, NoEvents, MagicLinkDelivery<RecordingSender>>;

pub struct State<A>(pub Hiteles<A>);

// Not derived: that would demand `A: Clone`.
impl<A> Clone for State<A> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<A> FromRef<State<A>> for Hiteles<A> {
    fn from_ref(state: &State<A>) -> Self {
        state.0.clone()
    }
}

pub fn config() -> AuthConfig {
    AuthConfig::builder().secret(SECRET).build().unwrap()
}

pub fn db_auth(store: &MemoryStore, sender: &RecordingSender) -> Db {
    Auth::new(config(), store.clone())
        .database_sessions()
        .with_magic_link(sender.clone(), magic_link_url("https://app.test/auth/"))
}

/// An app with a couple of application routes next to the `/auth` routes.
pub fn router<A>(hiteles: Hiteles<A>) -> Router
where
    A: MagicLinkBackend + UserBackend<Session = SessionInfo>,
{
    let private = Router::new()
        .route("/private", get(|| async { "secret" }))
        .route_layer(middleware::from_fn(require_session::<SessionInfo>));
    Router::new()
        .route(
            "/me",
            get(|user: CurrentUser<A>| async move { user.user.email }),
        )
        .route(
            "/maybe",
            get(|session: Option<CurrentSession<SessionInfo>>| async move {
                session.map_or("anonymous".into(), |s| s.0.user_id)
            }),
        )
        .route(
            "/change",
            post(|body: String| async move { body })
                .route_layer(middleware::from_fn_with_state(hiteles.clone(), csrf::<A>)),
        )
        .merge(private)
        .nest("/auth", hiteles.routes().merge(hiteles.magic_link_routes()))
        .layer(middleware::from_fn_with_state(
            hiteles.clone(),
            session::<A>,
        ))
        .with_state(State(hiteles))
}

pub fn database_app() -> (Router, MemoryStore, RecordingSender) {
    let (store, sender) = (MemoryStore::new(), RecordingSender::new());
    let app = router(Hiteles::new(db_auth(&store, &sender)));
    (app, store, sender)
}

pub async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

pub async fn text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub async fn json(response: Response) -> Value {
    serde_json::from_str(&text(response).await).unwrap()
}

/// Every `Set-Cookie` header of the response.
pub fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// The only `Set-Cookie` header of the response.
pub fn set_cookie(response: &Response) -> String {
    let mut all = set_cookies(response);
    assert_eq!(all.len(), 1, "expected one Set-Cookie, got {all:?}");
    all.remove(0)
}

/// The `Set-Cookie` header whose cookie name is `name`, if any.
pub fn set_cookie_named(response: &Response, name: &str) -> Option<String> {
    set_cookies(response)
        .into_iter()
        .find(|c| c.starts_with(&format!("{name}=")))
}

/// `name=value`, as a browser would send it back.
pub fn pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_owned()
}

pub fn get_with(uri: &str, cookie: &str) -> Request<Body> {
    let mut request = Request::get(uri);
    if !cookie.is_empty() {
        request = request.header(header::COOKIE, cookie);
    }
    request.body(Body::empty()).unwrap()
}

pub fn form(uri: &str, cookie: &str, body: String) -> Request<Body> {
    let mut request =
        Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if !cookie.is_empty() {
        request = request.header(header::COOKIE, cookie);
    }
    request.body(Body::from(body)).unwrap()
}

/// The CSRF cookie and its token, fetched with `cookie` as the browser's jar.
pub async fn csrf_pair_with(app: &Router, cookie: &str) -> (String, String) {
    let response = send(app, get_with("/auth/csrf", cookie)).await;
    let set = set_cookie_named(&response, "__Host-hiteles.csrf-token").expect("csrf cookie");
    let body = json(response).await;
    (pair(&set), body["csrfToken"].as_str().unwrap().to_owned())
}

/// The CSRF cookie and its token for an anonymous browser.
pub async fn csrf_pair(app: &Router) -> (String, String) {
    csrf_pair_with(app, "").await
}

/// Asks for a magic link for `email` as a browser holding `jar`. Returns the
/// response, from which the browser would take its new cookies.
pub async fn request_link(app: &Router, jar: &str, token: &str, email: &str) -> Response {
    let email = form_urlencoded::byte_serialize(email.as_bytes()).collect::<String>();
    send(
        app,
        form(
            "/auth/signin/email",
            jar,
            format!("email={email}&csrfToken={token}"),
        ),
    )
    .await
}

/// The path and query of the link last sent.
pub fn last_link_path(sender: &RecordingSender) -> String {
    sender
        .last()
        .url
        .strip_prefix("https://app.test")
        .unwrap()
        .to_owned()
}

/// Runs the whole magic-link flow for `email` as a fresh browser and returns the
/// `name=value` session cookie it ends up with.
pub async fn sign_in(app: &Router, sender: &RecordingSender, email: &str) -> String {
    let (csrf_cookie, token) = csrf_pair(app).await;
    let response = request_link(app, &csrf_cookie, &token, email).await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let path = last_link_path(sender);
    let response = send(app, get_with(&path, "")).await;
    assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
    pair(&set_cookie(&response))
}
