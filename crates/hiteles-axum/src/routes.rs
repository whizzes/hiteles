use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use hiteles::email::LinkBuilder;
use hiteles::error::AuthError;
use hiteles::flow::magic_link::MagicLinkOutcome;
use hiteles::flow::session::{SessionLookup, SignInOutcome};
use serde_json::{Value, json};

use crate::{AxumSession, CredentialsBackend, Hiteles, MagicLinkBackend, SessionBackend, csrf};

/// Link builder pointing at `GET /callback/email`. `auth_url` is the public URL
/// the routes are nested at, e.g. `https://example.com/auth`. Take it from
/// configuration, never from a request header.
pub fn magic_link_url(auth_url: impl Into<String>) -> impl LinkBuilder {
    let base = auth_url.into().trim_end_matches('/').to_owned();
    move |email: &str, token: &str| {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .append_pair("email", email)
            .finish();
        format!("{base}/callback/email?{query}")
    }
}

impl<A: SessionBackend> Hiteles<A> {
    /// `GET /csrf`, `GET /session` and `POST /signout`.
    pub fn routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        self.finish(
            Router::new()
                .route("/csrf", get(csrf_route::<A>))
                .route("/session", get(session_route::<A>))
                .route("/signout", post(sign_out::<A>)),
        )
    }

    /// `POST /signin/email` and `GET /callback/email`.
    ///
    /// The request route never reveals whether an address may sign in: a hook
    /// that answers [`SignInDecision::Deny`](hiteles::hooks::SignInDecision::Deny)
    /// at the request step gets the same `200 {"ok":true}` as an accepted
    /// request, with nothing sent. Mount only
    /// [`magic_link_callback_routes`](Self::magic_link_callback_routes) if you
    /// render your own request form or API.
    pub fn magic_link_routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S>
    where
        A: MagicLinkBackend,
    {
        self.magic_link_request_routes()
            .merge(self.magic_link_callback_routes())
    }

    /// `POST /signin/email` alone.
    pub fn magic_link_request_routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S>
    where
        A: MagicLinkBackend,
    {
        self.finish(Router::new().route("/signin/email", post(request_link::<A>)))
    }

    /// `GET /callback/email` alone, for applications that request links
    /// themselves, through [`Auth::request_magic_link`](hiteles::auth::Auth).
    pub fn magic_link_callback_routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S>
    where
        A: MagicLinkBackend,
    {
        self.finish(Router::new().route(
            "/callback/email",
            // `get` alone also answers HEAD with the GET handler, which would
            // spend the single-use token for whoever probes the link (a
            // scanner, a prefetcher, `curl -I`).
            get(verify_link::<A>).head(head_callback),
        ))
    }

    /// `POST /callback/credentials`. Rate-limit it: neither this crate nor the
    /// core does.
    pub fn credentials_routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S>
    where
        A: CredentialsBackend,
    {
        self.finish(Router::new().route("/callback/credentials", post(credentials::<A>)))
    }

    fn finish<S: Clone + Send + Sync + 'static>(&self, router: Router<Hiteles<A>>) -> Router<S> {
        router
            .route_layer(middleware::from_fn_with_state(self.clone(), csrf::<A>))
            .route_layer(middleware::map_response(no_store))
            .with_state(self.clone())
    }
}

// These responses carry cookies and personal data.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(crate) fn error_response(error: AuthError) -> Response {
    let (status, message) = match error {
        AuthError::InvalidEmail => (StatusCode::BAD_REQUEST, "invalid email address"),
        AuthError::AccessDenied => (StatusCode::FORBIDDEN, "access denied"),
        AuthError::InvalidVerificationToken { .. } => {
            (StatusCode::UNAUTHORIZED, "invalid verification token")
        }
        AuthError::InvalidCredentials => (StatusCode::UNAUTHORIZED, "invalid credentials"),
        error => {
            tracing::error!(%error, "authentication failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
        }
    };
    (status, Json(json!({ "error": message }))).into_response()
}

fn is_json(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|t| t.eq_ignore_ascii_case("application/json"))
}

fn media_type(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    value.split(';').next().map(str::trim)
}

/// The string fields of a URL-encoded or JSON object body.
pub(crate) fn fields(headers: &HeaderMap, body: &[u8]) -> Option<BTreeMap<String, String>> {
    if is_json(headers) {
        serde_json::from_slice(body).ok()
    } else if media_type(headers)
        .is_some_and(|t| t.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
    {
        Some(form_urlencoded::parse(body).into_owned().collect())
    } else {
        None
    }
}

async fn csrf_route<A: SessionBackend>(
    State(hiteles): State<Hiteles<A>>,
    headers: HeaderMap,
) -> Response {
    let csrf = hiteles.csrf_token(&headers);
    let mut response = Json(json!({ "csrfToken": csrf.token })).into_response();
    if let Some(cookie) = csrf.set_cookie {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

async fn session_route<A: SessionBackend>(
    State(hiteles): State<Hiteles<A>>,
    headers: HeaderMap,
) -> Response {
    let token = hiteles.session_token(&headers);
    let (body, cookie) = match hiteles.auth.get_session(token.as_deref()).await {
        Ok(SessionLookup::Active { session, renewed }) => (
            session.to_json(),
            renewed.map(|handle| hiteles.session_set_cookie(&handle)),
        ),
        Ok(SessionLookup::Absent { clear_token }) => (
            Value::Null,
            clear_token.then(|| hiteles.session_removal_cookie()),
        ),
        Err(error) => return error_response(error),
    };
    let mut response = Json(body).into_response();
    if let Some(cookie) = cookie {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

/// Browsers posting a form are redirected; JSON clients are told where to go.
fn go(headers: &HeaderMap, to: &str) -> Response {
    if is_json(headers) {
        Json(json!({ "url": to })).into_response()
    } else {
        Redirect::to(to).into_response()
    }
}

async fn sign_out<A: SessionBackend>(
    State(hiteles): State<Hiteles<A>>,
    headers: HeaderMap,
) -> Response {
    let token = hiteles.session_token(&headers);
    if let Err(error) = hiteles.auth.sign_out(token.as_deref()).await {
        return error_response(error);
    }
    let mut response = go(&headers, &hiteles.settings.signed_out_redirect);
    response
        .headers_mut()
        .append(header::SET_COOKIE, hiteles.session_removal_cookie());
    response
}

fn signed_in_response<A: SessionBackend>(
    hiteles: &Hiteles<A>,
    headers: &HeaderMap,
    outcome: Result<SignInOutcome, AuthError>,
) -> Response {
    match outcome {
        Ok(SignInOutcome::SignedIn(signed_in)) => {
            let mut response = go(headers, &hiteles.settings.signed_in_redirect);
            response.headers_mut().append(
                header::SET_COOKIE,
                hiteles.session_set_cookie(&signed_in.session),
            );
            response
        }
        Ok(SignInOutcome::Redirect(to)) => go(headers, &to),
        Err(error) => error_response(error),
    }
}

async fn request_link<A: MagicLinkBackend>(
    State(hiteles): State<Hiteles<A>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(email) = fields(&headers, &body).and_then(|mut f| f.remove("email")) else {
        return error_response(AuthError::InvalidEmail);
    };
    let identifier = match hiteles.auth.request_magic_link(&email).await {
        // Says nothing about whether the address is known.
        Ok(MagicLinkOutcome::Requested { identifier, .. }) => identifier,
        Ok(MagicLinkOutcome::Redirect(to)) => return go(&headers, &to),
        // A hook's `Deny` is the obvious way to say "not you", and a 403 here
        // against a 200 for everyone else would tell callers who may sign in.
        // Answer it exactly like an accepted request; nothing was sent.
        Err(AuthError::AccessDenied) => match hiteles.auth.config().normalize_email(&email) {
            Ok(identifier) => identifier,
            Err(error) => return error_response(error),
        },
        Err(error) => return error_response(error),
    };
    let mut response = Json(json!({ "ok": true })).into_response();
    // Set for every accepted or silently refused request alike.
    if hiteles.same_browser_links() {
        response.headers_mut().append(
            header::SET_COOKIE,
            hiteles.link_binding_cookie(&headers, &identifier),
        );
    }
    response
}

async fn verify_link<A: MagicLinkBackend>(
    State(hiteles): State<Hiteles<A>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let query: BTreeMap<String, String> =
        form_urlencoded::parse(query.unwrap_or_default().as_bytes())
            .into_owned()
            .collect();
    let Some(token) = query.get("token") else {
        return error_response(AuthError::InvalidVerificationToken { expired: false });
    };
    // Login CSRF: a link only signs in the browser that asked for it. Checked
    // before the token is touched, so a scanner or a victim who was sent
    // someone else's link neither signs in nor spends it.
    if hiteles.same_browser_links() {
        let bound = query
            .get("email")
            .and_then(|e| hiteles.auth.config().normalize_email(e).ok())
            .is_some_and(|identifier| hiteles.has_link_binding(&headers, &identifier));
        if !bound {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "open the link in the browser that asked for it"
                })),
            )
                .into_response();
        }
    }
    let current = hiteles.session_token(&headers);
    let outcome = hiteles
        .auth
        .verify_magic_link(
            token,
            query.get("email").map(String::as_str),
            current.as_deref(),
        )
        .await;
    let signed_in = matches!(outcome, Ok(SignInOutcome::SignedIn(_)));
    let mut response = signed_in_response(&hiteles, &headers, outcome);
    if signed_in && hiteles.same_browser_links() {
        response
            .headers_mut()
            .append(header::SET_COOKIE, hiteles.link_binding_removal_cookie());
    }
    response
}

/// Answers HEAD on the callback without touching the token or any session.
async fn head_callback() -> StatusCode {
    StatusCode::OK
}

async fn credentials<A: CredentialsBackend>(
    State(hiteles): State<Hiteles<A>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(mut credentials) = fields(&headers, &body) else {
        return error_response(AuthError::InvalidCredentials);
    };
    credentials.remove("csrfToken");
    let outcome = hiteles.auth.sign_in_with_credentials(credentials).await;
    signed_in_response(&hiteles, &headers, outcome)
}
