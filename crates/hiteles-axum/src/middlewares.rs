use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hiteles::crypto::constant_time_eq;
use hiteles::flow::session::SessionLookup;

use crate::extract::Resolved;
use crate::routes::{error_response, fields};
use crate::{AxumSession, Hiteles, SessionBackend};

/// Largest body read while looking for the `csrfToken` field.
const BODY_LIMIT: usize = 64 * 1024;

/// Resolves the session cookie, makes the session available to
/// [`CurrentSession`](crate::CurrentSession) and
/// [`CurrentUser`](crate::CurrentUser), and renews or clears the cookie on the
/// way out.
///
/// A store failure answers `500`; it is never treated as "signed out".
pub async fn session<A: SessionBackend>(
    State(hiteles): State<Hiteles<A>>,
    mut request: Request,
    next: Next,
) -> Response {
    let token = hiteles.session_token(request.headers());
    let lookup = match hiteles.auth.get_session(token.as_deref()).await {
        Ok(lookup) => lookup,
        Err(error) => return error_response(error),
    };
    let (found, set_cookie) = match lookup {
        SessionLookup::Active { session, renewed } => (
            Some(session),
            renewed.map(|handle| hiteles.session_set_cookie(&handle)),
        ),
        SessionLookup::Absent { clear_token } => {
            (None, clear_token.then(|| hiteles.session_removal_cookie()))
        }
    };
    request.extensions_mut().insert(Resolved(found));

    let mut response = next.run(request).await;
    // A handler that signed in or out has the last word on the cookie.
    if let Some(cookie) = set_cookie
        && !hiteles.sets_session_cookie(response.headers())
    {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

/// Answers `401` unless there is a session. Layer [`session`] outside it.
pub async fn require_session<S: AxumSession>(request: Request, next: Next) -> Response {
    match request.extensions().get::<Resolved<S>>() {
        Some(Resolved(Some(_))) => next.run(request).await,
        Some(Resolved(None)) => StatusCode::UNAUTHORIZED.into_response(),
        None => crate::extract::missing_layer().into_response(),
    }
}

/// Answers `403` to any request other than `GET`, `HEAD`, `OPTIONS` or `TRACE`
/// that does not carry the token matching its signed CSRF cookie.
pub async fn csrf<A: SessionBackend>(
    State(hiteles): State<Hiteles<A>>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) {
        return next.run(request).await;
    }
    let refused = || (StatusCode::FORBIDDEN, "missing or invalid CSRF token").into_response();
    let Some(expected) = hiteles.trusted_csrf_token(request.headers()) else {
        return refused();
    };
    let matches = |sent: &str| constant_time_eq(sent.as_bytes(), expected.as_bytes());

    if let Some(sent) = request.headers().get("x-csrf-token") {
        return if sent.to_str().is_ok_and(matches) {
            next.run(request).await
        } else {
            refused()
        };
    }

    // Read the body to find the field, then hand it on untouched.
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let sent = fields(&parts.headers, &bytes).and_then(|mut f| f.remove("csrfToken"));
    if sent.as_deref().is_some_and(matches) {
        next.run(Request::from_parts(parts, Body::from(bytes)))
            .await
    } else {
        refused()
    }
}
