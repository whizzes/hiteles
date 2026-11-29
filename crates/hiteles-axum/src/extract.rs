use std::marker::PhantomData;

use axum::extract::{FromRef, FromRequestParts, OptionalFromRequestParts};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use hiteles::model::User;

use crate::routes::error_response;
use crate::{AxumSession, Hiteles, UserBackend};

/// What the [`session`](crate::session) middleware found.
#[derive(Clone)]
pub(crate) struct Resolved<S>(pub(crate) Option<S>);

pub(crate) fn missing_layer() -> (StatusCode, &'static str) {
    tracing::error!("no session in the request: is the hiteles_axum::session layer applied?");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

/// The session of the current request. Rejects with `401` when signed out;
/// take `Option<CurrentSession<S>>` to allow that.
#[derive(Debug, Clone)]
pub struct CurrentSession<S>(pub S);

impl<S: AxumSession, St: Send + Sync> OptionalFromRequestParts<St> for CurrentSession<S> {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        _: &St,
    ) -> Result<Option<Self>, Self::Rejection> {
        let Resolved(session) = parts
            .extensions
            .get::<Resolved<S>>()
            .ok_or_else(missing_layer)?;
        Ok(session.clone().map(CurrentSession))
    }
}

impl<S: AxumSession, St: Send + Sync> FromRequestParts<St> for CurrentSession<S> {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Response> {
        <Self as OptionalFromRequestParts<St>>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?
            .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())
    }
}

/// The signed-in user. Uses the record the session carries, and otherwise (JWT
/// sessions) loads it from the store held in the application state. Rejects
/// with `401` when signed out or the user no longer exists.
pub struct CurrentUser<A> {
    /// The user record.
    pub user: User,
    backend: PhantomData<fn() -> A>,
}

impl<A, St> FromRequestParts<St> for CurrentUser<A>
where
    A: UserBackend,
    Hiteles<A>: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Response> {
        let CurrentSession(session) =
            <CurrentSession<A::Session> as FromRequestParts<St>>::from_request_parts(parts, state)
                .await?;
        let user = match session.user() {
            Some(user) => user.clone(),
            None => Hiteles::from_ref(state)
                .auth
                .get_user(session.user_id())
                .await
                .map_err(error_response)?
                .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?,
        };
        Ok(Self {
            user,
            backend: PhantomData,
        })
    }
}
