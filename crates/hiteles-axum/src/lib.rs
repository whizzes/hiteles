#![warn(missing_docs)]
//! Axum glue for [`hiteles`]: session and CSRF cookies, middleware,
//! sign-in routes and extractors for the signed-in user.
//!
//! ```
//! use axum::extract::FromRef;
//! use axum::routing::get;
//! use axum::{Router, middleware};
//! use hiteles::auth::{Auth, Database};
//! use hiteles::config::AuthConfig;
//! use hiteles::email::MagicLinkDelivery;
//! use hiteles::events::NoEvents;
//! use hiteles::hooks::{DefaultHooks, SessionInfo};
//! use hiteles::testing::{MemoryStore, RecordingSender};
//! use hiteles_axum::{CurrentSession, CurrentUser, Hiteles, magic_link_url, session};
//!
//! type MyAuth = Auth<MemoryStore, Database, DefaultHooks, NoEvents,
//!     MagicLinkDelivery<RecordingSender>>;
//!
//! #[derive(Clone)]
//! struct AppState {
//!     hiteles: Hiteles<MyAuth>,
//! }
//!
//! impl FromRef<AppState> for Hiteles<MyAuth> {
//!     fn from_ref(state: &AppState) -> Self {
//!         state.hiteles.clone()
//!     }
//! }
//!
//! // From the request data: no store query beyond the middleware's.
//! async fn whoami(CurrentSession(session): CurrentSession<SessionInfo>) -> String {
//!     session.user_id
//! }
//!
//! // From the application state: the full user record.
//! async fn profile(user: CurrentUser<MyAuth>) -> String {
//!     user.user.email
//! }
//!
//! let config = AuthConfig::builder().secret("change-me-to-a-long-random-value").build().unwrap();
//! let auth = Auth::new(config, MemoryStore::new())
//!     .database_sessions()
//!     .with_magic_link(
//!         RecordingSender::new(),
//!         magic_link_url("https://example.com/auth"),
//!     );
//! let hiteles = Hiteles::new(auth);
//!
//! let app: Router = Router::new()
//!     .route("/whoami", get(whoami))
//!     .route("/profile", get(profile))
//!     .nest("/auth", hiteles.routes().merge(hiteles.magic_link_routes()))
//!     .layer(middleware::from_fn_with_state(hiteles.clone(), session::<MyAuth>))
//!     .with_state(AppState { hiteles });
//! ```
//!
//! # Routes
//!
//! | Method and path | From | Does |
//! | --- | --- | --- |
//! | `GET /csrf` | [`Hiteles::routes`] | returns `{"csrfToken"}`, sets the CSRF cookie |
//! | `GET /session` | [`Hiteles::routes`] | returns the session, or `null` |
//! | `POST /signout` | [`Hiteles::routes`] | ends the session, clears the cookie |
//! | `POST /signin/email` | [`Hiteles::magic_link_routes`] | field `email`; sends a link, sets the link-binding cookie |
//! | `GET /callback/email` | [`Hiteles::magic_link_routes`] | verifies a link opened in the same browser, signs in |
//! | `POST /callback/credentials` | [`Hiteles::credentials_routes`] | signs in with the fields |
//!
//! Every `POST` needs a CSRF token: header `x-csrf-token`, or field `csrfToken`
//! in a URL-encoded or JSON body. Protect your own routes with [`csrf`].
//!
//! The token is tied to the session of the request, or to none for an anonymous
//! one. Signing in or out ends the old token: fetch `GET /csrf` again afterwards.
//!
//! A magic link only works in the browser that asked for it: the request sets a
//! signed `__Host-` cookie and the callback refuses the link without it, before
//! the token is touched. That stops login CSRF and link scanners. See
//! [`Hiteles::allow_cross_browser_links`] to trade that away.
//!
//! Session cookies are not split into chunks: keep JWT claims small enough for
//! the cookie to stay under the browser limit of about 4 KB.

mod backend;
mod cookies;
mod extract;
mod middlewares;
mod routes;

use std::sync::Arc;

pub use backend::{AxumSession, CredentialsBackend, MagicLinkBackend, SessionBackend, UserBackend};
pub use cookies::CsrfToken;
pub use extract::{CurrentSession, CurrentUser};
pub use middlewares::{csrf, require_session, session};
pub use routes::magic_link_url;

/// The auth service plus its HTTP settings. Cheap to clone; keep it in your
/// application state.
pub struct Hiteles<A> {
    auth: Arc<A>,
    settings: Arc<Settings>,
}

#[derive(Clone)]
struct Settings {
    secure_cookies: bool,
    session_cookie: String,
    csrf_cookie: String,
    link_cookie: String,
    same_browser_links: bool,
    signed_in_redirect: String,
    signed_out_redirect: String,
}

impl<A> Clone for Hiteles<A> {
    fn clone(&self) -> Self {
        Self {
            auth: self.auth.clone(),
            settings: self.settings.clone(),
        }
    }
}

impl<A: SessionBackend> Hiteles<A> {
    /// Wraps an [`Auth`](hiteles::auth::Auth). Cookies are `Secure` and both
    /// redirects go to `/` until changed.
    pub fn new(auth: A) -> Self {
        Self {
            auth: Arc::new(auth),
            settings: Arc::new(Settings {
                secure_cookies: true,
                session_cookie: "hiteles.session-token".into(),
                csrf_cookie: "hiteles.csrf-token".into(),
                link_cookie: "hiteles.link-binding".into(),
                same_browser_links: true,
                signed_in_redirect: "/".into(),
                signed_out_redirect: "/".into(),
            }),
        }
    }

    /// Drops the `Secure` attribute and the `__Host-` name prefix of both
    /// cookies. **Only for local development over plain HTTP.**
    pub fn insecure_cookies(mut self) -> Self {
        Arc::make_mut(&mut self.settings).secure_cookies = false;
        self
    }

    /// Name of the session cookie. Defaults to `hiteles.session-token`. The
    /// `__Host-` prefix is added unless [`insecure_cookies`](Self::insecure_cookies)
    /// is set, so pass the bare name.
    pub fn session_cookie_name(mut self, name: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.settings).session_cookie = name.into();
        self
    }

    /// Name of the CSRF cookie. Defaults to `hiteles.csrf-token`. The
    /// `__Host-` prefix is added unless [`insecure_cookies`](Self::insecure_cookies)
    /// is set, so pass the bare name.
    pub fn csrf_cookie_name(mut self, name: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.settings).csrf_cookie = name.into();
        self
    }

    /// Name of the cookie that ties a magic link to the browser that asked for
    /// it. Defaults to `hiteles.link-binding`. The `__Host-` prefix is added
    /// unless [`insecure_cookies`](Self::insecure_cookies) is set, so pass the
    /// bare name.
    pub fn link_cookie_name(mut self, name: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.settings).link_cookie = name.into();
        self
    }

    /// Lets a magic link be opened in a browser other than the one that asked
    /// for it, say the phone that reads the mail while the laptop asked.
    ///
    /// **This reopens login CSRF**: anyone who requests a link for their own
    /// address can get a victim to open it and sign the victim in to the
    /// attacker's account, and link scanners that fetch the URL spend the
    /// token. By default the callback refuses a link unless the browser holds
    /// the cookie set when the link was requested.
    pub fn allow_cross_browser_links(mut self) -> Self {
        Arc::make_mut(&mut self.settings).same_browser_links = false;
        self
    }

    /// Where to send the browser after signing in.
    pub fn signed_in_redirect(mut self, to: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.settings).signed_in_redirect = to.into();
        self
    }

    /// Where to send the browser after signing out.
    pub fn signed_out_redirect(mut self, to: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.settings).signed_out_redirect = to.into();
        self
    }

    /// The wrapped service.
    pub fn auth(&self) -> &A {
        &self.auth
    }
}
