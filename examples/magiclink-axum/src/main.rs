//! Magic-link sign-in in an Axum server, with `hiteles-axum`.
//!
//! ```sh
//! cargo run -p magiclink-axum
//! ```
//!
//! Open <http://127.0.0.1:3000>, ask for a link, then open the link printed in
//! the terminal. Users and sessions live in memory and vanish on restart.
//!
//! Set `HITELES_SECRET` to a long random value to keep it stable across runs.

use std::convert::Infallible;
use std::error::Error;

use axum::extract::{FromRef, State};
use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Router, middleware};

use hiteles::auth::{Auth, Database};
use hiteles::config::AuthConfig;
use hiteles::crypto::random_hex;
use hiteles::email::{MagicLinkDelivery, MagicLinkSender, VerificationRequest};
use hiteles::events::NoEvents;
use hiteles::hooks::{DefaultHooks, SessionInfo};
use hiteles::testing::MemoryStore;
use hiteles_axum::{
    CurrentSession, CurrentUser, Hiteles, magic_link_url, require_session, session,
};

const ADDRESS: &str = "127.0.0.1:3000";

/// Stands in for email: prints the link instead of sending it.
struct TerminalSender;

impl MagicLinkSender for TerminalSender {
    type Error = Infallible;

    async fn send(&self, request: VerificationRequest) -> Result<(), Infallible> {
        println!(
            "\nSign-in link for {}:\n{}\n",
            request.identifier, request.url
        );
        Ok(())
    }
}

type AppAuth =
    Auth<MemoryStore, Database, DefaultHooks, NoEvents, MagicLinkDelivery<TerminalSender>>;

#[derive(Clone)]
struct AppState {
    hiteles: Hiteles<AppAuth>,
}

/// Lets `CurrentUser` find hiteles in the application state.
impl FromRef<AppState> for Hiteles<AppAuth> {
    fn from_ref(state: &AppState) -> Self {
        state.hiteles.clone()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let secret = std::env::var("HITELES_SECRET").unwrap_or_else(|_| random_hex(32));
    let config = AuthConfig::builder().secret(secret).build()?;
    let auth = Auth::new(config, MemoryStore::new())
        .database_sessions()
        .with_magic_link(
            TerminalSender,
            magic_link_url(format!("http://{ADDRESS}/auth")),
        );
    // This server speaks plain HTTP. Remove `insecure_cookies` behind HTTPS.
    let hiteles = Hiteles::new(auth).insecure_cookies();

    // Everything in this router needs a session.
    let private = Router::new()
        .route("/profile", get(profile))
        .route_layer(middleware::from_fn(require_session::<SessionInfo>));

    let app = Router::new()
        .route("/", get(home))
        .merge(private)
        .nest("/auth", hiteles.routes().merge(hiteles.magic_link_routes()))
        .layer(middleware::from_fn_with_state(
            hiteles.clone(),
            session::<AppAuth>,
        ))
        .with_state(AppState { hiteles });

    let listener = tokio::net::TcpListener::bind(ADDRESS).await?;
    println!("Listening on http://{ADDRESS}");
    axum::serve(listener, app).await?;
    Ok(())
}

/// A sign-in form, or a sign-out form when already signed in.
async fn home(
    State(state): State<AppState>,
    current: Option<CurrentSession<SessionInfo>>,
    headers: HeaderMap,
) -> Response {
    let csrf = state.hiteles.csrf_token(&headers);
    let token = format!(
        r#"<input type="hidden" name="csrfToken" value="{}">"#,
        csrf.token
    );
    let page = match current.and_then(|CurrentSession(s)| s.user) {
        Some(user) => format!(
            r#"<p>Signed in as {}. <a href="/profile">Profile</a></p>
<form method="post" action="/auth/signout">{token}<button>Sign out</button></form>"#,
            escape(&user.email)
        ),
        None => format!(
            r#"<form method="post" action="/auth/signin/email">{token}
<input type="email" name="email" placeholder="you@example.com" required>
<button>Email me a link</button></form>"#
        ),
    };

    let mut response = Html(page).into_response();
    if let Some(cookie) = csrf.set_cookie {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

async fn profile(current: CurrentUser<AppAuth>) -> Html<String> {
    Html(format!(
        r#"<p>Id: {}</p><p>Email: {}</p><p><a href="/">Home</a></p>"#,
        escape(&current.user.id),
        escape(&current.user.email)
    ))
}

/// Email addresses are user input and may contain markup.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
