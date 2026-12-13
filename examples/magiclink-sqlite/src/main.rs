//! A tiny CLI showing magic-link sign-in with hiteles and SQLite.
//!
//! ```text
//! cargo run -p magiclink-sqlite -- request alice@example.com
//! cargo run -p magiclink-sqlite -- verify  alice@example.com <token>
//! ```
//!
//! There is no mail server: the `MagicLinkSender` prints the link to the
//! terminal instead of emailing it. `verify` plays the part of the person
//! clicking the link: it hands the token back to hiteles, which consumes it,
//! creates the user on first use and opens a stored session.

mod sender;
mod store;

use std::error::Error;
use std::process::ExitCode;

use sender::{PrintSender, link_for};
use store::SqliteStore;

use hiteles::auth::Auth;
use hiteles::config::AuthConfig;
use hiteles::error::AuthError;
use hiteles::flow::magic_link::MagicLinkOutcome;
use hiteles::flow::session::SignInOutcome;

const USAGE: &str = "usage:
  magiclink-sqlite request <email>
  magiclink-sqlite verify  <email> <token>

environment:
  HITELES_EXAMPLE_DB      database file (default: magiclink.db)
  HITELES_EXAMPLE_SECRET  signing secret (default: an insecure demo value)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let db = std::env::var("HITELES_EXAMPLE_DB").unwrap_or_else(|_| "magiclink.db".into());
    let secret = std::env::var("HITELES_EXAMPLE_SECRET")
        .unwrap_or_else(|_| "insecure-demo-secret-change-me-0123456789".into());
    let config = AuthConfig::builder().secret(secret).build()?;
    let auth = Auth::new(config, SqliteStore::open(db)?)
        .database_sessions()
        .with_magic_link(PrintSender, link_for);

    futures::executor::block_on(async {
        match args {
            [cmd, email] if cmd == "request" => {
                match auth.request_magic_link(email).await? {
                    MagicLinkOutcome::Requested { expires, .. } => {
                        println!("expires: {expires}");
                        Ok(())
                    }
                    // Only hooks redirect; this example installs none.
                    MagicLinkOutcome::Redirect(to) => Err(format!("redirected to {to}").into()),
                }
            }
            [cmd, email, token] if cmd == "verify" => {
                match auth.verify_magic_link(token, Some(email), None).await {
                    Ok(SignInOutcome::SignedIn(signed_in)) => {
                        let new = if signed_in.is_new_user {
                            " (new user)"
                        } else {
                            ""
                        };
                        println!("signed in as {}{new}", signed_in.user.email);
                        println!("session token: {}", signed_in.session.client_token());
                        println!("expires:       {}", signed_in.session.expires());
                        Ok(())
                    }
                    Ok(SignInOutcome::Redirect(to)) => Err(format!("redirected to {to}").into()),
                    Err(AuthError::InvalidVerificationToken { expired: true }) => {
                        Err("that link has expired".into())
                    }
                    Err(AuthError::InvalidVerificationToken { expired: false }) => {
                        Err("that link is invalid or was already used".into())
                    }
                    Err(e) => Err(e.into()),
                }
            }
            _ => Err(USAGE.into()),
        }
    })
}
