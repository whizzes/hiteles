//! A tiny CLI showing credentials sign-up and login with hiteles and SQLite.
//!
//! ```text
//! cargo run -p credentials-sqlite -- signup alice 'correct horse battery'
//! cargo run -p credentials-sqlite -- login  alice 'correct horse battery'
//! ```
//!
//! hiteles does not register users or hash passwords: `signup` is ordinary
//! application code that uses the `UserStore`. `login` is hiteles'
//! `sign_in_with_credentials`, with our verifier deciding if the password is
//! right and the SQLite `SessionStore` keeping the resulting session.

mod store;
mod verifier;

use std::error::Error;
use std::process::ExitCode;

use store::SqliteStore;
use verifier::{PasswordCheck, hash_password};

use hiteles::auth::Auth;
use hiteles::config::AuthConfig;
use hiteles::error::AuthError;
use hiteles::flow::session::SignInOutcome;
use hiteles::model::{Credentials, User};
use hiteles::store::UserStore;

const MIN_PASSWORD_LEN: usize = 8;

const USAGE: &str = "usage:
  credentials-sqlite signup <user> <password>
  credentials-sqlite login  <user> <password>

environment:
  HITELES_EXAMPLE_DB      database file (default: credentials.db)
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
    let [command, user, password] = args else {
        return Err(USAGE.into());
    };
    if !matches!(command.as_str(), "signup" | "login") {
        return Err(USAGE.into());
    }
    // Usernames are case-insensitive. They are stored in `User::email`.
    let username = user.trim().to_lowercase();
    if username.is_empty() {
        return Err("user must not be empty".into());
    }

    let db = std::env::var("HITELES_EXAMPLE_DB").unwrap_or_else(|_| "credentials.db".into());
    let store = SqliteStore::open(db)?;

    // The example has no async runtime; hiteles futures run on any executor.
    match command.as_str() {
        "signup" => futures::executor::block_on(signup(&store, &username, password)),
        "login" => futures::executor::block_on(login(&store, &username, password)),
        _ => Err(USAGE.into()),
    }
}

/// Registration is the application's job, not hiteles'.
async fn signup(store: &SqliteStore, username: &str, password: &str) -> Result<(), Box<dyn Error>> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!("password must be at least {MIN_PASSWORD_LEN} characters").into());
    }
    if store.get_user_by_email(username).await?.is_some() {
        return Err("that user already exists".into());
    }

    let hash = hash_password(password).map_err(|e| format!("could not hash password: {e}"))?;
    let user = store
        .create_user(User::new(uuid::Uuid::new_v4().to_string(), username))
        .await?;
    if let Err(e) = store.set_password(&user.id, &hash) {
        // Do not leave a user without a password behind.
        store.delete_user(&user.id).await?;
        return Err(e.into());
    }

    println!("created user {username}");
    Ok(())
}

/// Login is hiteles: verify, authorize, open a stored session.
async fn login(store: &SqliteStore, username: &str, password: &str) -> Result<(), Box<dyn Error>> {
    let secret = std::env::var("HITELES_EXAMPLE_SECRET")
        .unwrap_or_else(|_| "insecure-demo-secret-change-me-0123456789".into());
    let config = AuthConfig::builder().secret(secret).build()?;

    let auth = Auth::new(config, store.clone())
        .database_sessions()
        .with_verifier(PasswordCheck::new(store.clone()).map_err(|e| e.to_string())?);

    let credentials = Credentials::from([
        ("username".to_string(), username.to_string()),
        ("password".to_string(), password.to_string()),
    ]);

    match auth.sign_in_with_credentials(credentials).await {
        Ok(SignInOutcome::SignedIn(signed_in)) => {
            println!("logged in as {}", signed_in.user.email);
            println!("session token: {}", signed_in.session.client_token());
            println!("expires:       {}", signed_in.session.expires());
            Ok(())
        }
        // Only hooks redirect; this example installs none.
        Ok(SignInOutcome::Redirect(to)) => Err(format!("redirected to {to}").into()),
        // Same message for an unknown user and a wrong password, on purpose.
        Err(AuthError::InvalidCredentials) => Err("invalid user or password".into()),
        Err(e) => Err(e.into()),
    }
}
