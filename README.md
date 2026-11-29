# hiteles

[![Crates.io](https://img.shields.io/crates/v/hiteles.svg)](https://crates.io/crates/hiteles)
[![Docs.rs](https://img.shields.io/docsrs/hiteles)](https://docs.rs/hiteles)

Framework-agnostic authentication core for Rust. Storage, delivery and policy
are traits you implement; sign-in flows are plain async functions. The core
knows nothing about HTTP.

> **Status:** early development. The crate is marked `publish = false` and is
> not on crates.io yet, so the badges above will not resolve until the first
> release.

## Features

- **Magic links**: single-use email links. Only a keyed hash of the token is stored.
- **Credentials**: you decide if credentials are valid via `CredentialsVerifier`; hiteles opens the session.
- **Sessions**: database-backed (opaque token) or JWT.
- **Hooks and events**: allow, deny or redirect a sign-in; observe user and sign-in events.
- **Bring your own everything**: user, session and token stores, link sender, clock, email normalizer.

## Getting Started

Until it is published, depend on it by path or git:

```toml
[dependencies]
hiteles = { path = "crates/hiteles" }
```

A magic-link round trip, using the in-memory test store:

```rust
use hiteles::auth::Auth;
use hiteles::config::AuthConfig;
use hiteles::flow::session::SignInOutcome;
use hiteles::testing::{MemoryStore, RecordingSender};

let sender = RecordingSender::new();
let config = AuthConfig::builder()
    .secret("change-me-to-a-long-random-value")
    .build()
    .unwrap();
let auth = Auth::new(config, MemoryStore::new()).with_magic_link(
    sender.clone(),
    |email: &str, token: &str| format!("https://example.com/verify?email={email}&token={token}"),
);

// 1. The person asks for a link; your sender delivers `request.url`.
auth.request_magic_link("alice@example.com").await?;
let request = sender.last();

// 2. They click it; your HTTP layer passes the token and email back.
let SignInOutcome::SignedIn(signed_in) = auth
    .verify_magic_link(&request.token, Some(&request.identifier), None)
    .await?
else {
    panic!("expected sign-in");
};
// Give `signed_in.session.client_token()` to the client.
```

Verification tokens are hashed with HMAC-SHA256 (feature `hmac-sha256`, on by default) or HMAC-SHA512 (feature `hmac-sha512`, which takes precedence). If you set `default-features = false`, enable one of them. Changing the algorithm invalidates links already issued.

`testing` is a feature of the crate. Enable it to use `MemoryStore` and `RecordingSender`.

## Axum

[`crates/hiteles-axum`](crates/hiteles-axum) adds session and CSRF cookies, middleware, sign-in routes and extractors for the signed-in user. See its crate docs for a complete setup.

## Examples

Runnable apps: two CLIs backed by SQLite and an in-memory web server. Each one shows the traits you implement.

| Example | Shows | Run |
| --- | --- | --- |
| [`credentials-sqlite`](examples/credentials-sqlite) | Sign-up and login with Argon2 passwords | `cargo run -p credentials-sqlite -- signup alice 'correct horse battery'` |
| [`magiclink-sqlite`](examples/magiclink-sqlite) | Magic link printed to the terminal | `cargo run -p magiclink-sqlite -- request alice@example.com` |
| [`magiclink-axum`](examples/magiclink-axum) | Web server with `hiteles-axum`: magic link, session, protected route | `cargo run -p magiclink-axum` |

## Project Structure

```text
crates/hiteles-axum/  Axum integration
crates/hiteles/       the auth core
  src/auth.rs         Auth: entry point, builder-style configuration
  src/config.rs       AuthConfig: secrets, lifetimes, clock, normalizers
  src/store.rs        UserStore, SessionStore, VerificationTokenStore, AccountStore
  src/email.rs        MagicLinkSender, LinkBuilder, email normalization
  src/flow/           magic_link, credentials, session flows
  src/hooks.rs        sign-in and token hooks
  src/events.rs       user and sign-in events
  src/model.rs        User, Session, VerificationToken, ...
  src/testing.rs      MemoryStore, RecordingSender (feature `testing`)
  tests/              integration tests
examples/             runnable example apps
```

## Development

Requires [`just`](https://github.com/casey/just), [`cargo-nextest`](https://nexte.st) and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny).

```sh
just test   # cargo nextest run --workspace --all-features
just fmt    # cargo fmt + clippy
just deny   # advisories, licenses, bans, sources
```

## License

No license is declared yet.
