//! The piece hiteles delegates to you: delivering the link.
//!
//! A real app emails it. This example prints it to the terminal.

use std::convert::Infallible;

use hiteles::email::{MagicLinkSender, VerificationRequest};

/// Where the link points. A real app serves a route here that calls
/// `verify_magic_link`; this example has no server, so the link is only shown.
const VERIFY_URL: &str = "http://localhost:3000/auth/verify";

/// Prints the sign-in link instead of sending it.
pub struct PrintSender;

impl MagicLinkSender for PrintSender {
    type Error = Infallible;

    async fn send(&self, request: VerificationRequest) -> Result<(), Infallible> {
        println!("magic link for {}:", request.identifier);
        println!("\n  {}\n", request.url);
        println!("to finish signing in, run:");
        println!(
            "  cargo run -p magiclink-sqlite -- verify {} {}",
            request.identifier, request.token
        );
        Ok(())
    }
}

/// Builds the link. Both values are URL-encoded.
pub fn link_for(email: &str, token: &str) -> String {
    format!(
        "{VERIFY_URL}?email={}&token={}",
        percent_encode(email),
        percent_encode(token)
    )
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
