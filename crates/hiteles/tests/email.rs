use hiteles::email::*;
use hiteles::error::AuthError;

fn ok(s: &str) -> String {
    normalize_email(s).unwrap()
}
fn bad(s: &str) {
    assert!(
        matches!(normalize_email(s), Err(AuthError::InvalidEmail)),
        "{s:?} should be rejected"
    );
}

#[test]
fn mixed_case_and_whitespace_are_normalized() {
    assert_eq!(ok(" Alice@Example.COM "), "alice@example.com");
}

#[test]
fn fullwidth_at_sign_is_rejected() {
    bad("a\u{FF20}b@example.com");
}

#[test]
fn fullwidth_at_alone_normalizes_to_a_valid_address() {
    // The only `@` is a look-alike; after NFKC it is a real one.
    assert_eq!(ok("a\u{FF20}example.com"), "a@example.com");
}

#[test]
fn quotes_are_rejected() {
    bad("\"attacker@evil.com\"@victim.com");
    bad("a\"b@example.com");
}

#[test]
fn needs_exactly_one_at_with_both_sides() {
    bad("");
    bad("   ");
    bad("plain");
    bad("@example.com");
    bad("a@");
    bad("a@b@c.com");
}

#[test]
fn comma_and_rest_of_domain_are_dropped() {
    assert_eq!(ok("a@example.com,evil.com"), "a@example.com");
    // A second `@` after the comma still counts: exactly one `@` is required.
    bad("a@example.com,evil@x.com");
    bad("a@,evil.com");
}

#[test]
fn control_characters_are_rejected() {
    bad("a@example.com\r\nBcc: x@y.com");
    bad("a\n@example.com");
    bad("a\0@example.com");
}

#[test]
fn closures_are_link_builders() {
    let b = |id: &str, t: &str| format!("https://x/cb?e={id}&t={t}");
    assert_eq!(
        LinkBuilder::build(&b, "a@b.c", "tok"),
        "https://x/cb?e=a@b.c&t=tok"
    );
}
