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
fn comma_is_rejected_not_truncated() {
    bad("a@example.com,evil.com");
    bad("a@example.com,evil@x.com");
    bad("a@,evil.com");
    bad("a,b@example.com");
    bad("a@example.com,");
}

#[test]
fn display_names_and_address_lists_are_rejected() {
    bad("x <victim@example.com>");
    bad("<victim@example.com>");
    bad("victim@example.com>");
    bad("a@example.com;b@example.com");
    bad("a@example.com; b@example.com");
    bad("Name (comment) a@example.com");
    bad("a(comment)@example.com");
    bad("a@[127.0.0.1]");
    bad("group:a@example.com;");
    bad("a\\b@example.com");
}

#[test]
fn whitespace_inside_the_address_is_rejected() {
    bad("a b@example.com");
    bad("a@exa mple.com");
    bad("a@example.com b@example.com");
    bad("a\t@example.com");
    bad("a\u{00A0}@example.com");
    bad("a\u{2003}@example.com");
}

#[test]
fn look_alikes_of_forbidden_characters_are_rejected_after_nfkc() {
    bad("a@example.com\u{FF0C}evil.test"); // fullwidth comma
    bad("x \u{FF1C}victim@example.com\u{FF1E}"); // fullwidth < and >
    bad("a@example.com\u{FF1B}b@example.com"); // fullwidth semicolon
    bad("a\u{FF02}b@example.com"); // fullwidth quote
    bad("a@example.com\u{3000}b@example.com"); // ideographic space
}

#[test]
fn address_length_is_bounded() {
    let local = "a".repeat(64);
    let domain = format!("{}.com", "b".repeat(180));
    let fits = format!("{local}@{domain}");
    assert!(fits.len() <= 254);
    assert_eq!(ok(&fits), fits);
    bad(&format!("{local}@{}.com", "b".repeat(250)));
    bad(&format!("{}@example.com", "a".repeat(1_000_000)));
}

#[test]
fn ordinary_addresses_with_legal_punctuation_still_pass() {
    assert_eq!(
        ok("first.last+tag@sub.example.co.uk"),
        "first.last+tag@sub.example.co.uk"
    );
    assert_eq!(ok("o'brien@example.com"), "o'brien@example.com");
    assert_eq!(ok("a_b-c=d%e!f@example.com"), "a_b-c=d%e!f@example.com");
    assert_eq!(ok("MÜNCHEN@Bücher.example"), "münchen@bücher.example");
}

#[test]
fn normalization_is_idempotent() {
    for input in [" Alice@Example.COM ", "a\u{FF20}example.com", "x@y.z"] {
        let once = ok(input);
        assert_eq!(ok(&once), once);
    }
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
