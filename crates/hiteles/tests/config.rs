use hiteles::config::{AuthConfig, MIN_SECRET_LEN};
use hiteles::error::AuthError;
use time::Duration;

const GOOD: &str = "0123456789abcdef0123456789abcdef";
const OLD: &str = "old-secret-old-secret-old-secret-";
const NEW: &str = "new-secret-new-secret-new-secret-";

#[test]
fn defaults_applied() {
    let cfg = AuthConfig::builder().secret(GOOD).build().unwrap();
    assert_eq!(cfg.session_max_age, Duration::days(30));
    assert_eq!(cfg.session_update_age, Duration::hours(24));
    assert_eq!(cfg.link_max_age, Duration::hours(24));
}

#[test]
fn missing_secret_is_a_configuration_error() {
    let err = AuthConfig::builder().build().unwrap_err();
    assert!(matches!(err, AuthError::Configuration(_)));
}

#[test]
fn empty_secret_and_non_positive_durations_are_rejected() {
    assert!(AuthConfig::builder().secret("").build().is_err());
    assert!(
        AuthConfig::builder()
            .secret(GOOD)
            .session_max_age(Duration::ZERO)
            .build()
            .is_err()
    );
}

#[test]
fn debug_does_not_leak_secrets() {
    let cfg = AuthConfig::builder()
        .secret("hunter2-hunter2-hunter2-hunter2-hunter2")
        .build()
        .unwrap();
    assert!(!format!("{cfg:?}").contains("hunter2"));
}

#[test]
fn signatures_are_bound_to_purpose_value_and_accept_rotated_secrets() {
    let old = AuthConfig::builder().secret(OLD).build().unwrap();
    let signature = old.sign("csrf", "value");

    let rotated = AuthConfig::builder()
        .secret(NEW)
        .secret(OLD)
        .build()
        .unwrap();
    assert!(rotated.verify_signature("csrf", "value", &signature));
    assert!(!rotated.verify_signature("other", "value", &signature));
    assert!(!rotated.verify_signature("csrf", "valuf", &signature));
    assert!(!rotated.verify_signature("csrf", "value", ""));
}

#[test]
fn secrets_shorter_than_the_minimum_are_rejected() {
    assert_eq!(MIN_SECRET_LEN, 32);
    for short in ["a", "s1", "test-secret", &"x".repeat(MIN_SECRET_LEN - 1)] {
        let err = AuthConfig::builder().secret(short).build().unwrap_err();
        assert!(matches!(err, AuthError::Configuration(_)), "{short:?}");
    }
}

#[test]
fn a_secret_of_exactly_the_minimum_length_is_accepted() {
    assert!(
        AuthConfig::builder()
            .secret("x".repeat(MIN_SECRET_LEN))
            .build()
            .is_ok()
    );
    // Length is counted in bytes, not characters: 16 two-byte characters.
    assert!(AuthConfig::builder().secret("é".repeat(16)).build().is_ok());
    assert!(
        AuthConfig::builder()
            .secret("é".repeat(15))
            .build()
            .is_err()
    );
}

#[test]
fn every_secret_is_checked_not_only_the_first() {
    assert!(
        AuthConfig::builder()
            .secret(GOOD)
            .secret("short")
            .build()
            .is_err()
    );
    assert!(
        AuthConfig::builder()
            .secret("short")
            .secret(GOOD)
            .build()
            .is_err()
    );
    assert!(
        AuthConfig::builder()
            .secret(GOOD)
            .secret(OLD)
            .build()
            .is_ok()
    );
}

#[test]
fn raw_bytes_work_as_secrets() {
    assert!(
        AuthConfig::builder()
            .secret(vec![0u8; MIN_SECRET_LEN])
            .build()
            .is_ok()
    );
    assert!(
        AuthConfig::builder()
            .secret(vec![0u8; MIN_SECRET_LEN - 1])
            .build()
            .is_err()
    );
}

#[test]
fn normalize_email_uses_the_configured_normalizer() {
    let default = AuthConfig::builder().secret(GOOD).build().unwrap();
    assert_eq!(default.normalize_email(" A@B.test ").unwrap(), "a@b.test");
    assert!(matches!(
        default.normalize_email("a@b.test,c@d.test"),
        Err(AuthError::InvalidEmail)
    ));

    let custom = AuthConfig::builder()
        .secret(GOOD)
        .email_normalizer(|e| Ok(format!("custom:{e}")))
        .build()
        .unwrap();
    assert_eq!(custom.normalize_email("x").unwrap(), "custom:x");
}
