use hiteles::config::AuthConfig;
use hiteles::error::AuthError;
use time::Duration;

#[test]
fn defaults_applied() {
    let cfg = AuthConfig::builder().secret("s").build().unwrap();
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
            .secret("s")
            .session_max_age(Duration::ZERO)
            .build()
            .is_err()
    );
}

#[test]
fn debug_does_not_leak_secrets() {
    let cfg = AuthConfig::builder().secret("hunter2").build().unwrap();
    assert!(!format!("{cfg:?}").contains("hunter2"));
}

#[test]
fn signatures_are_bound_to_purpose_value_and_accept_rotated_secrets() {
    let old = AuthConfig::builder().secret("old").build().unwrap();
    let signature = old.sign("csrf", "value");

    let rotated = AuthConfig::builder()
        .secret("new")
        .secret("old")
        .build()
        .unwrap();
    assert!(rotated.verify_signature("csrf", "value", &signature));
    assert!(!rotated.verify_signature("other", "value", &signature));
    assert!(!rotated.verify_signature("csrf", "valuf", &signature));
    assert!(!rotated.verify_signature("csrf", "value", ""));
}
