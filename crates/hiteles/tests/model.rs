use hiteles::model::*;

#[test]
fn new_user_has_no_email_verified() {
    let user = User::new("u1", "a@example.com");
    assert_eq!(user.email_verified, None);
    assert_eq!(user.name, None);
}

#[test]
fn accounts_with_same_provider_identity_are_equal() {
    let a = Account {
        user_id: "u1".into(),
        provider: "github".into(),
        provider_account_id: "42".into(),
        kind: AccountKind::Oauth,
    };
    assert_eq!(a, a.clone());
}

#[test]
fn update_changes_nothing_by_default() {
    let u = UserUpdate::new("u1");
    assert!(u.email.is_none() && u.email_verified.is_none() && u.name.is_none());
}
