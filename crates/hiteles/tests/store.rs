use hiteles::model::*;
use hiteles::store::*;
use std::convert::Infallible;
use time::OffsetDateTime;

/// A do-nothing store proving the traits can be implemented with plain `async fn`.
struct Trivial;

impl UserStore for Trivial {
    type Error = Infallible;
    async fn create_user(&self, user: User) -> Result<User, Infallible> {
        Ok(user)
    }
    async fn get_user(&self, _: &str) -> Result<Option<User>, Infallible> {
        Ok(None)
    }
    async fn get_user_by_email(&self, _: &str) -> Result<Option<User>, Infallible> {
        Ok(None)
    }
    async fn update_user(&self, u: UserUpdate) -> Result<User, Infallible> {
        Ok(User::new(u.id, "x@example.com"))
    }
    async fn delete_user(&self, _: &str) -> Result<(), Infallible> {
        Ok(())
    }
}
impl SessionStore for Trivial {
    type Error = Infallible;
    async fn create_session(&self, s: Session) -> Result<Session, Infallible> {
        Ok(s)
    }
    async fn get_session_and_user(&self, _: &str) -> Result<Option<(Session, User)>, Infallible> {
        Ok(None)
    }
    async fn update_session_expiry(
        &self,
        _: &str,
        _: OffsetDateTime,
    ) -> Result<Option<Session>, Infallible> {
        Ok(None)
    }
    async fn delete_session(&self, _: &str) -> Result<Option<Session>, Infallible> {
        Ok(None)
    }
    async fn delete_sessions_for_user(&self, _: &str) -> Result<u64, Infallible> {
        Ok(0)
    }
}
impl VerificationTokenStore for Trivial {
    type Error = Infallible;
    async fn latest_verification_token(
        &self,
        _: &str,
    ) -> Result<Option<VerificationToken>, Infallible> {
        Ok(None)
    }
    async fn delete_verification_tokens(&self, _: &str) -> Result<u64, Infallible> {
        Ok(0)
    }
    async fn create_verification_token(&self, _: VerificationToken) -> Result<(), Infallible> {
        Ok(())
    }
    async fn consume_verification_token(
        &self,
        _: Option<&str>,
        _: &str,
    ) -> Result<Option<VerificationToken>, Infallible> {
        Ok(None)
    }
}
impl AccountStore for Trivial {
    type Error = Infallible;
    async fn link_account(&self, _: Account) -> Result<(), Infallible> {
        Ok(())
    }
    async fn unlink_account(&self, _: &str, _: &str) -> Result<Option<Account>, Infallible> {
        Ok(None)
    }
    async fn get_user_by_account(&self, _: &str, _: &str) -> Result<Option<User>, Infallible> {
        Ok(None)
    }
}

fn assert_send<T: Send>(_: T) {}

#[tokio::test]
async fn traits_implementable_and_futures_are_send() {
    let s = Trivial;
    assert_send(s.get_user("u"));
    assert_send(s.get_session_and_user("t"));
    assert!(s.get_user("u").await.unwrap().is_none());
}
