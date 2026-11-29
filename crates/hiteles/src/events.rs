//! Observers for things that happened. Events never change the outcome of a flow.

use std::future::Future;

use crate::hooks::SessionInfo;
use crate::model::User;

/// A user signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInEvent {
    /// Who signed in.
    pub user: User,
    /// Whether this sign-in created the user.
    pub is_new_user: bool,
}

/// A session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOutEvent {
    /// Owner of the ended session, when it could be determined.
    pub user_id: Option<String>,
}

/// Observer of authentication events. Every method defaults to doing nothing.
pub trait AuthEvents: Send + Sync {
    /// A sign-in completed.
    fn on_sign_in(&self, event: &SignInEvent) -> impl Future<Output = ()> + Send {
        let _ = event;
        async {}
    }

    /// A sign-out completed.
    fn on_sign_out(&self, event: &SignOutEvent) -> impl Future<Output = ()> + Send {
        let _ = event;
        async {}
    }

    /// A user was created.
    fn on_user_created(&self, user: &User) -> impl Future<Output = ()> + Send {
        let _ = user;
        async {}
    }

    /// A user was updated.
    fn on_user_updated(&self, user: &User) -> impl Future<Output = ()> + Send {
        let _ = user;
        async {}
    }

    /// A session was looked up successfully.
    fn on_session(&self, session: &SessionInfo) -> impl Future<Output = ()> + Send {
        let _ = session;
        async {}
    }
}

/// Ignores every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEvents;

impl AuthEvents for NoEvents {}

/// Records event names in order. For tests.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone, Default)]
pub struct RecordingEvents(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

#[cfg(any(test, feature = "testing"))]
impl RecordingEvents {
    /// An empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything recorded so far, e.g. `["user_created:u1", "sign_in:u1"]`.
    pub fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    fn push(&self, s: String) {
        self.0.lock().unwrap().push(s);
    }
}

#[cfg(any(test, feature = "testing"))]
impl AuthEvents for RecordingEvents {
    async fn on_sign_in(&self, e: &SignInEvent) {
        self.push(format!(
            "sign_in:{}:{}",
            e.user.id,
            if e.is_new_user { "new" } else { "existing" }
        ));
    }
    async fn on_sign_out(&self, e: &SignOutEvent) {
        self.push(format!("sign_out:{}", e.user_id.as_deref().unwrap_or("-")));
    }
    async fn on_user_created(&self, u: &User) {
        self.push(format!("user_created:{}", u.id));
    }
    async fn on_user_updated(&self, u: &User) {
        self.push(format!("user_updated:{}", u.id));
    }
    async fn on_session(&self, s: &SessionInfo) {
        self.push(format!("session:{}", s.user_id));
    }
}
