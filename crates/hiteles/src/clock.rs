//! Time source, injectable so expiry logic is testable.

use time::OffsetDateTime;

/// Supplies the current time.
pub trait Clock: Send + Sync {
    /// The current instant in UTC.
    fn now(&self) -> OffsetDateTime;
}

/// The real clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// A clock that only moves when told to. For tests.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone)]
pub struct FixedClock(std::sync::Arc<std::sync::Mutex<OffsetDateTime>>);

#[cfg(any(test, feature = "testing"))]
impl FixedClock {
    /// A clock stopped at `at`.
    pub fn new(at: OffsetDateTime) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(at)))
    }

    /// A clock stopped at a fixed, arbitrary instant (2030-01-01T00:00:00Z).
    pub fn epoch() -> Self {
        Self::new(time::macros::datetime!(2030-01-01 00:00 UTC))
    }

    /// Moves every clone of this clock forward.
    pub fn advance(&self, by: time::Duration) {
        *self.0.lock().unwrap() += by;
    }
}

#[cfg(any(test, feature = "testing"))]
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}
