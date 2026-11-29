use hiteles::clock::{Clock, FixedClock, SystemClock};
use time::Duration;

#[test]
fn fixed_clock_moves_only_when_advanced() {
    let clock = FixedClock::epoch();
    let start = clock.now();
    assert_eq!(clock.now(), start);
    let shared = clock.clone();
    shared.advance(Duration::hours(3));
    assert_eq!(clock.now(), start + Duration::hours(3));
}

#[test]
fn system_clock_is_recent() {
    let now = SystemClock.now();
    assert!(now.year() >= 2026);
}
