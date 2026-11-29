use hiteles::error::AuthError;
use std::error::Error;
use std::fmt;

#[derive(Debug)]
struct Cause;
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("boom")
    }
}
impl Error for Cause {}

#[test]
fn wrapped_errors_preserve_source() {
    for err in [
        AuthError::store(Cause),
        AuthError::sender(Cause),
        AuthError::verifier(Cause),
    ] {
        let source = err.source().expect("source preserved");
        assert_eq!(source.to_string(), "boom");
        assert!(source.is::<Cause>());
    }
}
