use hiteles::model::VerificationToken;
use hiteles::store::*;
use hiteles::testing::{MemoryStore, conformance};

#[tokio::test]
async fn memory_store_passes_conformance() {
    conformance::run_all(
        || async { MemoryStore::new() },
        || uuid::Uuid::new_v4().to_string(),
    )
    .await;
}

#[tokio::test]
async fn injected_failure_surfaces_as_error() {
    let store = MemoryStore::new();
    store.set_failing(true);
    assert!(store.get_user("u").await.is_err());
    store.set_failing(false);
    assert!(store.get_user("u").await.is_ok());
}

#[tokio::test]
async fn concurrent_consume_yields_exactly_one_winner() {
    let store = MemoryStore::new();
    store
        .create_verification_token(VerificationToken {
            identifier: "a@example.com".into(),
            token: "h".into(),
            expires: time::macros::datetime!(2030-01-01 00:00 UTC),
        })
        .await
        .unwrap();
    let (a, b) = futures::join!(
        store.consume_verification_token(None, "h"),
        store.consume_verification_token(None, "h")
    );
    assert_eq!([a.unwrap(), b.unwrap()].iter().flatten().count(), 1);
}
