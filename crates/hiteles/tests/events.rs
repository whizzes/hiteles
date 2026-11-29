use hiteles::events::*;
use hiteles::model::User;

#[tokio::test]
async fn recorder_keeps_order() {
    let rec = RecordingEvents::new();
    let user = User::new("u1", "a@example.com");
    rec.on_user_created(&user).await;
    rec.on_sign_in(&SignInEvent {
        user: user.clone(),
        is_new_user: true,
    })
    .await;
    rec.on_sign_out(&SignOutEvent {
        user_id: Some("u1".into()),
    })
    .await;
    assert_eq!(
        rec.events(),
        ["user_created:u1", "sign_in:u1:new", "sign_out:u1"]
    );
}

#[tokio::test]
async fn no_events_does_nothing() {
    let user = User::new("u1", "a@example.com");
    NoEvents.on_user_updated(&user).await;
}
