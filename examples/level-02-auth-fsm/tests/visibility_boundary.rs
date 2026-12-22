//! اختبار تكامل خارجي يتحقق من حدود الرؤية والسمة المختومة `SessionState`.

use level_02_auth_fsm::{
    AuthError, Authenticated, Revoked, Role, Session, SessionState, TaskId, TaskIndex,
    Unauthenticated, UserId,
};

fn assert_sealed_state<S: SessionState>() {}

#[test]
fn only_legitimate_transitions_produce_authenticated_session() -> Result<(), AuthError> {
    assert_sealed_state::<Unauthenticated>();
    assert_sealed_state::<Authenticated>();
    assert_sealed_state::<Revoked>();

    assert_eq!(std::mem::size_of::<Unauthenticated>(), 0);
    assert_eq!(std::mem::size_of::<Authenticated>(), 0);
    assert_eq!(std::mem::size_of::<Revoked>(), 0);

    let uid = UserId::new(7)?;
    let tid = TaskId::new(100)?;
    let mut index = TaskIndex::new();

    // المسار الشرعي الوحيد من خارج الحزمة: Session::new -> authenticate -> create_task -> revoke
    let session = Session::new(uid, "secops", Role::Admin)?.authenticate("tok-prod", "tok-prod")?;
    session.create_task(&mut index, tid, "تدقيق حدود الرؤية", 10, &["security"])?;
    let task = session.read_task(&index, tid)?;
    assert_eq!(task.id(), tid);
    assert_eq!(task.owner(), uid);
    assert_eq!(task.title(), "تدقيق حدود الرؤية");
    assert_eq!(task.priority(), 10);
    assert!(task.tags().contains("security"));

    let revoked = session.revoke();
    assert_eq!(revoked.user_id(), uid);
    assert_eq!(revoked.audit_count(), 5);
    Ok(())
}
