//! اختبارات وحدة داخلية لمسار `AuthStore::verify` الخاص بالحزمة (`pub(crate)`).

use crate::{AuditEvent, AuthError, AuthStore, Role, UserId};
use rl_test_utils::assert_copy;

#[test]
fn branchless_verify_rejects_unknown_users_empty_tokens_and_dummy_spoofs_uniformly()
-> Result<(), AuthError> {
    assert_copy::<AuditEvent>();

    let existing = UserId::new(10)?;
    let unknown = UserId::new(999)?;
    let mut store = AuthStore::new();
    store.register(existing, "alice", Role::Admin, "real-secret-token")?;

    // 1) معرّف مستخدم غير موجود يعيد InvalidCredentials حتى عند تمرير بيانات الهوية الوهمية
    assert_eq!(
        store.verify(
            unknown,
            "dummy-user-placeholder",
            "dummy-token-verifier-placeholder"
        ),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(
        store.verify(unknown, "alice", "real-secret-token"),
        Err(AuthError::InvalidCredentials)
    );

    // 2) رمز فارغ أو مسافات فقط يُرفض بنفس الخطأ دون تسريب
    assert_eq!(
        store.verify(existing, "alice", ""),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(
        store.verify(existing, "alice", "   "),
        Err(AuthError::InvalidCredentials)
    );

    // 3) اسم مستخدم خاطئ أو رمز خاطئ يعيدان نفس الخطأ تمامًا
    assert_eq!(
        store.verify(existing, "bob", "real-secret-token"),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(
        store.verify(existing, "alice", "wrong-secret-token"),
        Err(AuthError::InvalidCredentials)
    );

    // 4) البيانات الصحيحة تعيد الصلاحية المرجعية من السجلّ
    assert_eq!(
        store.verify(existing, "alice", "real-secret-token"),
        Ok(Role::Admin)
    );
    Ok(())
}

#[test]
fn auth_store_enforces_max_identities_fail_closed_without_mutating_state() -> Result<(), AuthError>
{
    let u1 = UserId::new(1)?;
    let u2 = UserId::new(2)?;
    let u3 = UserId::new(3)?;
    let mut store = AuthStore::with_capacity(2);
    assert_eq!(store.max_identities(), 2);
    assert!(store.is_empty());

    store.register(u1, "alice", Role::Admin, "tok-1")?;
    store.register(u2, "bob", Role::Editor, "tok-2")?;
    assert_eq!(store.len(), 2);

    // التكرار ما يزال يعيد DuplicateUser حتى عند امتلاء السجل
    assert_eq!(
        store.register(u1, "alice-dup", Role::Viewer, "tok-dup"),
        Err(AuthError::DuplicateUser(u1))
    );
    // مستخدم ثالث يتجاوز السقف يُرفض بفشل مغلق دون مساس بالهويات القائمة
    assert_eq!(
        store.register(u3, "charlie", Role::Viewer, "tok-3"),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(store.len(), 2);
    assert_eq!(store.verify(u1, "alice", "tok-1"), Ok(Role::Admin));
    assert_eq!(store.verify(u2, "bob", "tok-2"), Ok(Role::Editor));
    assert_eq!(
        store.verify(u3, "charlie", "tok-3"),
        Err(AuthError::InvalidCredentials)
    );
    Ok(())
}
