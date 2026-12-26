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
