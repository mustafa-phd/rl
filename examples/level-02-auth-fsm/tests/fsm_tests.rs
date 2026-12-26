//! اختبارات تكامل لآلة حالة الجلسة (`Session`)، تطبيع النصوص، سجلّ التدقيق (`AuditLog`)،
//! وفهرس المهام (`TaskIndex`).

use level_02_auth_fsm::{
    AuditEvent, AuditLog, AuditSink, AuthError, AuthStore, Role, Session, Task, TaskId, TaskIndex,
    TaskRepository, TaskStatus, UserId, normalize_label,
};
use secret_primitives::constant_time_eq;
use std::borrow::Cow;
use std::sync::Arc;

#[test]
fn normalize_label_borrows_when_clean_and_allocates_only_when_needed() {
    let clean = normalize_label("security-audit");
    assert!(matches!(clean, Cow::Borrowed("security-audit")));

    let dirty = normalize_label("  Auth_FSM ");
    assert!(matches!(dirty, Cow::Owned(ref value) if value == "auth_fsm"));
}

#[test]
fn normalize_label_handles_unicode_titlecase_without_stale_borrow() {
    // الحرف `ǅ` (U+01C5) هو حرف Titlecase: الدالة `is_uppercase()` تعيد `false` له،
    // لكن `to_lowercase()` تحوّله إلى `ǆ` (U+01C6)، لذا يجب تخصيصه وتطبيعه لا استعارته كما هو.
    let single = normalize_label("ǅ");
    assert!(matches!(single, Cow::Owned(ref value) if value == "ǆ"));

    let prefixed = normalize_label("ǅabc");
    assert!(matches!(prefixed, Cow::Owned(ref value) if value == "ǆabc"));

    let already_lower = normalize_label("ǆabc");
    assert!(matches!(already_lower, Cow::Borrowed("ǆabc")));
}

#[test]
fn constant_time_eq_compares_all_bytes_accurately() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"tok-secret-123", b"tok-secret-123"));
    assert!(!constant_time_eq(b"tok-secret-123", b"Tok-secret-123"));
    assert!(!constant_time_eq(b"tok-secret-123", b"tok-secret-124"));
    assert!(!constant_time_eq(b"short", b"longer"));
}

#[test]
fn full_session_lifecycle_and_decoupled_audit_log() -> Result<(), AuthError> {
    let alice = UserId::new(1)?;
    let t1 = TaskId::new(10)?;
    let t2 = TaskId::new(20)?;
    let mut index = TaskIndex::new();
    let mut store = AuthStore::new();
    store.register(alice, "alice", Role::Editor, "s3cr3t-token")?;
    let audit = AuditLog::new();

    let session =
        Session::new(alice, " Alice ", &audit)?.authenticate("s3cr3t-token", &store, &audit)?;
    assert_eq!(session.user_id(), alice);
    assert_eq!(session.username(), "alice");
    assert_eq!(session.role(), Role::Editor);

    session.create_task(
        &mut index,
        t1,
        "تطبيق Typestate",
        9,
        &["Rust", "security", "rust"],
        &audit,
    )?;
    session.create_task(
        &mut index,
        t2,
        "فهرسة BTreeMap",
        5,
        &["collections"],
        &audit,
    )?;
    session.update_task_status(&mut index, t1, TaskStatus::InProgress, &audit)?;

    let fetched = session.read_task(&index, t1, &audit)?;
    assert_eq!(fetched.id(), t1);
    assert_eq!(fetched.owner(), alice);
    assert_eq!(fetched.title(), "تطبيق Typestate");
    assert_eq!(fetched.priority(), 9);
    assert_eq!(fetched.status(), TaskStatus::InProgress);
    assert_eq!(
        fetched.tags().iter().map(Arc::as_ref).collect::<Vec<_>>(),
        vec!["rust", "security"]
    );

    let revoked = session.revoke(&audit);
    assert_eq!(revoked.user_id(), alice);
    assert_eq!(audit.len(), 7);
    assert_eq!(
        audit.entries(),
        vec![
            "session:created:1",
            "session:authenticated:1",
            "task:created:10",
            "task:created:20",
            "task:status:10:InProgress",
            "task:read:10",
            "session:revoked:1",
        ]
    );
    Ok(())
}

#[test]
fn failed_authentication_records_durable_audit_entry_even_when_session_drops()
-> Result<(), AuthError> {
    let uid = UserId::new(9)?;
    let mut store = AuthStore::new();
    store.register(uid, "bob", Role::Viewer, "real-token")?;
    let audit = AuditLog::new();

    let unauth = Session::new(uid, "bob", &audit)?;
    let err = unauth
        .authenticate("wrong-token", &store, &audit)
        .unwrap_err();
    assert_eq!(err, AuthError::InvalidCredentials);
    assert_eq!(
        audit.entries(),
        vec!["session:created:9", "session:auth_failed:9"]
    );
    Ok(())
}

#[test]
fn collections_entry_api_range_queries_and_iterators() -> Result<(), AuthError> {
    let alice = UserId::new(1)?;
    let bob = UserId::new(2)?;
    let mut index = TaskIndex::new();
    let mut store = AuthStore::new();
    store.register(alice, "alice", Role::Admin, "tok-a")?;
    store.register(bob, "bob", Role::Editor, "tok-b")?;
    let audit = AuditLog::new();

    let s_alice = Session::new(alice, "alice", &audit)?.authenticate("tok-a", &store, &audit)?;
    let s_bob = Session::new(bob, "bob", &audit)?.authenticate("tok-b", &store, &audit)?;

    s_alice.create_task(
        &mut index,
        TaskId::new(30)?,
        "مراجعة الصلاحيات",
        8,
        &["auth", "sec"],
        &audit,
    )?;
    s_alice.create_task(
        &mut index,
        TaskId::new(10)?,
        "تهيئة الفهرس",
        3,
        &["core"],
        &audit,
    )?;
    s_bob.create_task(
        &mut index,
        TaskId::new(20)?,
        "كتابة الاختبارات",
        9,
        &["tests", "auth"],
        &audit,
    )?;

    assert_eq!(index.count(), 3);
    assert_eq!(index.user_task_count(alice), 2);
    assert_eq!(index.user_task_count(bob), 1);
    assert_eq!(index.user_task_count(UserId::new(99)?), 0);

    let ranged_ids: Vec<u64> = index
        .range_tasks(TaskId::new(10)?..=TaskId::new(25)?)
        .map(|task| task.id().get())
        .collect();
    assert_eq!(ranged_ids, vec![10, 20]);

    let alice_ids: Vec<u64> = index.tasks_for_user(alice).map(|t| t.id().get()).collect();
    assert_eq!(alice_ids, vec![10, 30]);

    assert_eq!(index.count_matching(|task| task.priority() >= 8), 2);
    assert_eq!(
        index.all_tags().collect::<Vec<_>>(),
        vec!["auth", "core", "sec", "tests"]
    );
    Ok(())
}

#[test]
fn error_paths_and_role_enforcement() -> Result<(), AuthError> {
    assert_eq!(UserId::new(0), Err(AuthError::InvalidId("user_id")));
    assert_eq!(TaskId::new(0), Err(AuthError::InvalidId("task_id")));

    let uid = UserId::new(5)?;
    let audit = AuditLog::new();
    assert_eq!(
        Session::new(uid, "   ", &audit).unwrap_err(),
        AuthError::EmptyInput("username")
    );

    let mut store = AuthStore::new();
    store.register(uid, "viewer", Role::Viewer, "ok")?;
    assert_eq!(
        store.register(uid, "dup", Role::Admin, "x"),
        Err(AuthError::DuplicateUser(uid))
    );
    assert!(format!("{store:?}").contains("[REDACTED]"));

    let unauth = Session::new(uid, "viewer", &audit)?;
    assert_eq!(
        unauth.authenticate("wrong", &store, &audit).unwrap_err(),
        AuthError::InvalidCredentials
    );

    let viewer = Session::new(uid, "viewer", &audit)?.authenticate("ok", &store, &audit)?;
    let mut index = TaskIndex::new();
    assert_eq!(
        viewer.create_task(&mut index, TaskId::new(1)?, "ممنوع", 1, &[], &audit),
        Err(AuthError::InsufficientRole {
            required: Role::Editor,
            actual: Role::Viewer,
        })
    );
    assert!(
        audit
            .entries()
            .contains(&String::from("task:denied_create:1"))
    );
    let denied_event = AuditEvent::TaskCreateDenied {
        task_id: TaskId::new(1)?,
    };
    assert!(audit.with_events(|events| events.contains(&denied_event)));
    assert!(audit.borrow_events().contains(&denied_event));
    Ok(())
}

#[test]
fn audit_log_borrows_event_slice_without_cloning() -> Result<(), AuthError> {
    let uid = UserId::new(3)?;
    let tid = TaskId::new(11)?;
    let audit = AuditLog::with_capacity(4);
    audit.record(AuditEvent::SessionCreated { user_id: uid });
    audit.record(AuditEvent::TaskRead { task_id: tid });

    let expected = [
        AuditEvent::SessionCreated { user_id: uid },
        AuditEvent::TaskRead { task_id: tid },
    ];

    let borrowed_ptr = {
        let borrowed = audit.borrow_events();
        assert_eq!(&*borrowed, &expected);
        borrowed.as_ptr()
    };

    let visitor_ptr = audit.with_events(|events| {
        assert_eq!(events, &expected);
        events.as_ptr()
    });

    // كلا الأسلوبين يعيران الشريحة الداخلية نفسها مباشرة دون نسخ Vec.
    assert_eq!(borrowed_ptr, visitor_ptr);
    Ok(())
}

#[test]
fn task_index_interns_and_shares_arc_str_tags_across_tasks() -> Result<(), AuthError> {
    let alice = UserId::new(1)?;
    let bob = UserId::new(2)?;
    let t1 = TaskId::new(100)?;
    let t2 = TaskId::new(200)?;

    let mut index = TaskIndex::new();
    index.insert(Task::new(t1, alice, "مهمة أولى", 5, &["Security", "rust"])?)?;
    index.insert(Task::new(t2, bob, "مهمة ثانية", 3, &["RUST", "ops"])?)?;

    let task1 = index.get(t1)?;
    let task2 = index.get(t2)?;

    let idx_rust = index.interned_tag("rust").expect("rust tag must exist");
    let idx_security = index
        .interned_tag("security")
        .expect("security tag must exist");
    let idx_ops = index.interned_tag("ops").expect("ops tag must exist");

    let t1_rust = task1.tags().get("rust").expect("task1 rust tag");
    let t1_security = task1.tags().get("security").expect("task1 security tag");
    let t2_rust = task2.tags().get("rust").expect("task2 rust tag");
    let t2_ops = task2.tags().get("ops").expect("task2 ops tag");

    // Task.tags و TaskIndex.tags والمهام المتعددة تشترك في نفس مؤشر Arc<str> على الكومة.
    assert!(Arc::ptr_eq(idx_rust, t1_rust));
    assert!(Arc::ptr_eq(idx_rust, t2_rust));
    assert!(Arc::ptr_eq(t1_rust, t2_rust));
    assert!(Arc::ptr_eq(idx_security, t1_security));
    assert!(Arc::ptr_eq(idx_ops, t2_ops));
    assert_eq!(Arc::strong_count(idx_rust), 3);
    assert_eq!(Arc::strong_count(idx_security), 2);
    assert_eq!(Arc::strong_count(idx_ops), 2);
    Ok(())
}
