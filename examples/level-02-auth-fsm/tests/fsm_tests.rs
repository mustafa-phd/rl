//! اختبارات تكامل لآلة حالة الجلسة (`Session`)، تطبيع النصوص، سجلّ التدقيق (`AuditLog`)،
//! وفهرس المهام (`TaskIndex`).

#![cfg(test)]
use level_02_auth_fsm::incident::{IncidentError, IncidentId, IncidentRecord, IncidentStore};
use level_02_auth_fsm::{
    AuditEvent, AuditLog, AuditSink, AuthError, AuthStore, DEFAULT_MAX_AUDIT_EVENTS,
    DEFAULT_MAX_INDEX_TAGS, DEFAULT_MAX_TAGS_PER_TASK, DEFAULT_MAX_TASKS, Role, Session, Task,
    TaskId, TaskIndex, TaskRepository, TaskStatus, UserId, normalize_label,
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

    let revoked = session.revoke(&audit)?;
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
    audit.record(AuditEvent::SessionCreated { user_id: uid })?;
    audit.record(AuditEvent::TaskRead { task_id: tid })?;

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

#[test]
fn task_new_enforces_default_max_tags_per_task_fail_closed() -> Result<(), AuthError> {
    let owner = UserId::new(1)?;
    let tid = TaskId::new(1)?;

    // 32 unique tags + duplicates + blank entries must succeed.
    let owned: Vec<String> = (0..DEFAULT_MAX_TAGS_PER_TASK)
        .map(|i| format!("tag-{i:02}"))
        .collect();
    let mut raw_ok: Vec<&str> = owned.iter().map(String::as_str).collect();
    raw_ok.push("TAG-00");
    raw_ok.push("   ");
    let ok_task = Task::new(tid, owner, "bounded tags", 1, &raw_ok)?;
    assert_eq!(ok_task.tags().len(), DEFAULT_MAX_TAGS_PER_TASK);

    // 33rd distinct tag must fail closed.
    raw_ok.push("overflow-tag");
    assert_eq!(
        Task::new(tid, owner, "too many tags", 1, &raw_ok),
        Err(AuthError::CapacityExceeded {
            max: DEFAULT_MAX_TAGS_PER_TASK,
        })
    );
    Ok(())
}

#[test]
fn task_index_enforces_task_and_tag_capacity_bounds_atomically() -> Result<(), AuthError> {
    let default_index = TaskIndex::new();
    assert_eq!(default_index.max_tasks(), DEFAULT_MAX_TASKS);
    assert_eq!(default_index.max_tags(), DEFAULT_MAX_INDEX_TAGS);

    let alice = UserId::new(1)?;
    let bob = UserId::new(2)?;
    let t1 = TaskId::new(1)?;
    let t2 = TaskId::new(2)?;
    let t3 = TaskId::new(3)?;

    // 1. Tag ceiling check: max_tasks=4, max_tags=2.
    let mut tag_bounded = TaskIndex::with_capacity(4, 2);
    tag_bounded.insert(Task::new(t1, alice, "first", 1, &["alpha", "beta"])?)?;
    assert_eq!(tag_bounded.count(), 1);

    // Inserting a task that introduces a 3rd new tag must fail closed without mutating any map.
    assert_eq!(
        tag_bounded.insert(Task::new(t2, bob, "overflow-tags", 1, &["alpha", "gamma"])?),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(tag_bounded.count(), 1);
    assert_eq!(tag_bounded.user_task_count(bob), 0);
    assert_eq!(tag_bounded.interned_tag("gamma"), None);

    // Reusing existing interned tags still succeeds even when tag table is at capacity.
    tag_bounded.insert(Task::new(t2, bob, "reuse-tags", 2, &["alpha", "beta"])?)?;
    assert_eq!(tag_bounded.count(), 2);
    assert_eq!(tag_bounded.user_task_count(bob), 1);

    // 2. Task ceiling check: max_tasks=2, max_tags=10.
    let mut task_bounded = TaskIndex::with_capacity(2, 10);
    task_bounded.insert(Task::new(t1, alice, "one", 1, &["a"])?)?;
    task_bounded.insert(Task::new(t2, alice, "two", 2, &["b"])?)?;

    // Duplicate task ID still reports DuplicateTask even when full.
    assert_eq!(
        task_bounded.insert(Task::new(t1, alice, "dup", 1, &["c"])?),
        Err(AuthError::DuplicateTask(t1))
    );

    // 3rd task fails closed without mutating tasks, tasks_by_user, or tags.
    assert_eq!(
        task_bounded.insert(Task::new(t3, bob, "three", 3, &["c"])?),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(task_bounded.count(), 2);
    assert_eq!(task_bounded.user_task_count(bob), 0);
    assert_eq!(task_bounded.interned_tag("c"), None);
    Ok(())
}

#[test]
fn audit_log_enforces_max_events_and_propagates_through_session_and_incidents()
-> Result<(), Box<dyn std::error::Error>> {
    let default_log = AuditLog::new();
    assert_eq!(default_log.max_events(), DEFAULT_MAX_AUDIT_EVENTS);

    let uid = UserId::new(7)?;
    let audit = AuditLog::with_capacity(2);
    assert_eq!(audit.max_events(), 2);

    let mut store = AuthStore::new();
    store.register(uid, "alice", Role::Editor, "tok")?;

    // Event 1 (SessionCreated) + Event 2 (SessionAuthenticated) fill the log.
    let session = Session::new(uid, "alice", &audit)?.authenticate("tok", &store, &audit)?;
    assert_eq!(audit.len(), 2);

    // Event 3 via direct record fails closed without growing the log.
    assert_eq!(
        audit.record(AuditEvent::SessionRevoked { user_id: uid }),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(audit.len(), 2);

    // Event 3 via Session::create_task fails closed without mutating TaskIndex (tasks, tasks_by_user, tags).
    let mut tasks = TaskIndex::new();
    let t1 = TaskId::new(101)?;
    assert_eq!(
        session.create_task(&mut tasks, t1, "ghost task", 5, &["orphan-tag"], &audit),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(tasks.count(), 0);
    assert_eq!(tasks.user_task_count(uid), 0);
    assert_eq!(tasks.interned_tag("orphan-tag"), None);
    assert_eq!(tasks.get(t1), Err(AuthError::TaskNotFound(t1)));
    assert_eq!(audit.len(), 2);

    // Event 3 via Session::revoke propagates CapacityExceeded.
    assert_eq!(
        session.revoke(&audit).unwrap_err(),
        AuthError::CapacityExceeded { max: 2 }
    );
    assert_eq!(audit.len(), 2);

    // Event 3 via IncidentStore::insert fails closed without mutating IncidentStore.
    let mut incidents = IncidentStore::new();
    let inc_id = IncidentId::new(50)?;
    assert_eq!(
        incidents.insert(
            IncidentRecord::new(inc_id, "api", "audit full", "siem")?,
            &audit,
        ),
        Err(IncidentError::CapacityExceeded { max: 2 })
    );
    assert!(incidents.is_empty());
    assert_eq!(audit.len(), 2);

    assert_task_status_and_store_rejection_audit_atomicity(uid, &store)?;
    Ok(())
}

fn assert_task_status_and_store_rejection_audit_atomicity(
    uid: UserId,
    store: &AuthStore,
) -> Result<(), AuthError> {
    let t1 = TaskId::new(201)?;
    let t2 = TaskId::new(202)?;
    let t3 = TaskId::new(203)?;

    // Event 4 via Session::update_task_status fails closed without changing task.status().
    let status_audit = AuditLog::with_capacity(3);
    let session =
        Session::new(uid, "alice", &status_audit)?.authenticate("tok", store, &status_audit)?;
    let mut tasks = TaskIndex::new();
    session.create_task(&mut tasks, t1, "open task", 4, &["sec"], &status_audit)?;
    assert_eq!(status_audit.len(), 3);
    assert_eq!(
        session.update_task_status(&mut tasks, t1, TaskStatus::Done, &status_audit),
        Err(AuthError::CapacityExceeded { max: 3 })
    );
    assert_eq!(tasks.get(t1)?.status(), TaskStatus::Open);
    assert_eq!(status_audit.len(), 3);

    // Rejected TaskIndex operations must not record phantom TaskCreated or TaskStatusUpdated events.
    let roomy_audit = AuditLog::with_capacity(16);
    let editor =
        Session::new(uid, "alice", &roomy_audit)?.authenticate("tok", store, &roomy_audit)?;
    let mut bounded = TaskIndex::with_capacity(2, 2);
    editor.create_task(
        &mut bounded,
        t1,
        "first",
        1,
        &["alpha", "beta"],
        &roomy_audit,
    )?;
    assert_eq!(roomy_audit.len(), 3);

    assert_eq!(
        editor.create_task(&mut bounded, t1, "dup", 1, &["alpha"], &roomy_audit),
        Err(AuthError::DuplicateTask(t1))
    );
    assert_eq!(roomy_audit.len(), 3);

    assert_eq!(
        editor.create_task(
            &mut bounded,
            t2,
            "tag overflow",
            2,
            &["gamma"],
            &roomy_audit
        ),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(roomy_audit.len(), 3);
    assert_eq!(bounded.count(), 1);
    assert_eq!(bounded.interned_tag("gamma"), None);

    editor.create_task(&mut bounded, t2, "second", 2, &["alpha"], &roomy_audit)?;
    assert_eq!(roomy_audit.len(), 4);

    assert_eq!(
        editor.create_task(
            &mut bounded,
            t3,
            "task overflow",
            3,
            &["alpha"],
            &roomy_audit
        ),
        Err(AuthError::CapacityExceeded { max: 2 })
    );
    assert_eq!(roomy_audit.len(), 4);
    assert_eq!(bounded.count(), 2);

    assert_eq!(
        editor.update_task_status(&mut bounded, t3, TaskStatus::Done, &roomy_audit),
        Err(AuthError::TaskNotFound(t3))
    );
    assert_eq!(roomy_audit.len(), 4);
    roomy_audit.with_events(|events| {
        assert_eq!(
            events,
            &[
                AuditEvent::SessionCreated { user_id: uid },
                AuditEvent::SessionAuthenticated { user_id: uid },
                AuditEvent::TaskCreated { task_id: t1 },
                AuditEvent::TaskCreated { task_id: t2 },
            ]
        );
    });
    Ok(())
}

#[test]
fn incident_store_propagates_non_capacity_audit_sink_error_as_audit_failed()
-> Result<(), Box<dyn std::error::Error>> {
    struct DeniedAuditSink;
    impl AuditSink for DeniedAuditSink {
        fn record(&self, _event: AuditEvent) -> Result<(), AuthError> {
            Err(AuthError::InsufficientRole {
                required: Role::Admin,
                actual: Role::Viewer,
            })
        }
    }

    let mut store = IncidentStore::new();
    let id = IncidentId::new(88)?;
    let expected = AuthError::InsufficientRole {
        required: Role::Admin,
        actual: Role::Viewer,
    };
    let err = store
        .insert(
            IncidentRecord::new(id, "edge", "policy violation", "ids")?,
            &DeniedAuditSink,
        )
        .unwrap_err();
    assert_eq!(err, IncidentError::AuditFailed(expected.clone()));
    assert_eq!(
        std::error::Error::source(&err).and_then(|s| s.downcast_ref::<AuthError>()),
        Some(&expected)
    );
    assert!(store.is_empty());
    Ok(())
}
