//! اختبارات تكامل خارجية تتحقق من حدود الرؤية، والسمة المختومة `SessionState`،
//! ومنع تزوير الصلاحيات والرموز، واستمرارية سجلّ التدقيق الخارجي عند فشل المصادقة،
//! بالإضافة إلى آلة حالة الحوادث الأمنية وقت التشغيل (`incident::IncidentStore`).

#![cfg(test)]
use level_02_auth_fsm::incident::{
    IncidentError, IncidentId, IncidentRecord, IncidentSeverity, IncidentStatus, IncidentStore,
};
use level_02_auth_fsm::{
    AuditLog, AuthError, AuthStore, Authenticated, Revoked, Role, Session, SessionState, TaskId,
    TaskIndex, Unauthenticated, UserId,
};

fn assert_sealed_state<S: SessionState>() {}

#[test]
fn external_caller_cannot_forge_role_or_arbitrary_matching_tokens() -> Result<(), AuthError> {
    let mallory_id = UserId::new(42)?;
    let mut store = AuthStore::new();
    // السجلّ الموثوق يسجّل mallory كـ Viewer فقط برمز سري معروف داخليًا
    store.register(mallory_id, "mallory", Role::Viewer, "srv-issued-secret")?;
    let audit = AuditLog::new();

    // 1) محاولة مصادقة برمز عشوائي تفشل وتسجّل محاولة الفشل في المصرف الخارجي رغم إسقاط الجلسة
    let failed_attempt = Session::new(mallory_id, "mallory", &audit)?;
    assert_eq!(
        failed_attempt
            .authenticate("x", &store, &audit)
            .unwrap_err(),
        AuthError::InvalidCredentials
    );
    assert_eq!(
        audit.entries(),
        vec!["session:created:42", "session:auth_failed:42"]
    );

    // 2) محاولة انتحال اسم مستخدم آخر لمعرّف مسجَّل تفشل أيضًا وتسجّل في المصرف الخارجي
    let wrong_name = Session::new(mallory_id, "admin", &audit)?;
    assert_eq!(
        wrong_name
            .authenticate("srv-issued-secret", &store, &audit)
            .unwrap_err(),
        AuthError::InvalidCredentials
    );
    assert_eq!(
        audit.entries(),
        vec![
            "session:created:42",
            "session:auth_failed:42",
            "session:created:42",
            "session:auth_failed:42",
        ]
    );

    // 3) المصادقة الصحيحة تمنح صلاحية AuthStore المرجعية فقط (Viewer) وتمنع التصعيد إلى Editor/Admin
    let valid_session = Session::new(mallory_id, "mallory", &audit)?.authenticate(
        "srv-issued-secret",
        &store,
        &audit,
    )?;
    assert_eq!(valid_session.role(), Role::Viewer);

    let mut index = TaskIndex::new();
    assert_eq!(
        valid_session.create_task(&mut index, TaskId::new(1)?, "تصعيد", 10, &[], &audit),
        Err(AuthError::InsufficientRole {
            required: Role::Editor,
            actual: Role::Viewer,
        })
    );
    assert!(
        audit
            .entries()
            .contains(&String::from("session:authenticated:42"))
    );
    Ok(())
}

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
    let mut store = AuthStore::new();
    store.register(uid, "secops", Role::Admin, "tok-prod")?;
    let audit = AuditLog::new();

    // المسار الشرعي الوحيد من خارج الحزمة: Session::new -> authenticate(&store, &audit) -> create_task -> revoke
    let session = Session::new(uid, "secops", &audit)?.authenticate("tok-prod", &store, &audit)?;
    assert_eq!(session.role(), Role::Admin);
    session.create_task(
        &mut index,
        tid,
        "تدقيق حدود الرؤية",
        10,
        &["security"],
        &audit,
    )?;
    let task = session.read_task(&index, tid, &audit)?;
    assert_eq!(task.id(), tid);
    assert_eq!(task.owner(), uid);
    assert_eq!(task.title(), "تدقيق حدود الرؤية");
    assert_eq!(task.priority(), 10);
    assert!(task.tags().contains("security"));

    let revoked = session.revoke(&audit)?;
    assert_eq!(revoked.user_id(), uid);
    assert_eq!(audit.len(), 5);
    assert_eq!(
        audit.entries(),
        vec![
            "session:created:7",
            "session:authenticated:7",
            "task:created:100",
            "task:read:100",
            "session:revoked:7",
        ]
    );
    Ok(())
}

#[test]
fn runtime_incident_enum_fsm_works_from_outside_crate() -> Result<(), Box<dyn std::error::Error>> {
    let analyst = UserId::new(2)?;
    let inc_id = IncidentId::new(50)?;
    let audit = AuditLog::new();
    let mut incidents = IncidentStore::new();

    incidents.insert(
        IncidentRecord::new(
            inc_id,
            "  Edge-Firewall ",
            "ارتفاع شاذ في محاولات رفض الرموز",
            "ids-sensor-01",
        )?,
        &audit,
    )?;

    assert_eq!(
        incidents.resolve(inc_id, "إغلاق متسرع", &audit),
        Err(IncidentError::InvalidTransition {
            from: "Detected",
            to: "Resolved",
        })
    );

    incidents.triage(inc_id, analyst, IncidentSeverity::Critical, &audit)?;
    incidents.contain(inc_id, 1_735_100_000, &audit)?;
    assert_eq!(
        incidents.get(inc_id)?.status(),
        &IncidentStatus::Contained {
            isolated_at_unix: 1_735_100_000,
        }
    );
    assert_eq!(incidents.active_incidents().count(), 1);

    incidents.resolve(inc_id, "حظر مصدر الهجوم وتدوير مفاتيح الجلسة", &audit)?;
    assert_eq!(incidents.active_incidents().count(), 0);
    assert_eq!(
        audit.entries(),
        vec![
            "incident:detected:50",
            "incident:triaged:50",
            "incident:contained:50",
            "incident:resolved:50",
        ]
    );
    Ok(())
}
