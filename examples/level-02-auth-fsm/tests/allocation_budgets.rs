//! اختبارات ميزانية التخصيص الصفرية (`rl-alloc-counter`) لمسار تسجيل أحداث التدقيق (`AuditEvent`)
//! وانتقالات `Session` و `IncidentStore` الساخنة.

use level_02_auth_fsm::incident::{IncidentId, IncidentRecord, IncidentSeverity, IncidentStore};
use level_02_auth_fsm::{
    AuditEvent, AuditLog, AuditSink, AuthError, AuthStore, Role, Session, Task, TaskId, TaskIndex,
    TaskStatus, UserId,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs all zero-allocation checks sequentially in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn level_02_auth_fsm_hot_paths_perform_zero_heap_allocations()
-> Result<(), Box<dyn std::error::Error>> {
    audit_log_record_performs_zero_heap_allocations_when_pre_reserved()?;
    hot_path_auth_session_and_incident_transitions_perform_zero_heap_allocations()?;
    Ok(())
}

fn audit_log_record_performs_zero_heap_allocations_when_pre_reserved()
-> Result<(), Box<dyn std::error::Error>> {
    let user_id = UserId::new(42)?;
    let task_id = TaskId::new(100)?;
    let incident_id = IncidentId::new(9001)?;

    let all_events = [
        AuditEvent::SessionCreated { user_id },
        AuditEvent::SessionAuthenticated { user_id },
        AuditEvent::SessionAuthFailed { user_id },
        AuditEvent::SessionRevoked { user_id },
        AuditEvent::TaskRead { task_id },
        AuditEvent::TaskCreated { task_id },
        AuditEvent::TaskCreateDenied { task_id },
        AuditEvent::TaskStatusUpdated {
            task_id,
            status: TaskStatus::InProgress,
        },
        AuditEvent::TaskStatusUpdateDenied { task_id },
        AuditEvent::IncidentDetected { incident_id },
        AuditEvent::IncidentTriaged { incident_id },
        AuditEvent::IncidentContained { incident_id },
        AuditEvent::IncidentResolved { incident_id },
    ];

    let audit = AuditLog::with_capacity(all_events.len());
    let sink: &dyn AuditSink = &audit;

    let (_, delta) = ALLOC.measure_allocs(|| {
        for event in all_events {
            sink.record(event);
        }
    });
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "recording all 13 AuditEvent variants into a pre-reserved AuditLog must not allocate: {delta:?}"
    );
    assert_eq!(audit.len(), 13);
    assert_eq!(audit.events(), all_events);
    assert_eq!(
        audit.entries(),
        vec![
            "session:created:42",
            "session:authenticated:42",
            "session:auth_failed:42",
            "session:revoked:42",
            "task:read:100",
            "task:created:100",
            "task:denied_create:100",
            "task:status:100:InProgress",
            "task:denied_status:100",
            "incident:detected:9001",
            "incident:triaged:9001",
            "incident:contained:9001",
            "incident:resolved:9001",
        ]
    );
    Ok(())
}

fn hot_path_auth_session_and_incident_transitions_perform_zero_heap_allocations()
-> Result<(), Box<dyn std::error::Error>> {
    let editor_id = UserId::new(1)?;
    let viewer_id = UserId::new(2)?;
    let missing_id = UserId::new(999)?;
    let task_id = TaskId::new(10)?;
    let incident_id = IncidentId::new(500)?;

    let mut store = AuthStore::new();
    store.register(editor_id, "alice", Role::Editor, "editor-secret-token")?;
    store.register(viewer_id, "bob", Role::Viewer, "viewer-secret-token")?;

    let mut index = TaskIndex::new();
    index.insert(Task::new(task_id, editor_id, "مهمة تدقيق", 5, &["sec"])?)?;

    let setup_audit = AuditLog::new();
    let mut incidents = IncidentStore::new();
    incidents.insert(
        IncidentRecord::new(incident_id, "auth-gw", "anomaly", "siem")?,
        &setup_audit,
    )?;

    let editor_unauth = Session::new(editor_id, "alice", &setup_audit)?;
    let viewer_unauth = Session::new(viewer_id, "bob", &setup_audit)?;
    let wrong_tok_unauth = Session::new(editor_id, "alice", &setup_audit)?;
    let missing_user_unauth = Session::new(missing_id, "ghost", &setup_audit)?;

    let audit = AuditLog::with_capacity(16);

    let editor = ALLOC.assert_zero_allocs("authenticate valid editor", || {
        editor_unauth.authenticate("editor-secret-token", &store, &audit)
    })?;
    let viewer = ALLOC.assert_zero_allocs("authenticate valid viewer", || {
        viewer_unauth.authenticate("viewer-secret-token", &store, &audit)
    })?;
    let wrong_err = ALLOC
        .assert_zero_allocs("authenticate wrong token", || {
            wrong_tok_unauth.authenticate("bad-token", &store, &audit)
        })
        .unwrap_err();
    assert_eq!(wrong_err, AuthError::InvalidCredentials);
    let missing_err = ALLOC
        .assert_zero_allocs("authenticate missing user_id", || {
            missing_user_unauth.authenticate("any-token", &store, &audit)
        })
        .unwrap_err();
    assert_eq!(missing_err, AuthError::InvalidCredentials);

    let read_ok = ALLOC.assert_zero_allocs("read_task", || {
        editor.read_task(&index, task_id, &audit).map(Task::id)
    })?;
    assert_eq!(read_ok, task_id);

    ALLOC.assert_zero_allocs("update_task_status", || {
        editor.update_task_status(&mut index, task_id, TaskStatus::Done, &audit)
    })?;

    let denied_create = ALLOC.assert_zero_allocs("denied create_task", || {
        viewer.create_task(&mut index, task_id, "denied", 1, &[], &audit)
    });
    assert!(matches!(
        denied_create,
        Err(AuthError::InsufficientRole { .. })
    ));

    let denied_status = ALLOC.assert_zero_allocs("denied update_task_status", || {
        viewer.update_task_status(&mut index, task_id, TaskStatus::Open, &audit)
    });
    assert!(matches!(
        denied_status,
        Err(AuthError::InsufficientRole { .. })
    ));

    let _revoked = ALLOC.assert_zero_allocs("revoke session", || editor.revoke(&audit));

    ALLOC.assert_zero_allocs("incident triage", || {
        incidents.triage(incident_id, editor_id, IncidentSeverity::High, &audit)
    })?;
    ALLOC.assert_zero_allocs("incident contain", || {
        incidents.contain(incident_id, 1_735_200_000, &audit)
    })?;

    assert_eq!(
        audit.events(),
        vec![
            AuditEvent::SessionAuthenticated { user_id: editor_id },
            AuditEvent::SessionAuthenticated { user_id: viewer_id },
            AuditEvent::SessionAuthFailed { user_id: editor_id },
            AuditEvent::SessionAuthFailed {
                user_id: missing_id,
            },
            AuditEvent::TaskRead { task_id },
            AuditEvent::TaskStatusUpdated {
                task_id,
                status: TaskStatus::Done,
            },
            AuditEvent::TaskCreateDenied { task_id },
            AuditEvent::TaskStatusUpdateDenied { task_id },
            AuditEvent::SessionRevoked { user_id: editor_id },
            AuditEvent::IncidentTriaged { incident_id },
            AuditEvent::IncidentContained { incident_id },
        ]
    );
    Ok(())
}
