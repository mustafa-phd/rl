use super::*;
use std::rc::Rc;

#[test]
fn milestone_newtype_and_typestate_zero_cost_invariants() {
    assert_eq!(ReleaseId::new(0), Err(DeployError::InvalidReleaseId));
    let id = ReleaseId::new(42).expect("معرّف صالح");
    assert_eq!(id.get(), 42);

    assert_eq!(
        std::mem::size_of::<Option<ReleaseId>>(),
        std::mem::size_of::<u64>()
    );
    assert_eq!(std::mem::size_of::<Draft>(), 0);
    assert_eq!(std::mem::size_of::<Approved>(), 0);
    assert_eq!(std::mem::size_of::<Deployed>(), 0);
    assert_eq!(std::mem::size_of::<RolledBack>(), 0);
    assert_eq!(
        std::mem::size_of::<DeployTicket<Draft>>(),
        std::mem::size_of::<DeployTicket<Deployed>>()
    );

    struct NonSendNonDebug(#[expect(dead_code, reason = "علامة اختبار")] Rc<()>);
    impl sealed::Sealed for NonSendNonDebug {}
    impl TicketState for NonSendNonDebug {}

    use rl_test_utils::assert_send;
    fn assert_debug<T: fmt::Debug>() {}
    assert_send::<DeployTicket<NonSendNonDebug>>();
    assert_debug::<DeployTicket<NonSendNonDebug>>();

    let ticket = DeployTicket::new(id, "payments", "prod", 10).expect("تذكرة صالحة");
    let dbg = format!("{ticket:?}");
    assert!(dbg.contains("payments"));
    assert!(dbg.contains("prod"));
}

#[test]
fn milestone_cow_normalization_borrows_clean_and_allocates_dirty() {
    let runtime_clean = String::from("prod-eu-1");
    let clean = normalize_env_tag(&runtime_clean).expect("وسم معياري جاهز");
    assert!(matches!(clean, Cow::Borrowed("prod-eu-1")));
    assert!(std::ptr::eq(clean.as_ref(), runtime_clean.as_str()));

    let dirty_spaces_and_underscores =
        normalize_env_tag("  Staging__US  02  ").expect("تطبيع صالح");
    assert!(matches!(dirty_spaces_and_underscores, Cow::Owned(ref s) if s == "staging-us-02"));

    let dirty_hyphens = normalize_env_tag("--Prod---EU--").expect("تقليص الشرطات");
    assert!(matches!(dirty_hyphens, Cow::Owned(ref s) if s == "prod-eu"));

    assert_eq!(normalize_env_tag(""), Err(DeployError::EmptyEnv));
    assert_eq!(normalize_env_tag("   "), Err(DeployError::EmptyEnv));
    assert_eq!(normalize_env_tag("---___  -"), Err(DeployError::EmptyEnv));

    // رفض المحارف غير الآمنة أو غير ASCII لمنع حقن الأوامر/المسارات في خط النشر
    assert_eq!(
        normalize_env_tag("prod;rm"),
        Err(DeployError::InvalidEnvTag)
    );
    assert_eq!(
        normalize_env_tag("prod/eu"),
        Err(DeployError::InvalidEnvTag)
    );
    assert_eq!(normalize_env_tag("ǅ-prod"), Err(DeployError::InvalidEnvTag));
}

#[test]
fn milestone_typestate_lifecycle_and_dyn_audit_sink() {
    let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    milestone_ast
        .assert_non_exhaustive("src/milestone.rs", &["DeployError"])
        .expect("حارس #[non_exhaustive] على DeployError");
    milestone_ast
        .assert_newtype_private("src/milestone.rs", "ReleaseId")
        .expect("حارس خصوصية الحقل الداخلي في ReleaseId");

    let id = ReleaseId::new(7).unwrap();
    assert_eq!(
        DeployTicket::new(id, "   ", "prod", 5).unwrap_err(),
        DeployError::EmptyService
    );
    assert_eq!(
        DeployTicket::new(id, "auth", "  ", 5).unwrap_err(),
        DeployError::EmptyEnv
    );
    assert_eq!(
        DeployTicket::new(id, "auth", "prod;drop", 5).unwrap_err(),
        DeployError::InvalidEnvTag
    );

    let sink = MemoryAuditSink::new();
    sink.record_tagged("boot", "ready");

    let draft = DeployTicket::new(id, " auth-api ", " Prod ", 15).unwrap();
    assert_eq!(draft.service(), "auth-api");
    assert_eq!(draft.env(), "prod");
    assert_eq!(draft.approver(), None);

    let bad_approver = DeployTicket::new(id, "auth-api", "prod", 15).unwrap();
    assert_eq!(
        bad_approver.approve("alice", &sink).unwrap_err(),
        DeployError::InvalidApprover
    );

    let approved = draft.approve("  eng_sara  ", &sink).unwrap();
    assert_eq!(approved.approver(), Some("eng_sara"));

    let deployed = approved.deploy(&sink);
    assert_eq!(deployed.weight(), 15);

    let bad_rb = DeployTicket::new(ReleaseId::new(8).unwrap(), "billing", "prod", 3)
        .unwrap()
        .approve("eng_omar", &sink)
        .unwrap()
        .deploy(&sink);
    assert_eq!(
        bad_rb.rollback("   ", &sink).unwrap_err(),
        DeployError::EmptyRollbackReason
    );

    let _rolled = deployed.rollback("latency spike", &sink).unwrap();
    assert_eq!(
        sink.snapshot(),
        vec![
            "boot:ready",
            "approved:7:eng_sara",
            "deployed:7:prod:auth-api",
            "approved:8:eng_omar",
            "deployed:8:prod:billing",
            "rollback:7:latency spike",
        ]
    );
}

#[test]
fn milestone_ledger_lazy_pipeline_and_range_summary() {
    let sink = MemoryAuditSink::new();
    let mut ledger = ReleaseLedger::new();

    let t1 = DeployTicket::new(ReleaseId::new(10).unwrap(), "api", "prod", 20)
        .unwrap()
        .approve("eng_a", &sink)
        .unwrap()
        .deploy(&sink);
    let t2 = DeployTicket::new(ReleaseId::new(20).unwrap(), "worker", "staging", 35)
        .unwrap()
        .approve("eng_a", &sink)
        .unwrap()
        .deploy(&sink);
    let t3 = DeployTicket::new(ReleaseId::new(30).unwrap(), "gateway", "prod", 50)
        .unwrap()
        .approve("eng_b", &sink)
        .unwrap()
        .deploy(&sink);

    ledger.record_deployed(&t1).unwrap();
    ledger.record_deployed(&t2).unwrap();
    ledger.record_deployed(&t3).unwrap();
    assert_eq!(
        ledger.record_deployed(&t1).unwrap_err(),
        DeployError::DuplicateRelease(ReleaseId::new(10).unwrap())
    );

    assert_eq!(ledger.env_count("prod"), 2);
    assert_eq!(ledger.env_count("staging"), 1);
    assert_eq!(ledger.env_count("dev"), 0);

    let (count, weight) = ledger.summarize_range(
        ReleaseId::new(10).unwrap(),
        ReleaseId::new(30).unwrap(),
        |rec| rec.env == "prod",
    );
    assert_eq!((count, weight), (2, 70));

    assert_eq!(
        ledger.summarize_range(
            ReleaseId::new(30).unwrap(),
            ReleaseId::new(10).unwrap(),
            |_| true
        ),
        (0, 0)
    );
}

#[test]
fn milestone_ledger_enforces_record_and_env_capacity_bounds() {
    let sink = MemoryAuditSink::new();
    let mut ledger = ReleaseLedger::with_capacity(2, 1);
    assert_eq!(ledger.max_records(), 2);
    assert_eq!(ledger.max_envs(), 1);

    let prod_1 = DeployTicket::new(ReleaseId::new(101).unwrap(), "api", "prod", 10)
        .unwrap()
        .approve("eng_a", &sink)
        .unwrap()
        .deploy(&sink);
    let staging_1 = DeployTicket::new(ReleaseId::new(102).unwrap(), "worker", "staging", 15)
        .unwrap()
        .approve("eng_a", &sink)
        .unwrap()
        .deploy(&sink);
    let prod_2 = DeployTicket::new(ReleaseId::new(103).unwrap(), "gateway", "prod", 20)
        .unwrap()
        .approve("eng_b", &sink)
        .unwrap()
        .deploy(&sink);
    let prod_3 = DeployTicket::new(ReleaseId::new(104).unwrap(), "billing", "prod", 25)
        .unwrap()
        .approve("eng_b", &sink)
        .unwrap()
        .deploy(&sink);

    assert_eq!(ledger.record_deployed(&prod_1), Ok(()));
    assert_eq!(
        ledger.record_deployed(&staging_1),
        Err(DeployError::CapacityExceeded {
            resource: "envs",
            max: 1
        })
    );
    assert_eq!(ledger.env_count("staging"), 0);

    // نفس البيئة الموجودة لا تستهلك مقعدًا جديدًا في counts_by_env
    assert_eq!(ledger.record_deployed(&prod_2), Ok(()));
    assert_eq!(ledger.env_count("prod"), 2);

    // تجاوز سقف السجلّات يُرفض بفشل مغلق
    assert_eq!(
        ledger.record_deployed(&prod_3),
        Err(DeployError::CapacityExceeded {
            resource: "records",
            max: 2
        })
    );
    assert_eq!(ledger.env_count("prod"), 2);
}
