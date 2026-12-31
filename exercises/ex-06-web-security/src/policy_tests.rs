use super::*;

#[test]
fn rbac_matrix_enforces_least_privilege_and_deny_by_default() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("policy.rs"))
        .expect("policy.rs must parse cleanly");
    ast.assert_non_exhaustive("src/policy.rs", &["PolicyError"])
        .expect("حارس #[non_exhaustive] على PolicyError");
    assert!(
        ast.struct_all_fields_private("PolicyDecision", &["allowed"]),
        "حارس خصوصية حقل PolicyDecision::allowed"
    );
    assert!(
        ast.struct_all_fields_private("PolicyAuthority", &["issuer", "signing_key"]),
        "حارس خصوصية حقول PolicyAuthority"
    );
    assert!(
        ast.struct_all_fields_private(
            "SubjectAttributes",
            &[
                "user_id",
                "tenant_id",
                "role",
                "clearance",
                "mfa_status",
                "issuer",
                "authority_tag",
            ],
        ),
        "حارس خصوصية حقول SubjectAttributes"
    );

    assert!(RbacPolicy::allows(
        PolicyRole::Viewer,
        Capability::ReadDocument
    ));
    assert!(!RbacPolicy::allows(
        PolicyRole::Viewer,
        Capability::EditOwnDocument
    ));
    assert_eq!(
        RbacPolicy::authorize(PolicyRole::Viewer, Capability::DeleteDocument),
        Err(PolicyError::MissingCapability)
    );

    assert!(RbacPolicy::allows(
        PolicyRole::Contributor,
        Capability::CreateDocument
    ));
    assert!(RbacPolicy::allows(
        PolicyRole::Contributor,
        Capability::EditOwnDocument
    ));
    assert!(!RbacPolicy::allows(
        PolicyRole::Contributor,
        Capability::EditAnyDocument
    ));

    assert!(RbacPolicy::allows(
        PolicyRole::Reviewer,
        Capability::ApproveDocument
    ));
    assert!(!RbacPolicy::allows(
        PolicyRole::Reviewer,
        Capability::DeleteDocument
    ));

    for cap in [
        Capability::ReadDocument,
        Capability::CreateDocument,
        Capability::EditOwnDocument,
        Capability::EditAnyDocument,
        Capability::ApproveDocument,
        Capability::DeleteDocument,
    ] {
        let decision = RbacPolicy::authorize(PolicyRole::Admin, cap).unwrap();
        assert!(decision.is_allowed());
    }
}

#[test]
fn abac_engine_enforces_authority_mac_tenant_clearance_mfa_and_lock_state() {
    assert_eq!(
        PolicyAuthority::try_new("   ").unwrap_err(),
        PolicyError::InvalidConfig
    );
    let authority = PolicyAuthority::try_new("idp.example.com").unwrap();
    let rogue_authority = PolicyAuthority::try_new("idp.example.com").unwrap();
    assert!(format!("{authority:?}").contains("[REDACTED]"));

    assert_eq!(
        authority
            .issue_subject(
                0,
                10,
                PolicyRole::Admin,
                Classification::Restricted,
                MfaStatus::Verified
            )
            .unwrap_err(),
        PolicyError::InvalidSubject
    );

    let subject = authority
        .issue_subject(
            7,
            10,
            PolicyRole::Contributor,
            Classification::Restricted,
            MfaStatus::Verified,
        )
        .unwrap();
    assert!(format!("{subject:?}").contains("[REDACTED]"));

    let resource = ResourceAttributes::try_new(
        100,
        10,
        7,
        Classification::Confidential,
        ResourceLockState::Unlocked,
    )
    .unwrap();
    let corp_env =
        EnvironmentAttributes::new(ScheduleWindow::BusinessHours, NetworkTrust::Corporate);

    // Untrusted authority is rejected first with 401
    let untrusted_err = rogue_authority
        .evaluate_abac(&subject, &resource, Action::Read, &corp_env)
        .unwrap_err();
    assert_eq!(untrusted_err, PolicyError::UntrustedAuthority);
    assert_eq!(untrusted_err.http_status_code(), 401);

    // Owner contributor can write unlocked confidential resource with MFA
    assert!(
        authority
            .evaluate_abac(&subject, &resource, Action::Write, &corp_env)
            .unwrap()
            .is_allowed()
    );

    // Cross-tenant denied with 404
    let other_tenant = ResourceAttributes::try_new(
        101,
        99,
        7,
        Classification::Public,
        ResourceLockState::Unlocked,
    )
    .unwrap();
    let cross_err = authority
        .evaluate_abac(&subject, &other_tenant, Action::Read, &corp_env)
        .unwrap_err();
    assert_eq!(cross_err, PolicyError::CrossTenantDenied);
    assert_eq!(cross_err.http_status_code(), 404);

    // Insufficient clearance
    let low_clearance = authority
        .issue_subject(
            8,
            10,
            PolicyRole::Viewer,
            Classification::Internal,
            MfaStatus::Verified,
        )
        .unwrap();
    assert_eq!(
        authority.evaluate_abac(&low_clearance, &resource, Action::Read, &corp_env),
        Err(PolicyError::InsufficientClearance)
    );

    // MFA required on Confidential/Restricted or Delete
    let no_mfa = authority
        .issue_subject(
            7,
            10,
            PolicyRole::Admin,
            Classification::Restricted,
            MfaStatus::NotVerified,
        )
        .unwrap();
    assert_eq!(
        authority.evaluate_abac(&no_mfa, &resource, Action::Read, &corp_env),
        Err(PolicyError::MfaRequired)
    );

    // Restricted non-read requires business hours + corporate network
    let restricted = resource.with_classification(Classification::Restricted);
    let untrusted_env =
        EnvironmentAttributes::new(ScheduleWindow::OffHours, NetworkTrust::Untrusted);
    assert_eq!(
        authority.evaluate_abac(&subject, &restricted, Action::Write, &untrusted_env),
        Err(PolicyError::DeniedByDefault)
    );

    // Locked resource blocks non-admin Write, allows Admin Write
    let locked = resource.with_lock_state(ResourceLockState::Locked);
    assert_eq!(
        authority.evaluate_abac(&subject, &locked, Action::Write, &corp_env),
        Err(PolicyError::ResourceLocked)
    );
    let admin = authority
        .issue_subject(
            1,
            10,
            PolicyRole::Admin,
            Classification::Restricted,
            MfaStatus::Verified,
        )
        .unwrap();
    assert!(
        authority
            .evaluate_abac(&admin, &locked, Action::Write, &corp_env)
            .unwrap()
            .is_allowed()
    );
}

#[test]
fn rebac_graph_enforces_groups_hierarchy_cycles_and_budgets() {
    assert_eq!(
        EntityRef::try_new("", 1).unwrap_err(),
        PolicyError::InvalidEntity
    );
    assert_eq!(
        EntityRef::try_new("user", 0).unwrap_err(),
        PolicyError::InvalidEntity
    );
    assert_eq!(
        RebacGraph::try_with_limits(0, 4).unwrap_err(),
        PolicyError::InvalidConfig
    );

    let alice = EntityRef::try_new("user", 1).unwrap();
    let bob = EntityRef::try_new("user", 2).unwrap();
    let eng = EntityRef::try_new("group", 10).unwrap();
    let specs = EntityRef::try_new("folder", 20).unwrap();
    let design = EntityRef::try_new("doc", 30).unwrap();
    let private_doc = EntityRef::try_new("doc", 31).unwrap();

    let mut graph = RebacGraph::new();
    assert!(graph.try_add_tuple(alice, Relation::MemberOf, eng).unwrap());
    assert!(!graph.try_add_tuple(alice, Relation::MemberOf, eng).unwrap());
    assert!(graph.try_add_tuple(eng, Relation::Editor, specs).unwrap());
    assert!(
        graph
            .try_add_tuple(specs, Relation::ParentOf, design)
            .unwrap()
    );
    assert!(
        graph
            .try_add_tuple(bob, Relation::Owner, private_doc)
            .unwrap()
    );

    // Direct owner satisfies Viewer even at max_depth == 0
    assert!(
        graph
            .check_access(bob, Relation::Viewer, private_doc, 0)
            .unwrap()
            .is_allowed()
    );
    assert_eq!(
        graph.check_access(alice, Relation::Viewer, private_doc, 4),
        Err(PolicyError::DeniedByDefault)
    );

    // Transitive group + folder inheritance
    let mut scratch = RebacScratch::with_capacity(16);
    assert!(
        graph
            .check_access_with_scratch(alice, Relation::Viewer, design, 4, &mut scratch)
            .unwrap()
            .is_allowed()
    );
    assert_eq!(
        graph.check_access(alice, Relation::Owner, design, 4),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        graph.check_access(alice, Relation::Viewer, design, 0),
        Err(PolicyError::GraphDepthExceeded)
    );

    // Cyclic graph terminates safely
    let g_a = EntityRef::try_new("group", 100).unwrap();
    let g_b = EntityRef::try_new("group", 101).unwrap();
    let eve = EntityRef::try_new("user", 99).unwrap();
    let mut cyclic = RebacGraph::try_with_limits(8, 16).unwrap();
    cyclic.try_add_tuple(g_a, Relation::MemberOf, g_b).unwrap();
    cyclic.try_add_tuple(g_b, Relation::MemberOf, g_a).unwrap();
    cyclic.try_add_tuple(eve, Relation::MemberOf, g_a).unwrap();
    assert_eq!(
        cyclic.check_access(
            eve,
            Relation::Viewer,
            private_doc,
            DEFAULT_MAX_TRAVERSAL_DEPTH
        ),
        Err(PolicyError::DeniedByDefault)
    );
}
