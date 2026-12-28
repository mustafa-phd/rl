#![forbid(unsafe_code)]

//! اختبارات تكاملية لوحدة `policy` (الدرس 6.2ب):
//! تغطي تغليف `SubjectAttributes`، واجتياز `RebacGraph` ثنائي الطور (`MemberOf` -> `ParentOf`/`Viewer`)،
//! والدورات على حدّ العمق، وحدود `max_depth` الدقيقة.

use level_06_web_security::policy::{
    Action, Capability, Classification, DEFAULT_MAX_TRAVERSAL_DEPTH, EntityRef,
    EnvironmentAttributes, PolicyError, PolicyRole, RbacPolicy, RebacGraph, Relation,
    ResourceAttributes, SubjectAttributes, evaluate_abac,
};

#[test]
fn rbac_enforces_least_privilege_and_deny_by_default() {
    assert!(RbacPolicy::authorize(PolicyRole::Viewer, Capability::ReadDocument).is_ok());
    assert_eq!(
        RbacPolicy::authorize(PolicyRole::Viewer, Capability::CreateDocument),
        Err(PolicyError::MissingCapability)
    );
    assert!(RbacPolicy::authorize(PolicyRole::Contributor, Capability::EditOwnDocument).is_ok());
    assert_eq!(
        RbacPolicy::authorize(PolicyRole::Contributor, Capability::ApproveDocument),
        Err(PolicyError::MissingCapability)
    );
    assert!(RbacPolicy::authorize(PolicyRole::Reviewer, Capability::ApproveDocument).is_ok());
    assert_eq!(
        RbacPolicy::authorize(PolicyRole::Reviewer, Capability::DeleteDocument),
        Err(PolicyError::MissingCapability)
    );
    assert!(RbacPolicy::authorize(PolicyRole::Admin, Capability::DeleteDocument).is_ok());
}

#[test]
fn abac_enforces_tenant_isolation_clearance_mfa_lock_and_environment() {
    let env_corp = EnvironmentAttributes {
        is_business_hours: true,
        from_corporate_network: true,
    };
    let env_off_hours = EnvironmentAttributes {
        is_business_hours: false,
        from_corporate_network: false,
    };

    let owner = SubjectAttributes::try_new(
        7,
        10,
        PolicyRole::Contributor,
        Classification::Confidential,
        true,
    )
    .unwrap();
    let doc = ResourceAttributes {
        resource_id: 100,
        tenant_id: 10,
        owner_id: 7,
        classification: Classification::Confidential,
        locked: false,
    };

    assert!(
        evaluate_abac(&owner, &doc, Action::Write, &env_corp)
            .unwrap()
            .is_allowed()
    );

    let foreign_admin =
        SubjectAttributes::try_new(7, 99, PolicyRole::Admin, Classification::Restricted, true)
            .unwrap();
    let err = evaluate_abac(&foreign_admin, &doc, Action::Read, &env_corp).unwrap_err();
    assert_eq!(err, PolicyError::CrossTenantDenied);
    assert_eq!(err.http_status_code(), 404);

    let no_mfa = SubjectAttributes::try_new(
        7,
        10,
        PolicyRole::Contributor,
        Classification::Confidential,
        false,
    )
    .unwrap();
    assert_eq!(
        evaluate_abac(&no_mfa, &doc, Action::Read, &env_corp),
        Err(PolicyError::MfaRequired)
    );

    let locked_doc = ResourceAttributes {
        locked: true,
        ..doc
    };
    assert_eq!(
        evaluate_abac(&owner, &locked_doc, Action::Write, &env_corp),
        Err(PolicyError::ResourceLocked)
    );

    let restricted_doc = ResourceAttributes {
        classification: Classification::Restricted,
        ..doc
    };
    let admin =
        SubjectAttributes::try_new(7, 10, PolicyRole::Admin, Classification::Restricted, true)
            .unwrap();
    assert_eq!(
        evaluate_abac(&admin, &restricted_doc, Action::Delete, &env_off_hours),
        Err(PolicyError::DeniedByDefault)
    );
    assert!(evaluate_abac(&admin, &restricted_doc, Action::Delete, &env_corp).is_ok());
}

#[test]
fn rebac_resolves_transitive_groups_and_folders_and_halts_on_cycles_or_depth() {
    let alice = EntityRef::new("user", 1);
    let bob = EntityRef::new("user", 2);
    let team_eng = EntityRef::new("group", 10);
    let org_core = EntityRef::new("group", 20);
    let folder_root = EntityRef::new("folder", 100);
    let folder_sub = EntityRef::new("folder", 101);
    let doc = EntityRef::new("doc", 500);

    let mut graph = RebacGraph::new();
    graph.add_tuple(alice, Relation::MemberOf, team_eng);
    graph.add_tuple(team_eng, Relation::MemberOf, org_core);
    graph.add_tuple(org_core, Relation::MemberOf, team_eng);
    graph.add_tuple(org_core, Relation::Editor, folder_root);
    graph.add_tuple(folder_root, Relation::ParentOf, folder_sub);
    graph.add_tuple(folder_sub, Relation::ParentOf, doc);

    assert!(
        graph
            .check_access(alice, Relation::Editor, doc, DEFAULT_MAX_TRAVERSAL_DEPTH)
            .unwrap()
            .is_allowed()
    );
    assert!(
        graph
            .check_access(alice, Relation::Viewer, doc, DEFAULT_MAX_TRAVERSAL_DEPTH)
            .unwrap()
            .is_allowed()
    );
    assert_eq!(
        graph.check_access(alice, Relation::Owner, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        graph.check_access(bob, Relation::Viewer, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        graph.check_access(alice, Relation::Viewer, doc, 1),
        Err(PolicyError::GraphDepthExceeded)
    );
}

#[test]
fn subject_attributes_validates_nonzero_ids_and_exposes_getters() {
    assert_eq!(
        SubjectAttributes::try_new(0, 10, PolicyRole::Viewer, Classification::Public, false),
        Err(PolicyError::InvalidSubject)
    );
    assert_eq!(
        SubjectAttributes::try_new(7, 0, PolicyRole::Viewer, Classification::Public, false),
        Err(PolicyError::InvalidSubject)
    );

    let subject = SubjectAttributes::try_new(
        42,
        7,
        PolicyRole::Reviewer,
        Classification::Confidential,
        true,
    )
    .expect("valid subject attributes");
    assert_eq!(subject.user_id(), 42);
    assert_eq!(subject.tenant_id(), 7);
    assert_eq!(subject.role(), PolicyRole::Reviewer);
    assert_eq!(subject.clearance(), Classification::Confidential);
    assert!(subject.mfa_verified());
}

#[test]
fn rebac_cyclic_graphs_do_not_falsely_trigger_depth_limit() {
    let user = EntityRef::new("user", 1);
    let group_a = EntityRef::new("group", 10);
    let group_b = EntityRef::new("group", 11);
    let folder_a = EntityRef::new("folder", 100);
    let folder_b = EntityRef::new("folder", 101);
    let doc = EntityRef::new("doc", 500);

    let mut graph = RebacGraph::new();
    // Group cycle at depth == 2 (user -> group_a -> group_b -> group_a)
    graph.add_tuple(user, Relation::MemberOf, group_a);
    graph.add_tuple(group_a, Relation::MemberOf, group_b);
    graph.add_tuple(group_b, Relation::MemberOf, group_a);
    // Folder cycle at depth == 2 (folder_a <-> folder_b -> doc)
    graph.add_tuple(folder_a, Relation::ParentOf, folder_b);
    graph.add_tuple(folder_b, Relation::ParentOf, folder_a);
    graph.add_tuple(folder_b, Relation::ParentOf, doc);

    // At exact max_depth = 2, every edge from depth 2 points to an already-visited node.
    // Because visited is checked BEFORE `depth >= max_depth`, this must return DeniedByDefault
    // rather than falsely failing with GraphDepthExceeded.
    assert_eq!(
        graph.check_access(user, Relation::Viewer, doc, 2),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        graph.check_access(user, Relation::Viewer, doc, DEFAULT_MAX_TRAVERSAL_DEPTH),
        Err(PolicyError::DeniedByDefault)
    );
}

#[test]
fn rebac_enforces_exact_max_depth_boundary() {
    let user = EntityRef::new("user", 1);
    let g1 = EntityRef::new("group", 1);
    let g2 = EntityRef::new("group", 2);
    let f1 = EntityRef::new("folder", 1);
    let f2 = EntityRef::new("folder", 2);
    let doc = EntityRef::new("doc", 1);

    let mut graph = RebacGraph::new();
    // Phase 1 requires 2 MemberOf hops: user -> g1 -> g2
    graph.add_tuple(user, Relation::MemberOf, g1);
    graph.add_tuple(g1, Relation::MemberOf, g2);
    // Grant Viewer on f1 to g2
    graph.add_tuple(g2, Relation::Viewer, f1);
    // Phase 2 requires 2 ParentOf hops: doc <- f2 <- f1
    graph.add_tuple(f1, Relation::ParentOf, f2);
    graph.add_tuple(f2, Relation::ParentOf, doc);

    // max_depth = 2 is the exact boundary needed for both phases -> Allow
    let decision = graph
        .check_access(user, Relation::Viewer, doc, 2)
        .expect("exact max_depth boundary must allow access");
    assert!(decision.is_allowed());

    // max_depth = 1 falls short by 1 hop -> GraphDepthExceeded
    assert_eq!(
        graph.check_access(user, Relation::Viewer, doc, 1),
        Err(PolicyError::GraphDepthExceeded)
    );
}

#[test]
fn rebac_two_phase_member_to_parent_viewer_resolution() {
    let nadia = EntityRef::new("user", 1);
    let guest = EntityRef::new("user", 2);
    let team_core = EntityRef::new("group", 10);
    let folder_sec = EntityRef::new("folder", 20);
    let doc_plan = EntityRef::new("doc", 30);

    let mut graph = RebacGraph::new();
    graph.add_tuple(nadia, Relation::MemberOf, team_core);
    graph.add_tuple(team_core, Relation::Viewer, folder_sec);
    graph.add_tuple(folder_sec, Relation::ParentOf, doc_plan);

    assert!(
        graph
            .check_access(nadia, Relation::Viewer, doc_plan, 4)
            .expect("nadia inherits Viewer via team_core -> folder_sec -> doc_plan")
            .is_allowed()
    );
    assert_eq!(
        graph.check_access(nadia, Relation::Editor, doc_plan, 4),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        graph.check_access(guest, Relation::Viewer, doc_plan, 4),
        Err(PolicyError::DeniedByDefault)
    );
}
