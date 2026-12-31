#![forbid(unsafe_code)]

//! اختبارات تكاملية لوحدة `policy` (الدرس 6.2ب):
//! تغطي `PolicyAuthority` وتغليف سمات `ABAC`، وقفل المورد على `Action::Approve`،
//! واجتياز `RebacGraph` المفهرس بميزانية القفزات الموحّدة وسقف السعة والعقد.

use level_06_web_security::policy::{
    Action, Capability, Classification, DEFAULT_MAX_TRAVERSAL_DEPTH, EntityRef,
    EnvironmentAttributes, MAX_TRAVERSAL_DEPTH_CEILING, MfaStatus, NetworkTrust, PolicyAuthority,
    PolicyError, PolicyRole, RbacPolicy, RebacGraph, Relation, ResourceAttributes,
    ResourceLockState, ScheduleWindow, evaluate_abac,
};

fn test_authority() -> PolicyAuthority {
    PolicyAuthority::try_new("auth.example.com").expect("valid authority")
}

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

fn issue_admin(
    authority: &PolicyAuthority,
    tenant_id: u64,
) -> level_06_web_security::policy::SubjectAttributes {
    authority
        .issue_subject(
            7,
            tenant_id,
            PolicyRole::Admin,
            Classification::Restricted,
            MfaStatus::Verified,
        )
        .unwrap()
}

#[test]
fn abac_enforces_tenant_isolation_clearance_mfa_lock_approve_and_environment() {
    let authority = test_authority();
    let env_corp =
        EnvironmentAttributes::new(ScheduleWindow::BusinessHours, NetworkTrust::Corporate);
    let env_off_hours =
        EnvironmentAttributes::new(ScheduleWindow::OffHours, NetworkTrust::Untrusted);

    let owner = authority
        .issue_subject(
            7,
            10,
            PolicyRole::Contributor,
            Classification::Confidential,
            MfaStatus::Verified,
        )
        .unwrap();
    let reviewer = authority
        .issue_subject(
            8,
            10,
            PolicyRole::Reviewer,
            Classification::Confidential,
            MfaStatus::Verified,
        )
        .unwrap();
    let doc = ResourceAttributes::try_new(
        100,
        10,
        7,
        Classification::Confidential,
        ResourceLockState::Unlocked,
    )
    .unwrap();

    let eval = |s, r, a, e| evaluate_abac(&authority, s, r, a, e);
    assert!(
        eval(&owner, &doc, Action::Write, &env_corp)
            .unwrap()
            .is_allowed()
    );
    assert!(
        eval(&reviewer, &doc, Action::Approve, &env_corp)
            .unwrap()
            .is_allowed()
    );

    let foreign_admin = issue_admin(&authority, 99);
    let err = eval(&foreign_admin, &doc, Action::Read, &env_corp).unwrap_err();
    assert_eq!(err, PolicyError::CrossTenantDenied);
    assert_eq!(err.http_status_code(), 404);

    let no_mfa = authority
        .issue_subject(
            7,
            10,
            PolicyRole::Contributor,
            Classification::Confidential,
            MfaStatus::NotVerified,
        )
        .unwrap();
    assert_eq!(
        eval(&no_mfa, &doc, Action::Read, &env_corp),
        Err(PolicyError::MfaRequired)
    );

    let locked_doc = doc.with_lock_state(ResourceLockState::Locked);
    assert_eq!(
        eval(&owner, &locked_doc, Action::Write, &env_corp),
        Err(PolicyError::ResourceLocked)
    );
    // Non-Admin Reviewer must be rejected with ResourceLocked on Action::Approve.
    assert_eq!(
        eval(&reviewer, &locked_doc, Action::Approve, &env_corp),
        Err(PolicyError::ResourceLocked)
    );

    let admin = issue_admin(&authority, 10);
    assert!(
        eval(&admin, &locked_doc, Action::Approve, &env_corp)
            .unwrap()
            .is_allowed()
    );

    let restricted_doc = doc.with_classification(Classification::Restricted);
    assert_eq!(
        eval(&admin, &restricted_doc, Action::Delete, &env_off_hours),
        Err(PolicyError::DeniedByDefault)
    );
    assert!(eval(&admin, &restricted_doc, Action::Delete, &env_corp).is_ok());
}

#[test]
fn abac_rejects_subjects_minted_by_second_authority_and_zeroizes_key() {
    rl_test_utils::assert_zeroize_on_drop::<PolicyAuthority>();
    let authority_a = test_authority();
    let authority_b = test_authority();
    let env_corp =
        EnvironmentAttributes::new(ScheduleWindow::BusinessHours, NetworkTrust::Corporate);
    let doc = ResourceAttributes::try_new(
        100,
        10,
        7,
        Classification::Restricted,
        ResourceLockState::Unlocked,
    )
    .unwrap();

    // Subject minted by authority_b (even with identical issuer string) fails closed against authority_a.
    let forged_admin = issue_admin(&authority_b, 10);
    let err =
        evaluate_abac(&authority_a, &forged_admin, &doc, Action::Delete, &env_corp).unwrap_err();
    assert_eq!(err, PolicyError::UntrustedAuthority);
    assert_eq!(err.http_status_code(), 401);
    assert_eq!(
        authority_a.evaluate_abac(&forged_admin, &doc, Action::Read, &env_corp),
        Err(PolicyError::UntrustedAuthority)
    );

    // Untrusted authority check runs before cross-tenant check so forged subjects cannot probe tenants.
    let forged_cross_tenant = issue_admin(&authority_b, 99);
    assert_eq!(
        evaluate_abac(
            &authority_a,
            &forged_cross_tenant,
            &doc,
            Action::Read,
            &env_corp
        ),
        Err(PolicyError::UntrustedAuthority)
    );

    // Legitimate subject issued by authority_a succeeds; Debug redacts secrets and tags.
    let legit_admin = issue_admin(&authority_a, 10);
    assert!(
        authority_a
            .evaluate_abac(&legit_admin, &doc, Action::Delete, &env_corp)
            .unwrap()
            .is_allowed()
    );
    assert!(format!("{authority_a:?}").contains("[REDACTED]"));
    assert!(format!("{legit_admin:?}").contains("[REDACTED]"));
}

#[test]
fn authority_resource_and_entity_constructors_reject_invalid_inputs() {
    assert_eq!(
        PolicyAuthority::try_new("").unwrap_err(),
        PolicyError::InvalidConfig
    );
    assert_eq!(
        PolicyAuthority::try_new("   ").unwrap_err(),
        PolicyError::InvalidConfig
    );

    let authority = test_authority();
    assert_eq!(
        authority.issue_subject(
            0,
            10,
            PolicyRole::Viewer,
            Classification::Public,
            MfaStatus::NotVerified
        ),
        Err(PolicyError::InvalidSubject)
    );
    assert_eq!(
        authority.issue_subject(
            7,
            0,
            PolicyRole::Viewer,
            Classification::Public,
            MfaStatus::NotVerified
        ),
        Err(PolicyError::InvalidSubject)
    );

    let subject = authority
        .issue_subject(
            42,
            7,
            PolicyRole::Reviewer,
            Classification::Confidential,
            MfaStatus::Verified,
        )
        .expect("valid subject attributes");
    assert_eq!(subject.user_id(), 42);
    assert_eq!(subject.tenant_id(), 7);
    assert_eq!(subject.role(), PolicyRole::Reviewer);
    assert_eq!(subject.clearance(), Classification::Confidential);
    assert_eq!(subject.mfa_status(), MfaStatus::Verified);
    assert!(subject.mfa_verified());
    assert_eq!(subject.issuer(), "auth.example.com");

    assert_eq!(
        ResourceAttributes::try_new(0, 1, 1, Classification::Public, ResourceLockState::Unlocked),
        Err(PolicyError::InvalidResource)
    );
    assert_eq!(
        ResourceAttributes::try_new(1, 0, 1, Classification::Public, ResourceLockState::Unlocked),
        Err(PolicyError::InvalidResource)
    );
    assert_eq!(
        ResourceAttributes::try_new(1, 1, 0, Classification::Public, ResourceLockState::Unlocked),
        Err(PolicyError::InvalidResource)
    );

    assert_eq!(EntityRef::try_new("", 1), Err(PolicyError::InvalidEntity));
    assert_eq!(
        EntityRef::try_new("user", 0),
        Err(PolicyError::InvalidEntity)
    );
}

fn add_tuples(graph: &mut RebacGraph, tuples: &[(EntityRef, Relation, EntityRef)]) {
    for &(subject, rel, object) in tuples {
        graph.try_add_tuple(subject, rel, object).unwrap();
    }
}

#[test]
fn rebac_resolves_transitive_groups_and_folders_and_halts_on_cycles_or_depth() {
    let alice = EntityRef::try_new("user", 1).unwrap();
    let bob = EntityRef::try_new("user", 2).unwrap();
    let team_eng = EntityRef::try_new("group", 10).unwrap();
    let org_core = EntityRef::try_new("group", 20).unwrap();
    let folder_root = EntityRef::try_new("folder", 100).unwrap();
    let folder_sub = EntityRef::try_new("folder", 101).unwrap();
    let doc = EntityRef::try_new("doc", 500).unwrap();

    let mut graph = RebacGraph::new();
    add_tuples(
        &mut graph,
        &[
            (alice, Relation::MemberOf, team_eng),
            (team_eng, Relation::MemberOf, org_core),
            (org_core, Relation::MemberOf, team_eng),
            (org_core, Relation::Editor, folder_root),
            (folder_root, Relation::ParentOf, folder_sub),
            (folder_sub, Relation::ParentOf, doc),
        ],
    );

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
fn rebac_cyclic_graphs_do_not_falsely_trigger_depth_limit() {
    let user = EntityRef::try_new("user", 1).unwrap();
    let group_a = EntityRef::try_new("group", 10).unwrap();
    let group_b = EntityRef::try_new("group", 11).unwrap();
    let folder_a = EntityRef::try_new("folder", 100).unwrap();
    let folder_b = EntityRef::try_new("folder", 101).unwrap();
    let doc = EntityRef::try_new("doc", 500).unwrap();

    let mut graph = RebacGraph::new();
    add_tuples(
        &mut graph,
        &[
            (user, Relation::MemberOf, group_a),
            (group_a, Relation::MemberOf, group_b),
            (group_b, Relation::MemberOf, group_a),
            (folder_a, Relation::ParentOf, folder_b),
            (folder_b, Relation::ParentOf, folder_a),
            (folder_b, Relation::ParentOf, doc),
        ],
    );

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
fn rebac_enforces_single_combined_hop_budget_and_depth_ceiling() {
    let user = EntityRef::try_new("user", 1).unwrap();
    let g1 = EntityRef::try_new("group", 1).unwrap();
    let g2 = EntityRef::try_new("group", 2).unwrap();
    let f1 = EntityRef::try_new("folder", 1).unwrap();
    let f2 = EntityRef::try_new("folder", 2).unwrap();
    let doc = EntityRef::try_new("doc", 1).unwrap();

    let mut graph = RebacGraph::new();
    // 2 MemberOf hops (user -> g1 -> g2) + 2 ParentOf hops (doc <- f2 <- f1) = 4 combined hops.
    graph.try_add_tuple(user, Relation::MemberOf, g1).unwrap();
    graph.try_add_tuple(g1, Relation::MemberOf, g2).unwrap();
    graph.try_add_tuple(g2, Relation::Viewer, f1).unwrap();
    graph.try_add_tuple(f1, Relation::ParentOf, f2).unwrap();
    graph.try_add_tuple(f2, Relation::ParentOf, doc).unwrap();

    // Combined 4 hops passes at max_depth = 4, fails at max_depth = 3 or 2.
    assert!(
        graph
            .check_access(user, Relation::Viewer, doc, 4)
            .expect("4 combined hops must succeed at max_depth=4")
            .is_allowed()
    );
    assert_eq!(
        graph.check_access(user, Relation::Viewer, doc, 3),
        Err(PolicyError::GraphDepthExceeded)
    );
    assert_eq!(
        graph.check_access(user, Relation::Viewer, doc, 2),
        Err(PolicyError::GraphDepthExceeded)
    );

    // Hard ceiling clamp: chain longer than MAX_TRAVERSAL_DEPTH_CEILING fails even with usize::MAX.
    let mut deep = RebacGraph::new();
    let start = EntityRef::try_new("user", 1).unwrap();
    let mut prev = start;
    for id in 1..=(MAX_TRAVERSAL_DEPTH_CEILING as u64 + 1) {
        let next = EntityRef::try_new("group", id).unwrap();
        deep.try_add_tuple(prev, Relation::MemberOf, next).unwrap();
        prev = next;
    }
    deep.try_add_tuple(prev, Relation::Viewer, doc).unwrap();
    assert_eq!(
        deep.check_access(start, Relation::Viewer, doc, usize::MAX),
        Err(PolicyError::GraphDepthExceeded)
    );
}

#[test]
fn rebac_deduplicates_tuples_enforces_capacity_and_visited_node_budget() {
    assert_eq!(
        RebacGraph::try_with_limits(0, 10).unwrap_err(),
        PolicyError::InvalidConfig
    );
    assert_eq!(
        RebacGraph::try_with_limits(10, 0).unwrap_err(),
        PolicyError::InvalidConfig
    );

    let mut capped = RebacGraph::try_with_limits(2, 16).unwrap();
    let u1 = EntityRef::try_new("user", 1).unwrap();
    let g1 = EntityRef::try_new("group", 1).unwrap();
    let g2 = EntityRef::try_new("group", 2).unwrap();
    let d1 = EntityRef::try_new("doc", 1).unwrap();

    assert_eq!(capped.try_add_tuple(u1, Relation::MemberOf, g1), Ok(true));
    // Duplicate tuple does not consume extra capacity.
    assert_eq!(capped.try_add_tuple(u1, Relation::MemberOf, g1), Ok(false));
    assert_eq!(capped.len(), 1);
    assert_eq!(capped.try_add_tuple(g1, Relation::Viewer, d1), Ok(true));
    assert_eq!(
        capped.try_add_tuple(g1, Relation::MemberOf, g2),
        Err(PolicyError::GraphCapacityExceeded)
    );

    // Visited node budget enforcement.
    let mut tiny_nodes = RebacGraph::try_with_limits(16, 3).unwrap();
    let g3 = EntityRef::try_new("group", 3).unwrap();
    add_tuples(
        &mut tiny_nodes,
        &[
            (u1, Relation::MemberOf, g1),
            (g1, Relation::MemberOf, g2),
            (g2, Relation::MemberOf, g3),
        ],
    );
    assert_eq!(
        tiny_nodes.check_access(u1, Relation::Viewer, d1, 8),
        Err(PolicyError::GraphNodeBudgetExceeded)
    );
}

#[test]
fn rebac_direct_grant_priority_structural_isolation_min_visited_and_scratch_reuse() {
    use level_06_web_security::policy::RebacScratch;

    // 1) max_visited == 1 is rejected as InvalidConfig; max_visited == 2 is accepted cleanly.
    assert_eq!(
        RebacGraph::try_with_limits(16, 1).unwrap_err(),
        PolicyError::InvalidConfig
    );
    let min_graph = RebacGraph::try_with_limits(16, 2).unwrap();
    let owner = EntityRef::try_new("user", 1).unwrap();
    let doc = EntityRef::try_new("doc", 10).unwrap();
    assert_eq!(
        min_graph.check_access(owner, Relation::Viewer, doc, 4),
        Err(PolicyError::DeniedByDefault)
    );

    // 2) Direct 0-hop Owner grant is never starved even when group fan-out exceeds max_visited.
    let mut fanout = RebacGraph::try_with_limits(64, 3).unwrap();
    for gid in 1..=20u64 {
        let g = EntityRef::try_new("group", gid).unwrap();
        fanout.try_add_tuple(owner, Relation::MemberOf, g).unwrap();
    }
    fanout.try_add_tuple(owner, Relation::Owner, doc).unwrap();
    assert!(
        fanout
            .check_access(owner, Relation::Owner, doc, 4)
            .unwrap()
            .is_allowed()
    );
    assert!(
        fanout
            .check_access(owner, Relation::Viewer, doc, 0)
            .unwrap()
            .is_allowed()
    );

    // 3) Structural edges (MemberOf / ParentOf) are isolated from grants_by_object.
    let folder = EntityRef::try_new("folder", 1).unwrap();
    let group = EntityRef::try_new("group", 100).unwrap();
    let mut structural = RebacGraph::new();
    add_tuples(
        &mut structural,
        &[
            (owner, Relation::MemberOf, group),
            (folder, Relation::ParentOf, doc),
        ],
    );
    assert_eq!(
        structural.check_access(owner, Relation::MemberOf, group, 4),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        structural.check_access(folder, Relation::ParentOf, doc, 4),
        Err(PolicyError::DeniedByDefault)
    );

    // 4) Reusable RebacScratch produces identical decisions across sequential queries.
    let mut scratch = RebacScratch::with_capacity(8);
    structural
        .try_add_tuple(group, Relation::Editor, folder)
        .unwrap();
    assert!(
        structural
            .check_access_with_scratch(owner, Relation::Viewer, doc, 2, &mut scratch)
            .unwrap()
            .is_allowed()
    );
    assert_eq!(
        structural.check_access_with_scratch(owner, Relation::Owner, doc, 2, &mut scratch),
        Err(PolicyError::DeniedByDefault)
    );
}

#[test]
fn rebac_direct_grant_o1_lookup_with_thousands_of_grants_and_structural_isolation() {
    use std::time::Instant;

    const GRANT_COUNT: u64 = 4_000;
    let doc = EntityRef::try_new("doc", 9_001).unwrap();
    let group = EntityRef::try_new("group", 9_002).unwrap();
    let folder = EntityRef::try_new("folder", 9_003).unwrap();
    let mut graph = RebacGraph::try_with_limits(8_192, 64).unwrap();

    for uid in 1..=GRANT_COUNT {
        let user = EntityRef::try_new("user", uid).unwrap();
        let rel = match uid % 3 {
            0 => Relation::Owner,
            1 => Relation::Editor,
            _ => Relation::Viewer,
        };
        graph.try_add_tuple(user, rel, doc).unwrap();
    }
    let owner_user = EntityRef::try_new("user", 3_999).unwrap();
    let editor_user = EntityRef::try_new("user", 3_997).unwrap();
    let viewer_user = EntityRef::try_new("user", 3_998).unwrap();
    let outsider = EntityRef::try_new("user", 99_999).unwrap();

    // Structural edges must remain non-direct grants even with traversal depth > 0.
    graph
        .try_add_tuple(owner_user, Relation::MemberOf, group)
        .unwrap();
    graph
        .try_add_tuple(folder, Relation::ParentOf, doc)
        .unwrap();
    assert_eq!(
        graph.check_access(owner_user, Relation::MemberOf, group, 4),
        Err(PolicyError::DeniedByDefault)
    );
    assert_eq!(
        graph.check_access(folder, Relation::ParentOf, doc, 4),
        Err(PolicyError::DeniedByDefault)
    );

    // Direct 0-hop hierarchy checks (Owner >= Editor >= Viewer) and denial for insufficient/outsider.
    for (u, rel) in [
        (owner_user, Relation::Owner),
        (owner_user, Relation::Editor),
        (owner_user, Relation::Viewer),
        (editor_user, Relation::Editor),
        (editor_user, Relation::Viewer),
        (viewer_user, Relation::Viewer),
    ] {
        assert!(graph.check_access(u, rel, doc, 0).unwrap().is_allowed());
    }
    for (u, rel) in [
        (editor_user, Relation::Owner),
        (viewer_user, Relation::Editor),
        (outsider, Relation::Viewer),
    ] {
        assert_eq!(
            graph.check_access(u, rel, doc, 4),
            Err(PolicyError::DeniedByDefault)
        );
    }

    let t0 = Instant::now();
    for i in 0..20_000u64 {
        let uid = (i % GRANT_COUNT) + 1;
        let user = EntityRef::try_new("user", uid).unwrap();
        assert!(
            graph
                .check_access(user, Relation::Viewer, doc, 0)
                .unwrap()
                .is_allowed()
        );
    }
    let elapsed = t0.elapsed();
    eprintln!("REBAC_4K_GRANTS_TIMING: direct_check_20k={elapsed:?}");
    assert!(
        elapsed.as_secs() < 1,
        "direct grant check too slow: {elapsed:?}"
    );
}
