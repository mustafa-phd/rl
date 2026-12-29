use super::*;

#[test]
fn rbac_matrix_enforces_least_privilege_and_separation_of_duties() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("policy.rs"))
        .expect("policy.rs must parse cleanly");
    ast.assert_non_exhaustive("src/policy.rs", &["DenyReason"])
        .expect("حارس #[non_exhaustive] على DenyReason");

    // Guest has zero capabilities (deny-by-default)
    for cap in [
        Capability::ReadMetrics,
        Capability::DeployService,
        Capability::RotateSecrets,
        Capability::ManagePolicies,
    ] {
        assert!(!rbac_has_capability(PolicyRole::Guest, cap));
    }

    // Operator: ReadMetrics only
    assert!(rbac_has_capability(
        PolicyRole::Operator,
        Capability::ReadMetrics
    ));
    assert!(!rbac_has_capability(
        PolicyRole::Operator,
        Capability::DeployService
    ));
    assert!(!rbac_has_capability(
        PolicyRole::Operator,
        Capability::RotateSecrets
    ));
    assert!(!rbac_has_capability(
        PolicyRole::Operator,
        Capability::ManagePolicies
    ));

    // Maintainer: ReadMetrics + DeployService
    assert!(rbac_has_capability(
        PolicyRole::Maintainer,
        Capability::ReadMetrics
    ));
    assert!(rbac_has_capability(
        PolicyRole::Maintainer,
        Capability::DeployService
    ));
    assert!(!rbac_has_capability(
        PolicyRole::Maintainer,
        Capability::RotateSecrets
    ));
    assert!(!rbac_has_capability(
        PolicyRole::Maintainer,
        Capability::ManagePolicies
    ));

    // SecurityAdmin: ReadMetrics + RotateSecrets + ManagePolicies, NOT DeployService
    assert!(rbac_has_capability(
        PolicyRole::SecurityAdmin,
        Capability::ReadMetrics
    ));
    assert!(!rbac_has_capability(
        PolicyRole::SecurityAdmin,
        Capability::DeployService
    ));
    assert!(rbac_has_capability(
        PolicyRole::SecurityAdmin,
        Capability::RotateSecrets
    ));
    assert!(rbac_has_capability(
        PolicyRole::SecurityAdmin,
        Capability::ManagePolicies
    ));
}

#[test]
fn abac_engine_enforces_tenant_clearance_mfa_network_and_precedence() {
    let subject = SubjectAttrs {
        tenant_id: 10,
        department: "secops",
        clearance: ClearanceLevel::Restricted,
        mfa_verified: true,
    };
    let resource = ResourceAttrs {
        tenant_id: 10,
        department: "secops",
        classification: ClearanceLevel::Confidential,
        archived: false,
    };
    let trusted_env = EnvAttrs {
        during_business_hours: true,
        trusted_network: true,
    };

    assert_eq!(
        evaluate_abac_policy(&subject, &resource, PolicyAction::Export, &trusted_env),
        PolicyDecision::Allow
    );

    // Cross-tenant always denied first
    let other_tenant = ResourceAttrs {
        tenant_id: 99,
        ..resource
    };
    assert_eq!(
        evaluate_abac_policy(&subject, &other_tenant, PolicyAction::Read, &trusted_env),
        PolicyDecision::Deny(DenyReason::CrossTenant)
    );

    // Insufficient clearance
    let low_clearance = SubjectAttrs {
        clearance: ClearanceLevel::Internal,
        ..subject
    };
    assert_eq!(
        evaluate_abac_policy(&low_clearance, &resource, PolicyAction::Read, &trusted_env),
        PolicyDecision::Deny(DenyReason::InsufficientClearance)
    );

    // Archived resource blocks Write but allows Read
    let archived = ResourceAttrs {
        archived: true,
        ..resource
    };
    assert_eq!(
        evaluate_abac_policy(&subject, &archived, PolicyAction::Write, &trusted_env),
        PolicyDecision::Deny(DenyReason::ArchivedResource)
    );
    assert_eq!(
        evaluate_abac_policy(&subject, &archived, PolicyAction::Read, &trusted_env),
        PolicyDecision::Allow
    );

    // Department mismatch blocks Write/Export but allows Read
    let other_dept = ResourceAttrs {
        department: "finance",
        ..resource
    };
    assert_eq!(
        evaluate_abac_policy(&subject, &other_dept, PolicyAction::Write, &trusted_env),
        PolicyDecision::Deny(DenyReason::DepartmentMismatch)
    );
    assert_eq!(
        evaluate_abac_policy(&subject, &other_dept, PolicyAction::Export, &trusted_env),
        PolicyDecision::Deny(DenyReason::DepartmentMismatch)
    );
    assert_eq!(
        evaluate_abac_policy(&subject, &other_dept, PolicyAction::Read, &trusted_env),
        PolicyDecision::Allow
    );

    // MFA required for Confidential/Restricted or Export (even on Public resource)
    let no_mfa = SubjectAttrs {
        mfa_verified: false,
        ..subject
    };
    assert_eq!(
        evaluate_abac_policy(&no_mfa, &resource, PolicyAction::Read, &trusted_env),
        PolicyDecision::Deny(DenyReason::MfaRequired)
    );
    let public_res = ResourceAttrs {
        classification: ClearanceLevel::Public,
        ..resource
    };
    assert_eq!(
        evaluate_abac_policy(&no_mfa, &public_res, PolicyAction::Export, &trusted_env),
        PolicyDecision::Deny(DenyReason::MfaRequired)
    );

    // Untrusted network blocks Export and Restricted Read/Write
    let untrusted = EnvAttrs {
        trusted_network: false,
        ..trusted_env
    };
    assert_eq!(
        evaluate_abac_policy(&subject, &resource, PolicyAction::Export, &untrusted),
        PolicyDecision::Deny(DenyReason::UntrustedNetwork)
    );

    // Restricted resources require trusted network for Read/Write and business hours for Export
    let restricted = ResourceAttrs {
        classification: ClearanceLevel::Restricted,
        ..resource
    };
    assert_eq!(
        evaluate_abac_policy(&subject, &restricted, PolicyAction::Read, &untrusted),
        PolicyDecision::Deny(DenyReason::UntrustedNetwork)
    );
    assert_eq!(
        evaluate_abac_policy(&subject, &restricted, PolicyAction::Write, &untrusted),
        PolicyDecision::Deny(DenyReason::UntrustedNetwork)
    );
    let after_hours = EnvAttrs {
        during_business_hours: false,
        trusted_network: true,
    };
    assert_eq!(
        evaluate_abac_policy(&subject, &restricted, PolicyAction::Export, &after_hours),
        PolicyDecision::Deny(DenyReason::OutsideBusinessHours)
    );
}

#[test]
fn rebac_traversal_handles_groups_hierarchy_cycles_and_depth_limit() {
    let tuples = [
        RelationTuple {
            subject: "user:alice",
            relation: Relation::Member,
            object: "group:eng",
        },
        RelationTuple {
            subject: "group:eng",
            relation: Relation::Editor,
            object: "folder:specs",
        },
        RelationTuple {
            subject: "folder:specs",
            relation: Relation::Parent,
            object: "doc:design",
        },
        RelationTuple {
            subject: "user:bob",
            relation: Relation::Owner,
            object: "doc:private",
        },
    ];

    // Direct owner implies editor and viewer, including at max_depth == 0
    assert_eq!(
        rebac_check_access(&tuples, "user:bob", Relation::Viewer, "doc:private", 0),
        Ok(true)
    );
    assert_eq!(
        rebac_check_access(&tuples, "user:bob", Relation::Viewer, "doc:private", 4),
        Ok(true)
    );
    assert_eq!(
        rebac_check_access(&tuples, "user:alice", Relation::Viewer, "doc:private", 4),
        Ok(false)
    );

    // Group membership + folder parent inheritance
    assert_eq!(
        rebac_check_access(&tuples, "user:alice", Relation::Viewer, "doc:design", 4),
        Ok(true)
    );
    assert_eq!(
        rebac_check_access(&tuples, "user:alice", Relation::Owner, "doc:design", 4),
        Ok(false)
    );

    // Multi-hop transitive Member and Parent paths
    let multi_hop = [
        RelationTuple {
            subject: "user:carol",
            relation: Relation::Member,
            object: "group:sub",
        },
        RelationTuple {
            subject: "group:sub",
            relation: Relation::Member,
            object: "group:eng",
        },
        RelationTuple {
            subject: "group:eng",
            relation: Relation::Editor,
            object: "folder:root",
        },
        RelationTuple {
            subject: "folder:root",
            relation: Relation::Parent,
            object: "folder:specs",
        },
        RelationTuple {
            subject: "folder:specs",
            relation: Relation::Parent,
            object: "doc:design",
        },
    ];
    assert_eq!(
        rebac_check_access(&multi_hop, "user:carol", Relation::Viewer, "doc:design", 4),
        Ok(true)
    );
    assert_eq!(
        rebac_check_access(&multi_hop, "user:carol", Relation::Viewer, "doc:design", 1),
        Err(DenyReason::TraversalDepthExceeded)
    );

    // Depth bound enforcement
    assert_eq!(
        rebac_check_access(&tuples, "user:alice", Relation::Viewer, "doc:design", 0),
        Err(DenyReason::TraversalDepthExceeded)
    );

    // Cyclic graph must terminate without infinite recursion
    let cyclic = [
        RelationTuple {
            subject: "group:a",
            relation: Relation::Member,
            object: "group:b",
        },
        RelationTuple {
            subject: "group:b",
            relation: Relation::Member,
            object: "group:a",
        },
        RelationTuple {
            subject: "user:eve",
            relation: Relation::Member,
            object: "group:a",
        },
    ];
    assert_eq!(
        rebac_check_access(&cyclic, "user:eve", Relation::Viewer, "doc:secret", 8),
        Ok(false)
    );
}
