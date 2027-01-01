use super::*;

#[test]
fn field_authz_policy_enforces_typed_actor_context_owner_and_scopes() {
    let mut policy = FieldAuthzPolicy::new();
    policy.register("User", "name", FieldAuthzRule::Public);
    policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
    policy.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);
    policy.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

    let mut issuer = AuthIssuer::try_new().unwrap();
    issuer
        .register_session("tok-alice", ("user-alice", ActorRole::Member))
        .unwrap();
    issuer
        .register_session("tok-bob", ("user-bob", ActorRole::Member))
        .unwrap();
    issuer
        .register_session("tok-admin", ("admin-root", ActorRole::Admin))
        .unwrap();
    issuer
        .register_session(
            "tok-pii",
            ("user-pii", ActorRole::Member, ["profile:read", "pii:read"]),
        )
        .unwrap();

    // Fail-closed issuer rejects empty/whitespace IDs/tokens/scopes, Anonymous role, and duplicates
    assert_eq!(
        issuer.register_session("tok-empty-id", ("", ActorRole::Member)),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.register_session("tok-blank-id", ("   ", ActorRole::Admin)),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.register_session("   ", ("user-alice", ActorRole::Member)),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.register_session("tok-anon", ("user-alice", ActorRole::Anonymous)),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.register_session("tok-alice", ("user-other", ActorRole::Admin)),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.register_session("tok-empty-scope", ("user-s", ActorRole::Member, [""])),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.register_session(
            "tok-blank-scope",
            ("user-s", ActorRole::Member, ["pii:read", " \t "]),
        ),
        Err(GraphQlGuardError::FieldUnauthorized)
    );

    let anon = ActorContext::anonymous();
    let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
    let bob = ActorContext::authenticate("tok-bob", &issuer).unwrap();
    let admin = ActorContext::authenticate("tok-admin", &issuer).unwrap();
    let pii_reader = ActorContext::authenticate("tok-pii", &issuer).unwrap();

    assert_eq!(anon.actor_id(), None);
    assert_eq!(anon.role(), ActorRole::Anonymous);
    assert!(anon.scopes().is_empty());
    assert!(!anon.has_scope("pii:read"));
    assert_eq!(alice.actor_id(), Some("user-alice"));
    assert_eq!(alice.role(), ActorRole::Member);
    assert!(alice.scopes().is_empty());
    assert!(!alice.has_scope("pii:read"));
    assert_eq!(admin.role(), ActorRole::Admin);
    assert_eq!(pii_reader.scopes(), &["profile:read", "pii:read"]);
    assert!(pii_reader.has_scope("pii:read"));
    assert!(!pii_reader.has_scope(""));
    assert!(!pii_reader.has_scope("   "));

    // Public field allows anonymous, member, and admin
    assert!(
        policy
            .authorize_field("User", "name", &anon, Some("user-alice"))
            .is_ok()
    );
    assert!(policy.authorize_field("User", "name", &bob, None).is_ok());

    // OwnerOrAdmin computes ownership internally instead of trusting caller booleans
    assert!(
        policy
            .authorize_field("User", "salary", &alice, Some("user-alice"))
            .is_ok()
    );
    assert!(
        policy
            .authorize_field("User", "salary", &admin, Some("user-alice"))
            .is_ok()
    );
    assert_eq!(
        policy.authorize_field("User", "salary", &bob, Some("user-alice")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        policy.authorize_field("User", "salary", &anon, Some("user-alice")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        policy.authorize_field("User", "salary", &alice, None),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        policy.authorize_field("User", "salary", &alice, Some("   ")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );

    // AdminOnly rejects owners who are not admins
    assert_eq!(
        policy.authorize_field("Admin", "auditLogs", &alice, Some("user-alice")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert!(
        policy
            .authorize_field("Admin", "auditLogs", &admin, None)
            .is_ok()
    );
}

#[test]
fn field_authz_policy_enforces_required_scopes_unregistered_fields_and_redaction() {
    let mut policy = FieldAuthzPolicy::new();
    policy.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

    let mut issuer = AuthIssuer::try_new().unwrap();
    issuer
        .register_session("tok-alice", ("user-alice", ActorRole::Member))
        .unwrap();
    issuer
        .register_session("tok-admin", ("admin-root", ActorRole::Admin))
        .unwrap();
    issuer
        .register_session(
            "tok-pii",
            ("user-pii", ActorRole::Member, ["profile:read", "pii:read"]),
        )
        .unwrap();

    let anon = ActorContext::anonymous();
    let alice = ActorContext::authenticate("tok-alice", &issuer).unwrap();
    let admin = ActorContext::authenticate("tok-admin", &issuer).unwrap();
    let pii_reader = ActorContext::authenticate("tok-pii", &issuer).unwrap();

    // RequiredScope checks sealed server-issued scopes bound inside ActorContext
    assert_eq!(
        policy.authorize_field("User", "ssn", &alice, Some("user-alice")),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        policy.authorize_field("User", "ssn", &admin, Some("admin-root")),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        policy.authorize_field("User", "ssn", &pii_reader, Some("user-pii")),
        Ok(())
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &alice),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &pii_reader),
        Ok(())
    );

    // Unregistered field fails closed even for admins
    assert_eq!(
        policy.authorize_field("User", "unregisteredSecret", &admin, Some("admin-root")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );

    // Fail-closed authentication rejects unknown/empty tokens and redacts Debug output
    assert_eq!(
        ActorContext::authenticate("forged-token", &issuer),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        ActorContext::authenticate("   ", &issuer),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert!(!format!("{issuer:?}").contains("tok-alice"));
    assert!(!format!("{issuer:?}").contains("tok-pii"));

    // RequiredScope and require_field_scope strictly reject Anonymous callers
    assert_eq!(
        policy.authorize_field("User", "ssn", &anon, None),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &anon),
        Err(GraphQlGuardError::FieldUnauthorized)
    );

    // RequiredScope and require_field_scope reject empty or whitespace-only required scopes
    policy.register("User", "emptyScope", FieldAuthzRule::RequiredScope(""));
    policy.register("User", "blankScope", FieldAuthzRule::RequiredScope("   "));
    assert_eq!(
        policy.authorize_field("User", "emptyScope", &pii_reader, None),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.emptyScope".into(),
            required_scope: "".into(),
        })
    );
    assert_eq!(
        policy.authorize_field("User", "blankScope", &pii_reader, None),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.blankScope".into(),
            required_scope: "   ".into(),
        })
    );
    assert_eq!(
        require_field_scope("User.ssn", "", &pii_reader),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "".into(),
        })
    );
    assert_eq!(
        require_field_scope("User.ssn", " \t ", &pii_reader),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: " \t ".into(),
        })
    );
}

#[test]
fn graphql_session_registry_error_mapping_and_traits_are_preserved() {
    use session_primitives::SessionRegistryError;

    rl_test_utils::assert_send_sync::<AuthIssuer>();
    rl_test_utils::assert_zeroize_on_drop::<AuthIssuer>();
    assert_eq!(
        DEFAULT_MAX_SESSIONS,
        session_primitives::DEFAULT_MAX_SESSIONS
    );
    assert_eq!(
        DEFAULT_SESSION_TTL_SECS,
        session_primitives::DEFAULT_SESSION_TTL_SECS
    );

    assert_eq!(
        GraphQlGuardError::from(SessionRegistryError::InvalidTtl),
        GraphQlGuardError::InvalidSessionTtl
    );
    assert_eq!(
        GraphQlGuardError::from(SessionRegistryError::CapacityExceeded),
        GraphQlGuardError::SessionCapacityExceeded
    );
    assert_eq!(
        GraphQlGuardError::from(SessionRegistryError::RngUnavailable),
        GraphQlGuardError::RngUnavailable
    );
    assert_eq!(
        GraphQlGuardError::from(SessionRegistryError::EmptyToken),
        GraphQlGuardError::FieldUnauthorized
    );
    assert_eq!(
        GraphQlGuardError::from(SessionRegistryError::DuplicateToken),
        GraphQlGuardError::FieldUnauthorized
    );
    assert_eq!(
        GraphQlGuardError::from(SessionRegistryError::ClockUnavailable),
        GraphQlGuardError::FieldUnauthorized
    );
}

#[test]
fn actor_context_authenticate_at_and_authenticate_enforce_session_ttl() {
    let mut issuer = AuthIssuer::try_with_capacity(4, 60).unwrap();
    issuer
        .register_session_at(
            "tok-gql-expiring",
            ("user-alice", ActorRole::Member, ["pii:read"]),
            1_000,
            60,
        )
        .unwrap();

    let live = ActorContext::authenticate_at("tok-gql-expiring", &issuer, 1_059).unwrap();
    assert_eq!(live.actor_id(), Some("user-alice"));
    assert_eq!(live.role(), ActorRole::Member);
    assert!(live.has_scope("pii:read"));

    assert_eq!(
        ActorContext::authenticate_at("tok-gql-expiring", &issuer, 1_060),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        ActorContext::authenticate("tok-gql-expiring", &issuer),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
}

#[test]
fn actor_context_authenticate_at_read_only_preserves_watermark_while_prune_blocks_rollback() {
    let mut issuer = AuthIssuer::try_with_capacity(4, 60).unwrap();
    issuer
        .register_session_at(
            "tok-gql-rollback",
            ("user-alice", ActorRole::Member, ["pii:read"]),
            1_000,
            60,
        )
        .unwrap();

    // Read-only verify at expiry boundary fails closed WITHOUT mutating the watermark.
    assert_eq!(
        ActorContext::authenticate_at("tok-gql-rollback", &issuer, 1_060),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert!(ActorContext::authenticate_at("tok-gql-rollback", &issuer, 1_059).is_ok());

    // Explicit maintenance prune at 1_060 advances the watermark and blocks rollback revival.
    assert_eq!(issuer.prune_expired_sessions(1_060), 1);
    assert_eq!(
        ActorContext::authenticate_at("tok-gql-rollback", &issuer, 1_059),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        issuer.verify_session_at("tok-gql-rollback", 1_010),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
}

#[test]
fn field_authz_policy_enforces_max_rules_fail_closed() {
    let default_policy = FieldAuthzPolicy::new();
    assert_eq!(default_policy.max_rules(), DEFAULT_MAX_AUTHZ_RULES);
    assert!(default_policy.is_empty());

    let mut policy = FieldAuthzPolicy::with_max_rules(2);
    assert_eq!(policy.max_rules(), 2);
    assert_eq!(
        policy.try_register("User", "name", FieldAuthzRule::Public),
        Ok(())
    );
    assert_eq!(
        policy.try_register("User", "salary", FieldAuthzRule::OwnerOrAdmin),
        Ok(())
    );
    assert_eq!(policy.len(), 2);

    // Updating an existing rule succeeds at capacity.
    assert_eq!(
        policy.try_register("User", "salary", FieldAuthzRule::AdminOnly),
        Ok(())
    );
    assert_eq!(policy.len(), 2);

    // Registering a new rule beyond capacity fails closed.
    let err = policy
        .try_register("User", "ssn", FieldAuthzRule::AdminOnly)
        .unwrap_err();
    assert_eq!(err, GraphQlGuardError::AuthzRuleLimitExceeded { max: 2 });
    assert_eq!(err.domain(), crate::GraphQlErrorDomain::FieldAuthz);
    assert!(err.is_dos_rejection());
    assert_eq!(policy.len(), 2);

    // Infallible register also respects max_rules without growing past capacity.
    policy.register("User", "taxId", FieldAuthzRule::Public);
    assert_eq!(policy.len(), 2);
    assert_eq!(
        policy.authorize_field("User", "taxId", &ActorContext::anonymous(), None),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
}
