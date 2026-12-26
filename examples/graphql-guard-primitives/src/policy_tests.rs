use super::*;
use stack_buf_primitives::INLINE_LABEL_CAP;

#[test]
fn inline_label_handles_exact_qualified_and_utf8_truncation_without_heap() {
    let exact = InlineLabel::from("FragA");
    assert_eq!(exact.as_str(), "FragA");
    assert!(!exact.is_truncated());
    assert_eq!(exact, "FragA");
    assert_eq!(exact.to_string(), "FragA");

    let qualified = InlineLabel::from_qualified("User", '.', "ssn");
    assert_eq!(qualified, InlineLabel::from("User.ssn"));
    assert!(!qualified.is_truncated());
    assert_eq!(qualified.to_string(), "User.ssn");

    // Multi-byte UTF-8 boundary safety beyond 64 bytes
    let long_utf8 = "مقطع_".repeat(20);
    let trunc = InlineLabel::from_str_trunc(&long_utf8);
    assert!(trunc.is_truncated());
    assert!(trunc.as_str().len() <= INLINE_LABEL_CAP);
    assert!(trunc.to_string().ends_with("..."));

    let long_qualified = InlineLabel::from_qualified(&"A".repeat(36), '.', &"B".repeat(20));
    assert!(long_qualified.is_truncated());
    assert_eq!(long_qualified.as_str().len(), INLINE_LABEL_CAP);
    assert!(long_qualified.as_str().starts_with(&"A".repeat(36)));
    assert!(long_qualified.as_str().contains('.'));
}

#[test]
fn graphql_guard_error_is_copy_and_classifies_domains() {
    use rl_test_utils::assert_copy;
    assert_copy::<GraphQlGuardError>();
    assert_copy::<InlineLabel>();

    let cyc = GraphQlGuardError::CyclicFragment("FragCycle".into());
    assert_eq!(cyc.domain(), GraphQlErrorDomain::FragmentGraph);
    assert!(cyc.is_dos_rejection());
    assert_eq!(
        cyc.to_string(),
        "GraphQL cyclic fragment spread detected involving 'FragCycle'"
    );

    let scope_err = GraphQlGuardError::FieldScopeUnauthorized {
        field: InlineLabel::from_qualified("User", '.', "ssn"),
        required_scope: "pii:read".into(),
    };
    assert_eq!(scope_err.domain(), GraphQlErrorDomain::FieldAuthz);
    assert!(!scope_err.is_dos_rejection());
    assert_eq!(
        scope_err.to_string(),
        "GraphQL field 'User.ssn' requires scope 'pii:read'"
    );

    assert_eq!(
        GraphQlGuardError::DepthExceeded { depth: 7, max: 6 }.domain(),
        GraphQlErrorDomain::QueryBudget
    );
    assert!(GraphQlGuardError::DepthExceeded { depth: 7, max: 6 }.is_dos_rejection());
    assert_eq!(
        GraphQlGuardError::SessionCapacityExceeded.domain(),
        GraphQlErrorDomain::SessionRegistry
    );
    assert!(GraphQlGuardError::SessionCapacityExceeded.is_dos_rejection());

    for pre_budget_err in [
        GraphQlGuardError::QueryTooLarge {
            bytes: 40_000,
            max: 32_768,
        },
        GraphQlGuardError::TokenLimitExceeded {
            tokens: 5_000,
            max: 4_096,
        },
        GraphQlGuardError::ParenDepthExceeded { depth: 17, max: 16 },
        GraphQlGuardError::OperationLimitExceeded {
            operations: 9,
            max: 8,
        },
        GraphQlGuardError::FragmentLimitExceeded {
            fragments: 129,
            max: 128,
        },
    ] {
        assert_eq!(pre_budget_err.domain(), GraphQlErrorDomain::QueryBudget);
        assert!(pre_budget_err.is_dos_rejection());
    }
}

#[test]
fn graphql_guard_policy_builders_enforce_safe_bounds_and_defaults() {
    let prod = GraphQlGuardPolicy::production();
    assert_eq!(prod, GraphQlGuardPolicy::default());
    assert_eq!(prod.introspection(), IntrospectionPolicy::Disabled);
    assert_eq!(prod.field_suggestions(), FieldSuggestionPolicy::Redact);

    // Zero and above-ceiling values (including usize::MAX) are rejected.
    assert!(prod.try_with_max_query_bytes(0).is_err());
    assert!(
        prod.try_with_max_query_bytes(GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES + 1)
            .is_err()
    );
    assert!(prod.try_with_max_query_bytes(usize::MAX).is_err());
    assert!(prod.try_with_max_tokens(0).is_err());
    assert!(
        prod.try_with_max_tokens(GraphQlGuardPolicy::MAX_ALLOWED_TOKENS + 1)
            .is_err()
    );
    assert!(prod.try_with_max_paren_depth(0).is_err());
    assert!(
        prod.try_with_max_paren_depth(GraphQlGuardPolicy::MAX_ALLOWED_PAREN_DEPTH + 1)
            .is_err()
    );
    assert!(prod.try_with_max_operations(0).is_err());
    assert!(
        prod.try_with_max_operations(GraphQlGuardPolicy::MAX_ALLOWED_OPERATIONS + 1)
            .is_err()
    );
    assert!(prod.try_with_max_fragments(0).is_err());
    assert!(
        prod.try_with_max_fragments(GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENTS + 1)
            .is_err()
    );
    assert!(prod.try_with_max_depth(0).is_err());
    assert!(
        prod.try_with_max_depth(GraphQlGuardPolicy::MAX_ALLOWED_DEPTH + 1)
            .is_err()
    );
    assert!(prod.try_with_max_aliases(0).is_err());
    assert!(
        prod.try_with_max_aliases(GraphQlGuardPolicy::MAX_ALLOWED_ALIASES + 1)
            .is_err()
    );
    assert!(prod.try_with_max_cost(0).is_err());
    assert!(
        prod.try_with_max_cost(GraphQlGuardPolicy::MAX_ALLOWED_COST + 1)
            .is_err()
    );
    assert!(prod.try_with_max_batch_size(0).is_err());
    assert!(
        prod.try_with_max_batch_size(GraphQlGuardPolicy::MAX_ALLOWED_BATCH_SIZE + 1)
            .is_err()
    );
    assert!(prod.try_with_max_fragment_expansions(0).is_err());
    assert!(
        prod.try_with_max_fragment_expansions(
            GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENT_EXPANSIONS + 1
        )
        .is_err()
    );

    // Exact lower and upper boundaries succeed.
    let max_policy = prod
        .try_with_max_query_bytes(GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES)
        .unwrap()
        .try_with_max_tokens(GraphQlGuardPolicy::MAX_ALLOWED_TOKENS)
        .unwrap()
        .try_with_max_paren_depth(GraphQlGuardPolicy::MAX_ALLOWED_PAREN_DEPTH)
        .unwrap()
        .try_with_max_operations(GraphQlGuardPolicy::MAX_ALLOWED_OPERATIONS)
        .unwrap()
        .try_with_max_fragments(GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENTS)
        .unwrap()
        .try_with_max_depth(GraphQlGuardPolicy::MAX_ALLOWED_DEPTH)
        .unwrap()
        .try_with_max_aliases(GraphQlGuardPolicy::MAX_ALLOWED_ALIASES)
        .unwrap()
        .try_with_max_cost(GraphQlGuardPolicy::MAX_ALLOWED_COST)
        .unwrap()
        .try_with_max_batch_size(GraphQlGuardPolicy::MAX_ALLOWED_BATCH_SIZE)
        .unwrap()
        .try_with_max_fragment_expansions(GraphQlGuardPolicy::MAX_ALLOWED_FRAGMENT_EXPANSIONS)
        .unwrap()
        .with_dev_introspection(IntrospectionPolicy::Enabled)
        .with_dev_field_suggestions(FieldSuggestionPolicy::Allow);

    assert_eq!(
        max_policy.max_query_bytes(),
        GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES
    );
    assert_eq!(
        max_policy.max_depth(),
        GraphQlGuardPolicy::MAX_ALLOWED_DEPTH
    );
    assert_eq!(max_policy.introspection(), IntrospectionPolicy::Enabled);
    assert_eq!(max_policy.field_suggestions(), FieldSuggestionPolicy::Allow);
}
