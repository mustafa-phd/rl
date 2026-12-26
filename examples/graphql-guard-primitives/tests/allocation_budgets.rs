#![forbid(unsafe_code)]

use graphql_guard_primitives::{
    FieldSuggestionPolicy, GraphQlGuardPolicy, check_graphql_budget, sanitize_graphql_error,
    validate_graphql_batch, validate_graphql_document,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn graphql_guard_primitives_zero_allocation_budgets() {
    let policy = GraphQlGuardPolicy::default();

    let sanitized = ALLOC.assert_zero_allocs("sanitize_graphql_error(redact)", || {
        sanitize_graphql_error(
            "Cannot query field \"usr\". Did you mean \"user\"?",
            FieldSuggestionPolicy::Redact,
        )
    });
    assert_eq!(sanitized, "Cannot query field \"usr\".");

    let batch_err = ALLOC
        .assert_zero_allocs("validate_graphql_batch(oversized)", || {
            validate_graphql_batch(policy.max_batch_size() + 1, &policy)
        })
        .unwrap_err();
    assert!(!batch_err.to_string().is_empty());

    let introspect_err = ALLOC
        .assert_zero_allocs("check_graphql_budget(introspection)", || {
            check_graphql_budget("query { __schema { types { name } } }", &policy)
        })
        .unwrap_err();
    assert!(!introspect_err.to_string().is_empty());

    let valid_doc = ALLOC
        .assert_zero_allocs("validate_graphql_document(simple query)", || {
            validate_graphql_document("query { user { id name } }", &policy)
        })
        .expect("simple query must pass");
    assert!(valid_doc.max_depth_seen >= 2);

    let cycle_err = ALLOC
        .assert_zero_allocs("validate_graphql_document(cyclic fragment)", || {
            validate_graphql_document(
                "query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }",
                &policy,
            )
        })
        .unwrap_err();
    assert!(!cycle_err.to_string().is_empty());
}
