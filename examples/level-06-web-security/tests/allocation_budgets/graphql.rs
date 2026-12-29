use std::collections::HashMap;

use level_06_web_security::protocol::{
    ActorContext, ActorRole, AuthIssuer as GraphQlAuthIssuer, FieldAuthzPolicy, FieldAuthzRule,
    FieldSuggestionPolicy, GraphQlGuardError, GraphQlGuardPolicy, check_graphql_budget,
    detect_cyclic_fragments, require_field_scope, sanitize_graphql_error, validate_fragment_graph,
    validate_graphql_document, validate_graphql_document_with_variables,
};
use rl_alloc_counter::assert_zero_allocs;

use super::ALLOC;

fn standard_graphql_policy() -> GraphQlGuardPolicy {
    GraphQlGuardPolicy::production()
        .try_with_max_depth(8)
        .unwrap()
        .try_with_max_aliases(32)
        .unwrap()
        .try_with_max_cost(512)
        .unwrap()
        .try_with_max_batch_size(10)
        .unwrap()
}

fn assert_graphql_document_and_fragment_zero_allocs(policy: &GraphQlGuardPolicy) {
    let small_query = "query GetUser { user { id name } }";
    let large_query = "\
        query GetWorkspaceOverview { \
            user { \
                id name email avatar bio locale timezone role status \
                a1: id a2: name a3: email a4: avatar a5: bio a6: locale \
                a7: timezone a8: role a9: status a10: id a11: name a12: email \
                profile { headline company website github twitter location } \
                settings { theme density language notifications digest alerts } \
            } \
        }";

    let small_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document (simple query via stack-backed buffers)",
        || validate_graphql_document(small_query, policy),
    );
    assert!(small_rep.is_ok());

    let large_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document (40+ identifiers and aliases within inline token budget)",
        || validate_graphql_document(large_query, policy),
    );
    assert!(large_rep.is_ok());

    let frag_small = "\
        query ListItems($limit: Int = 5) { \
            items(first: $limit) { ...ItemFields } \
        } \
        fragment ItemFields on Item { id title }";
    let frag_large = "\
        query ListItems($limit: Int = 5) { \
            items(first: $limit) { ...ItemFields } \
        } \
        fragment ItemFields on Item { \
            id title sku price currency stock category brand weight width height depth \
            f1: id f2: title f3: sku f4: price f5: currency f6: stock \
        }";
    let runtime_vars: HashMap<String, usize> = HashMap::from([("limit".to_string(), 4)]);

    let frag_small_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (single-pass fragment & variable)",
        || validate_graphql_document_with_variables(frag_small, &runtime_vars, policy),
    );
    assert!(frag_small_rep.is_ok());

    let frag_large_rep = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (large fragment & variable)",
        || validate_graphql_document_with_variables(frag_large, &runtime_vars, policy),
    );
    assert!(frag_large_rep.is_ok());

    // check_graphql_budget must scan identifiers and reject introspection with zero heap allocations.
    let budget_ok = assert_zero_allocs(&ALLOC, "check_graphql_budget (valid query)", || {
        check_graphql_budget(large_query, policy)
    });
    assert!(budget_ok.is_ok());

    let budget_introspect = assert_zero_allocs(
        &ALLOC,
        "check_graphql_budget (introspection rejection)",
        || check_graphql_budget("query { __schema { types { name } } }", policy),
    );
    assert_eq!(
        budget_introspect,
        Err(GraphQlGuardError::IntrospectionDisabled)
    );

    // Flat arenas + borrowed &str variable map: typical query with variable multipliers & multiple spreads -> 0 allocs.
    let borrowed_vars: HashMap<&str, usize> = HashMap::from([("n", 3), ("m", 2)]);
    let flat_arena_query = "\
        query Multi($n: Int = 2, $m: Int = 2) { \
            items(first: $n) { ...F1 ...F2 ...F3 } \
        } \
        fragment F1 on Item { id tags(limit: $m) } \
        fragment F2 on Item { title } \
        fragment F3 on Item { price }";
    let flat_res = assert_zero_allocs(
        &ALLOC,
        "validate_graphql_document_with_variables (flat arena + borrowed &str vars)",
        || validate_graphql_document_with_variables(flat_arena_query, &borrowed_vars, policy),
    );
    assert!(flat_res.is_ok());
}

fn assert_graphql_rejection_and_cap_zero_allocs() {
    // DoS-resistant zero-alloc error paths on validate_graphql_document:
    let strict_policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(3)
        .unwrap()
        .try_with_max_cost(20)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap()
        .try_with_max_fragment_expansions(64)
        .unwrap();

    // 1) Deep nesting rejection -> 0 heap allocations
    let deep_res = assert_zero_allocs(&ALLOC, "graphql deep nesting rejection", || {
        validate_graphql_document("query { a { b { c { d { e } } } } }", &strict_policy)
    });
    assert_eq!(
        deep_res,
        Err(GraphQlGuardError::DepthExceeded { depth: 5, max: 4 })
    );

    // 2) Alias abuse rejection -> 0 heap allocations
    let alias_res = assert_zero_allocs(&ALLOC, "graphql alias abuse rejection", || {
        validate_graphql_document("query { a1: id a2: id a3: id a4: id }", &strict_policy)
    });
    assert_eq!(
        alias_res,
        Err(GraphQlGuardError::AliasLimitExceeded { aliases: 4, max: 3 })
    );

    // 3) Cost/complexity abuse rejection -> 0 heap allocations
    let cost_res = assert_zero_allocs(&ALLOC, "graphql complexity/cost abuse rejection", || {
        validate_graphql_document(
            "query { orders(first: 25) { id total status } }",
            &strict_policy,
        )
    });
    assert_eq!(
        cost_res,
        Err(GraphQlGuardError::CostExceeded { cost: 76, max: 20 })
    );

    // 4) Cyclic fragment document rejection (referenced & unreferenced) -> 0 heap allocations
    let cyclic_doc =
        "query { user { ...A } } fragment A on User { id ...B } fragment B on User { name ...A }";
    let cyclic_res = assert_zero_allocs(&ALLOC, "graphql cyclic fragment rejection", || {
        validate_graphql_document(cyclic_doc, &strict_policy)
    });
    assert!(matches!(
        cyclic_res,
        Err(GraphQlGuardError::CyclicFragment(_))
    ));

    let unref_cyclic_doc =
        "query { viewer { id } } fragment X on User { ...Y } fragment Y on User { ...X }";
    let unref_res = assert_zero_allocs(
        &ALLOC,
        "graphql unreferenced cyclic fragment rejection",
        || validate_graphql_document(unref_cyclic_doc, &strict_policy),
    );
    assert!(matches!(
        unref_res,
        Err(GraphQlGuardError::CyclicFragment(_))
    ));

    // 5) Pre-budget caps (bytes, tokens, parens, operations, fragments) reject with 0 heap allocations
    let cap_policy = GraphQlGuardPolicy::production()
        .try_with_max_query_bytes(64)
        .unwrap()
        .try_with_max_tokens(10)
        .unwrap()
        .try_with_max_paren_depth(3)
        .unwrap()
        .try_with_max_operations(2)
        .unwrap()
        .try_with_max_fragments(2)
        .unwrap();
    let bytes_res = assert_zero_allocs(&ALLOC, "graphql max_query_bytes rejection", || {
        validate_graphql_document(
            "query VeryLongOperationName { viewer { id name email bio locale timezone } }",
            &cap_policy,
        )
    });
    assert!(matches!(
        bytes_res,
        Err(GraphQlGuardError::QueryTooLarge { .. })
    ));

    let tok_res = assert_zero_allocs(&ALLOC, "graphql max_tokens rejection", || {
        validate_graphql_document("query { a b c d e f g h i j }", &cap_policy)
    });
    assert!(matches!(
        tok_res,
        Err(GraphQlGuardError::TokenLimitExceeded { .. })
    ));

    let paren_res = assert_zero_allocs(&ALLOC, "graphql max_paren_depth rejection", || {
        validate_graphql_document("query { a((((1)))) }", &cap_policy)
    });
    assert!(matches!(
        paren_res,
        Err(GraphQlGuardError::ParenDepthExceeded { .. })
    ));
}

fn assert_graphql_fragment_graph_and_authz_zero_allocs() {
    // Standalone fragment graph cycle & diamond-bomb rejection -> 0 heap allocations.
    let cyclic_graph: HashMap<&str, &[&str]> =
        HashMap::from([("FragA", &["FragB"][..]), ("FragB", &["FragA"][..])]);
    let graph_cyc_res = assert_zero_allocs(
        &ALLOC,
        "detect_cyclic_fragments (small cyclic graph)",
        || detect_cyclic_fragments(&cyclic_graph),
    );
    assert!(matches!(
        graph_cyc_res,
        Err(GraphQlGuardError::CyclicFragment(_))
    ));

    let diamond_names: Vec<String> = (0..=15).map(|i| format!("D{i}")).collect();
    let mut diamond_graph: HashMap<&str, Vec<&str>> = HashMap::with_capacity(16);
    for level in 0..15 {
        let next = diamond_names[level + 1].as_str();
        diamond_graph.insert(diamond_names[level].as_str(), vec![next, next]);
    }
    diamond_graph.insert(diamond_names[15].as_str(), vec![]);
    let diamond_res = assert_zero_allocs(
        &ALLOC,
        "validate_fragment_graph (diamond-bomb rejection)",
        || validate_fragment_graph(&diamond_graph, 1_000),
    );
    assert!(matches!(
        diamond_res,
        Err(GraphQlGuardError::FragmentExpansionExceeded {
            expanded,
            max: 1_000
        }) if expanded > 1_000
    ));

    // Field-scope authorization denial -> 0 heap allocations (InlineLabel instead of String).
    let mut gql_issuer = GraphQlAuthIssuer::try_new().unwrap();
    gql_issuer
        .register_session("tok-member-no-pii", ("user-42", ActorRole::Member))
        .unwrap();
    let member = ActorContext::authenticate("tok-member-no-pii", &gql_issuer).unwrap();
    let mut authz = FieldAuthzPolicy::new();
    authz.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

    let authz_res = assert_zero_allocs(
        &ALLOC,
        "FieldAuthzPolicy::authorize_field scope denial",
        || authz.authorize_field("User", "ssn", &member, Some("user-42")),
    );
    assert_eq!(
        authz_res,
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );

    let scope_res = assert_zero_allocs(&ALLOC, "require_field_scope denial", || {
        require_field_scope("User.ssn", "pii:read", &member)
    });
    assert_eq!(
        scope_res,
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
}

pub(crate) fn assert_graphql_zero_per_identifier_allocs() {
    let policy = standard_graphql_policy();
    assert_graphql_document_and_fragment_zero_allocs(&policy);
    assert_graphql_rejection_and_cap_zero_allocs();
    assert_graphql_fragment_graph_and_authz_zero_allocs();
}

pub(crate) fn assert_sanitize_graphql_error_zero_allocs() {
    let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
    let clean = r#"Variable "$id" of required type "ID!" was not provided."#;

    let allowed_out = assert_zero_allocs(&ALLOC, "sanitize_graphql_error (allowed)", || {
        sanitize_graphql_error(leaked, FieldSuggestionPolicy::Allow)
    });
    assert_eq!(allowed_out, leaked);

    let unchanged_out = assert_zero_allocs(&ALLOC, "sanitize_graphql_error (unchanged)", || {
        sanitize_graphql_error(clean, FieldSuggestionPolicy::Redact)
    });
    assert_eq!(unchanged_out, clean);

    let redacted_out = assert_zero_allocs(&ALLOC, "sanitize_graphql_error (redacted)", || {
        sanitize_graphql_error(leaked, FieldSuggestionPolicy::Redact)
    });
    assert_eq!(
        redacted_out,
        r#"Cannot query field "salry" on type "User"."#
    );
}
