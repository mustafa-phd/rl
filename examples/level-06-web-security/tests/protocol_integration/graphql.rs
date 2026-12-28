use super::*;

fn assert_graphql_document_and_redaction_rules(policy: &GraphQlGuardPolicy) {
    assert!(validate_graphql_batch(3, policy).is_ok());
    assert_eq!(
        validate_graphql_batch(20, policy),
        Err(GraphQlGuardError::BatchLimitExceeded {
            batch_size: 20,
            max: 5,
        })
    );

    // استعلام سليم
    let ok = "query { viewer { id name } }";
    let report = validate_graphql_document(ok, policy).unwrap();
    assert_eq!(report.max_depth_seen, 2);
    assert_eq!(report.estimated_cost, 3);

    // تعطيل Introspection (حجب __schema و__type وأي حقل محجوز __* مع السماح بـ __typename)
    let introspect = "query { __schema { types { name } } }";
    assert_eq!(
        validate_graphql_document(introspect, policy),
        Err(GraphQlGuardError::IntrospectionDisabled)
    );
    let reserved_meta = "query { viewer { __reservedMeta } }";
    assert_eq!(
        validate_graphql_document(reserved_meta, policy),
        Err(GraphQlGuardError::IntrospectionDisabled)
    );
    let typename_ok = "query { viewer { __typename id } }";
    assert!(validate_graphql_document(typename_ok, policy).is_ok());

    // كشف المقاطع الدائرية (Cyclic Fragments)
    let cyclic =
        "query { user { ...A } } fragment A on User { id ...B } fragment B on User { name ...A }";
    assert!(matches!(
        validate_graphql_document(cyclic, policy),
        Err(GraphQlGuardError::CyclicFragment(_))
    ));

    // تضخيم التكلفة عبر توسعة المقاطع
    let costly = "query { u1: user { ...F } u2: user { ...F } } fragment F on User { a b c d }";
    assert_eq!(
        validate_graphql_document(costly, policy),
        Err(GraphQlGuardError::CostExceeded { cost: 10, max: 6 })
    );

    // حجب تلميحات الحقول (Field Suggestions) بصفر تخصيصات (شريحة مستعارة &str)
    let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
    let redacted: &str = sanitize_graphql_error(leaked, FieldSuggestionPolicy::Redact);
    assert_eq!(redacted, r#"Cannot query field "salry" on type "User"."#);
    assert_eq!(
        sanitize_graphql_error(leaked, FieldSuggestionPolicy::Allow),
        leaked
    );
    let clean = r#"Variable "$id" missing"#;
    assert_eq!(
        sanitize_graphql_error(clean, FieldSuggestionPolicy::Redact),
        clean
    );
}

fn assert_graphql_field_authz_rules() {
    // تفويض مستوى الحقل لكل محلّل (Per-Resolver Field Authz)
    let mut authz = FieldAuthzPolicy::new();
    authz.register("User", "name", FieldAuthzRule::Public);
    authz.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
    authz.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);
    authz.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

    let mut gql_issuer = level_06_web_security::protocol::AuthIssuer::try_new().unwrap();
    gql_issuer
        .register_session("tok-user-42", "user-42", ActorRole::Member)
        .unwrap();
    gql_issuer
        .register_session("tok-user-99", "user-99", ActorRole::Member)
        .unwrap();
    gql_issuer
        .register_session("tok-admin-1", "admin-1", ActorRole::Admin)
        .unwrap();
    gql_issuer
        .register_session_with_scopes(
            "tok-pii-reader",
            "user-pii",
            ActorRole::Member,
            ["profile:read", "pii:read"],
        )
        .unwrap();

    let anon = ActorContext::anonymous();
    let owner = ActorContext::authenticate("tok-user-42", &gql_issuer).unwrap();
    let other = ActorContext::authenticate("tok-user-99", &gql_issuer).unwrap();
    let admin = ActorContext::authenticate("tok-admin-1", &gql_issuer).unwrap();
    let pii_reader = ActorContext::authenticate("tok-pii-reader", &gql_issuer).unwrap();

    assert!(
        authz
            .authorize_field("User", "name", &anon, Some("user-42"))
            .is_ok()
    );
    assert!(
        authz
            .authorize_field("User", "salary", &owner, Some("user-42"))
            .is_ok()
    );
    assert!(
        authz
            .authorize_field("User", "salary", &admin, Some("user-42"))
            .is_ok()
    );
    assert_eq!(
        authz.authorize_field("User", "salary", &other, Some("user-42")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        authz.authorize_field("Admin", "auditLogs", &owner, Some("user-42")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        authz.authorize_field("User", "ssn", &owner, Some("user-42")),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        authz.authorize_field("User", "ssn", &pii_reader, None),
        Ok(())
    );
    assert_eq!(
        authz.authorize_field("User", "ssn", &anon, None),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &owner),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &pii_reader),
        Ok(())
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &anon),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        require_field_scope("User.ssn", "   ", &pii_reader),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "   ".into(),
        })
    );
    assert_eq!(
        authz.authorize_field("User", "unregisteredSecret", &admin, Some("admin-1")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
}

#[test]
fn graphql_document_policy_blocks_introspection_cycles_cost_batch_and_unauthorized_fields() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(3)
        .unwrap()
        .try_with_max_cost(6)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap();

    assert_graphql_document_and_redaction_rules(&policy);
    assert_graphql_field_authz_rules();
}

#[test]
fn graphql_budget_blocks_deep_nesting_and_alias_batching() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(2)
        .unwrap();
    let ok = "query { user(id: 1) { name email } }";
    let stats = check_graphql_budget(ok, &policy).unwrap();
    assert_eq!(stats.max_depth_seen, 2);
    assert_eq!(stats.aliases_seen, 0);

    let too_deep = "query { a { b { c { d } } } }";
    assert_eq!(
        check_graphql_budget(too_deep, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth: 4, max: 3 })
    );

    let alias_dos = "mutation { a1: login a2: login a3: login }";
    assert_eq!(
        check_graphql_budget(alias_dos, &policy),
        Err(GraphQlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
    );

    // Valid triple-quoted block string with escaped \""" and braces inside
    let block_str_ok = r#"query { user(bio: """hello \""" { { { a1: x a2: y a3: z""") { id } }"#;
    let block_stats = check_graphql_budget(block_str_ok, &policy).unwrap();
    assert_eq!(block_stats.max_depth_seen, 2);
    assert_eq!(block_stats.aliases_seen, 0);

    // Bounded input object within policy.max_depth does not inflate selection depth
    let input_obj_ok = "query { user(filter: { a: { b: { c: 1 } } }) { name } }";
    let input_stats = check_graphql_budget(input_obj_ok, &policy).unwrap();
    assert_eq!(input_stats.max_depth_seen, 2);
    assert_eq!(input_stats.aliases_seen, 0);

    // Over-deep input object exceeding policy.max_depth is rejected
    let input_obj_too_deep = "query { user(filter: { a: { b: { c: { d: 1 } } } }) { name } }";
    assert_eq!(
        check_graphql_budget(input_obj_too_deep, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth: 4, max: 3 })
    );

    // Unclosed block string rejected
    let unclosed_block = r#"query { user(bio: """unclosed) { id } }"#;
    assert_eq!(
        check_graphql_budget(unclosed_block, &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // Unclosed '(' attempting to hide alias batching rejected
    let unclosed_paren = "query { user(id: 1 { a1: x a2: x a3: x } }";
    assert_eq!(
        check_graphql_budget(unclosed_paren, &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // Extra closing ')' rejected
    let extra_paren = "query { user(id: 1)) { id } }";
    assert_eq!(
        check_graphql_budget(extra_paren, &policy),
        Err(GraphQlGuardError::Malformed)
    );
}

#[test]
fn graphql_hardening_blocks_dag_bomb_duplicate_fragments_and_handles_directives() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(5)
        .unwrap()
        .try_with_max_aliases(4)
        .unwrap()
        .try_with_max_cost(20)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap();

    // 1) 40-level acyclic fragment DAG bomb finishes immediately and is rejected
    let mut dag_bomb = String::from("query { ...F0 } ");
    for i in 0..40 {
        dag_bomb.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }} ",
            i + 1,
            i + 1
        ));
    }
    dag_bomb.push_str("fragment F40 on Query { id }");
    assert!(matches!(
        validate_graphql_document(&dag_bomb, &policy),
        Err(GraphQlGuardError::FragmentExpansionExceeded {
            expanded,
            max: 4_096
        }) if expanded > 4_096
    ));

    // 1b) Acyclic 20-level diamond fragment bomb (2^21 - 1 expanded nodes) is rejected
    // by the memoized expanded-node cap even when `max_cost` is very large
    let high_cost_policy = policy
        .try_with_max_cost(GraphQlGuardPolicy::MAX_ALLOWED_COST)
        .unwrap();
    let mut diamond_bomb = String::from("query { ...D0 } ");
    for i in 0..20 {
        diamond_bomb.push_str(&format!(
            "fragment D{i} on Query {{ ...D{} ...D{} }} ",
            i + 1,
            i + 1
        ));
    }
    diamond_bomb.push_str("fragment D20 on Query { id }");
    assert!(matches!(
        validate_graphql_document(&diamond_bomb, &high_cost_policy),
        Err(GraphQlGuardError::FragmentExpansionExceeded {
            expanded,
            max: 4_096
        }) if expanded > 4_096
    ));

    // 2) Deep fragment chain exceeding chain-depth budget is rejected without stack overflow
    let mut deep_chain = String::from("query { ...C0 } ");
    for i in 0..100 {
        deep_chain.push_str(&format!("fragment C{i} on Query {{ ...C{} }} ", i + 1));
    }
    deep_chain.push_str("fragment C100 on Query { id }");
    assert!(matches!(
        validate_graphql_document(&deep_chain, &policy),
        Err(GraphQlGuardError::DepthExceeded { max: 5, .. })
    ));

    // 3) Empty selection set `{}` rejected
    assert_eq!(
        validate_graphql_document("query { user {} }", &policy),
        Err(GraphQlGuardError::Malformed)
    );
    assert_eq!(
        validate_graphql_document("query { ...F } fragment F on Query {}", &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // 4) Duplicate fragment definition overwrite rejected
    let dup_frag = "query { ...A } fragment A on Query { a b c d e f g h i j k l m n o p q r s t u } fragment A on Query { id }";
    assert_eq!(
        validate_graphql_document(dup_frag, &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // 5) Valid `@include` untyped inline fragment, typed inline fragment, and variable default input object
    let valid_with_directives = r#"
        query GetUser($filter: Filter = { a: 1 }, $show: Boolean = true) @cacheControl(maxAge: 60) {
            user(filter: $filter) @include(if: $show) {
                ... @include(if: $show) {
                    id
                }
                ... on User @skip(if: false) {
                    name
                }
            }
        }
    "#;
    let report = validate_graphql_document(valid_with_directives, &policy).unwrap();
    assert_eq!(report.max_depth_seen, 3);
    assert_eq!(report.estimated_cost, 3);

    // 6) Operation named `fragment` is not misparsed as a fragment definition
    let op_named_fragment = "query fragment($x: Int = 1) { viewer { id } }";
    let report2 = validate_graphql_document(op_named_fragment, &policy).unwrap();
    assert_eq!(report2.max_depth_seen, 2);
    assert_eq!(report2.estimated_cost, 2);
}

fn assert_static_pagination_cost_rules(policy: &GraphQlGuardPolicy) {
    // Nested pagination explosion: 10,000 * 10,000 = 100,000,000+ cost -> rejected
    let bomb = "query { users(first: 10000) { posts(first: 10000) { id } } }";
    assert!(matches!(
        validate_graphql_document(bomb, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // `last` and `limit` pagination multipliers are also accounted for
    let limit_bomb = "query { users(limit: 100) { posts(last: 100) { id title } } }";
    assert!(matches!(
        validate_graphql_document(limit_bomb, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Paginated fragment spread multiplies expanded fragment cost
    let frag_bomb =
        "query { users(first: 300) { ...UserFields } } fragment UserFields on User { id email }";
    assert!(matches!(
        validate_graphql_document(frag_bomb, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Small bounded pagination passes with exact multiplied cost:
    // users(1) + 5 * (posts(1) + 4 * (id(1) + title(1))) = 1 + 5 * (1 + 8) = 46
    let ok_paginated = "query { users(first: 5) { posts(limit: 4) { id title } } }";
    let report = validate_graphql_document(ok_paginated, policy).unwrap();
    assert_eq!(report.estimated_cost, 46);

    // Variable pagination with large default integer is rejected
    let var_default_bomb =
        "query($n: Int = 10000) { users(first: $n) { posts(first: $n) { id } } }";
    assert!(matches!(
        validate_graphql_document(var_default_bomb, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Variable pagination without a default fails closed against max_cost
    let var_unbounded = "query($n: Int!) { users(limit: $n) { id } }";
    assert!(matches!(
        validate_graphql_document(var_unbounded, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));
}

fn assert_runtime_variable_pagination_rules(policy: &GraphQlGuardPolicy) {
    let var_unbounded = "query($n: Int!) { users(limit: $n) { id } }";

    // Static validation fails closed even when small variable defaults are declared,
    // because runtime JSON variables can override declared defaults.
    let var_ok =
        "query($u: Int = 5, $p: Int = 4) { users(first: $u) { posts(last: $p) { id title } } }";
    assert!(matches!(
        validate_graphql_document(var_ok, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Runtime variable validation: omitted variables fall back to small declared defaults:
    // users(1) + 5 * (posts(1) + 4 * (id(1) + title(1))) = 46
    let empty_vars: HashMap<&str, usize> = HashMap::new();
    let default_report =
        validate_graphql_document_with_variables(var_ok, &empty_vars, policy).unwrap();
    assert_eq!(default_report.estimated_cost, 46);

    // Runtime variable validation: small runtime overrides succeed with exact cost:
    // users(1) + 2 * (posts(1) + 3 * (id(1) + title(1))) = 15
    let small_vars = HashMap::from([("u".to_string(), 2usize), ("p".to_string(), 3usize)]);
    let small_report =
        validate_graphql_document_with_variables(var_ok, &small_vars, policy).unwrap();
    assert_eq!(small_report.estimated_cost, 15);

    // Runtime variable validation: small runtime value resolves an unbounded variable
    let bounded_runtime = HashMap::from([("n".to_string(), 10usize)]);
    let bounded_report =
        validate_graphql_document_with_variables(var_unbounded, &bounded_runtime, policy).unwrap();
    assert_eq!(bounded_report.estimated_cost, 11);

    // Runtime variable validation: large runtime overrides reject small-default queries
    let large_vars = HashMap::from([("u".to_string(), 1000usize)]);
    assert!(matches!(
        validate_graphql_document_with_variables(var_ok, &large_vars, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    let small_default_override =
        "query($n: Int = 1) { users(first: $n) { posts(first: $n) { id } } }";
    let huge_vars = HashMap::from([("n".to_string(), 100_000usize)]);
    assert!(matches!(
        validate_graphql_document_with_variables(small_default_override, &huge_vars, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Malformed variable headers remain rejected as Malformed
    let malformed_vars = "query($) { id }";
    assert_eq!(
        validate_graphql_document(malformed_vars, policy),
        Err(GraphQlGuardError::Malformed)
    );
    assert_eq!(
        validate_graphql_document_with_variables(malformed_vars, &empty_vars, policy),
        Err(GraphQlGuardError::Malformed)
    );

    // Empty and operation-less (fragment-only) documents must be rejected as Malformed
    for op_less in ["", "   \n\t  ", "fragment OnlyFrag on User { id }"] {
        assert_eq!(
            validate_graphql_document(op_less, policy),
            Err(GraphQlGuardError::Malformed),
            "expected Malformed for {op_less:?}"
        );
        assert_eq!(
            validate_graphql_document_with_variables(op_less, &empty_vars, policy),
            Err(GraphQlGuardError::Malformed),
            "expected Malformed with variables for {op_less:?}"
        );
    }

    // Fragment variables resolve against the referencing operation's declared defaults
    let frag_default_query = "query($n: Int = 5) { ...UserPage } fragment UserPage on Query { users(first: $n) { id title } }";
    // Static validation without runtime variables still fails closed
    assert!(matches!(
        validate_graphql_document(frag_default_query, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));
    // With empty runtime variables, $n falls back to operation default 5:
    // users(1) + 5 * (id(1) + title(1)) = 11
    let frag_default_report =
        validate_graphql_document_with_variables(frag_default_query, &empty_vars, policy).unwrap();
    assert_eq!(frag_default_report.estimated_cost, 11);

    // Two operations with different defaults for the same variable in a shared fragment
    // must evaluate the fragment separately per operation (per-operation memoization):
    // SmallOp: 1 + 2 * 1 = 3; LargerOp: 1 + 10 * 1 = 11; total = 14
    let multi_op_shared_frag = "query SmallOp($n: Int = 2) { ...Items } query LargerOp($n: Int = 10) { ...Items } fragment Items on Query { items(first: $n) { id } }";
    let multi_op_report =
        validate_graphql_document_with_variables(multi_op_shared_frag, &empty_vars, policy)
            .unwrap();
    assert_eq!(multi_op_report.estimated_cost, 14);

    // If the second operation has an oversized default for the same variable, it must still fail
    let multi_op_bomb = "query SmallOp($n: Int = 2) { ...Items } query BombOp($n: Int = 1000) { ...Items } fragment Items on Query { items(first: $n) { id } }";
    assert!(matches!(
        validate_graphql_document_with_variables(multi_op_bomb, &empty_vars, policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));
}

#[test]
fn graphql_pagination_cost_multiplication_rejects_amplified_queries() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(5)
        .unwrap()
        .try_with_max_aliases(4)
        .unwrap()
        .try_with_max_cost(500)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap();

    assert_static_pagination_cost_rules(&policy);
    assert_runtime_variable_pagination_rules(&policy);
}

#[test]
fn graphql_rejects_depth_31_query_when_max_depth_is_3() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(16)
        .unwrap()
        .try_with_max_cost(10_000)
        .unwrap();

    // 1) Direct nested selections of depth 31: query { a1 { a2 { ... { a31 } ... } } }
    let mut deep_query = String::from("query { ");
    for i in 1..=30 {
        deep_query.push_str(&format!("n{i} {{ "));
    }
    deep_query.push_str("leaf");
    for _ in 1..=30 {
        deep_query.push_str(" }");
    }
    deep_query.push_str(" }");

    assert!(matches!(
        check_graphql_budget(&deep_query, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth, max: 3 }) if depth > 3
    ));
    assert!(matches!(
        validate_graphql_document(&deep_query, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth, max: 3 }) if depth > 3
    ));

    // 2) Depth 31 via aliases and chained fragments
    let mut frag_query = String::from("query { a: root { ...F1 } } ");
    for i in 1..=29 {
        frag_query.push_str(&format!(
            "fragment F{i} on Node {{ n{i} {{ ...F{} }} }} ",
            i + 1
        ));
    }
    frag_query.push_str("fragment F30 on Node { leaf }");

    assert!(matches!(
        validate_graphql_document(&frag_query, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth, max: 3 }) if depth == 31
    ));
}
