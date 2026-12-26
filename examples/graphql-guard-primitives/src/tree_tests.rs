use super::*;

#[test]
fn guard_rejects_introspection_depth_aliases_and_high_complexity() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(2)
        .unwrap()
        .try_with_max_cost(50)
        .unwrap();

    // 1) رفض Introspection في الإنتاج
    let intro = [SelectionNode::field("__schema", 1)];
    assert_eq!(
        validate_selection_tree(&intro, &policy),
        Err(GraphQlGuardError::IntrospectionDisabled)
    );

    // 2) رفض تجاوز العمق (عمق 4 > 3)
    let deep = [SelectionNode::field("org", 1).with_children(vec![
        SelectionNode::field("team", 1).with_children(vec![
            SelectionNode::field("member", 1).with_children(vec![SelectionNode::field("email", 1)]),
        ]),
    ])];
    assert_eq!(
        validate_selection_tree(&deep, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth: 4, max: 3 })
    );

    // 3) رفض هجوم الأسماء المستعارة (Alias Batching DoS)
    let aliased = [
        SelectionNode::field("login", 5).with_alias("a1"),
        SelectionNode::field("login", 5).with_alias("a2"),
        SelectionNode::field("login", 5).with_alias("a3"),
    ];
    assert_eq!(
        validate_selection_tree(&aliased, &policy),
        Err(GraphQlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
    );

    // 4) رفض تضخم التعقيد مع مضاعف القائمة (1 + 20 * 3 = 61 > 50)
    let costly = [SelectionNode::field("orders", 1)
        .with_list_multiplier(20)
        .with_children(vec![SelectionNode::field("items", 3)])];
    assert_eq!(
        validate_selection_tree(&costly, &policy),
        Err(GraphQlGuardError::CostExceeded { cost: 61, max: 50 })
    );

    // 5) استعلام سليم ضمن الميزانية
    let ok_query = [SelectionNode::field("orders", 1)
        .with_list_multiplier(5)
        .with_children(vec![SelectionNode::field("total", 2)])];
    assert_eq!(validate_selection_tree(&ok_query, &policy), Ok(11));
}

#[test]
fn typename_is_allowed_while_introspection_meta_fields_are_blocked() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(5)
        .unwrap()
        .try_with_max_cost(50)
        .unwrap();

    let typename_query = [
        SelectionNode::field("__typename", 1),
        SelectionNode::field("node", 1).with_children(vec![
            SelectionNode::field("__typename", 1),
            SelectionNode::field("id", 1),
        ]),
    ];
    assert_eq!(validate_selection_tree(&typename_query, &policy), Ok(4));

    for blocked in ["__schema", "__type", "__reservedMeta"] {
        let query = [SelectionNode::field(blocked, 1)];
        assert_eq!(
            validate_selection_tree(&query, &policy),
            Err(GraphQlGuardError::IntrospectionDisabled),
            "expected {blocked} to be rejected when introspection is disabled"
        );
    }
}

#[test]
fn leaf_scalar_list_multiplier_is_charged_and_can_reject() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(5)
        .unwrap()
        .try_with_max_cost(50)
        .unwrap();

    let ok_scalar_list = [SelectionNode::field("tags", 2).with_list_multiplier(10)];
    assert_eq!(validate_selection_tree(&ok_scalar_list, &policy), Ok(20));

    let oversized_scalar_list = [SelectionNode::field("tags", 2).with_list_multiplier(30)];
    assert_eq!(
        validate_selection_tree(&oversized_scalar_list, &policy),
        Err(GraphQlGuardError::CostExceeded { cost: 60, max: 50 })
    );

    let nested_with_scalar_list = [SelectionNode::field("posts", 1)
        .with_list_multiplier(5)
        .with_children(vec![
            SelectionNode::field("tags", 1).with_list_multiplier(4),
        ])];
    assert_eq!(
        validate_selection_tree(&nested_with_scalar_list, &policy),
        Ok(21)
    );
}

#[test]
fn alias_limit_allows_queries_within_budget_and_rejects_nested_excess() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(5)
        .unwrap()
        .try_with_max_aliases(3)
        .unwrap()
        .try_with_max_cost(100)
        .unwrap();

    let within_limit = [
        SelectionNode::field("order", 2)
            .with_alias("o1")
            .with_children(vec![
                SelectionNode::field("total", 1).with_alias("t1"),
                SelectionNode::field("currency", 1),
            ]),
        SelectionNode::field("order", 2).with_alias("o2"),
    ];
    assert_eq!(validate_selection_tree(&within_limit, &policy), Ok(6));

    let over_limit_nested = [
        SelectionNode::field("order", 2)
            .with_alias("o1")
            .with_children(vec![
                SelectionNode::field("total", 1).with_alias("t1"),
                SelectionNode::field("status", 1).with_alias("s1"),
            ]),
        SelectionNode::field("order", 2).with_alias("o2"),
    ];
    assert_eq!(
        validate_selection_tree(&over_limit_nested, &policy),
        Err(GraphQlGuardError::AliasLimitExceeded { aliases: 4, max: 3 })
    );
}

#[test]
fn deep_selection_tree_is_stack_safe_on_small_thread_stack() {
    // خيط بمكدس مضغوط (512 KiB) للتحقق من عدم حدوث Stack Overflow مع شجرة بعمق 20,000 مستوى
    let handle = std::thread::Builder::new()
        .name("graphql-deep-tree-stack-test".into())
        .stack_size(512 * 1024)
        .spawn(|| {
            const DEPTH: usize = 20_000;
            let mut node = SelectionNode::field("leaf", 1);
            for _ in 1..DEPTH {
                node = SelectionNode::field("nested", 1).with_children(vec![node]);
            }

            // 1) سقف أقل بواحد (19,999) يجبر الاجتياز الكامل حتى العمق 20,000 ثم الرفض بـ DepthExceeded
            let reject_policy = GraphQlGuardPolicy::for_deep_stack_stress_test(
                GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES,
                GraphQlGuardPolicy::MAX_ALLOWED_TOKENS,
                DEPTH - 1,
                100_000,
            );
            assert_eq!(
                validate_selection_tree(std::slice::from_ref(&node), &reject_policy),
                Err(GraphQlGuardError::DepthExceeded {
                    depth: DEPTH,
                    max: DEPTH - 1,
                })
            );

            // 2) سقف مساوٍ للعمق يتحقّق من صحة تجميع التكلفة اللاحق (post-order) على 20,000 مستوى
            let accept_policy = GraphQlGuardPolicy::for_deep_stack_stress_test(
                GraphQlGuardPolicy::MAX_ALLOWED_QUERY_BYTES,
                GraphQlGuardPolicy::MAX_ALLOWED_TOKENS,
                DEPTH,
                100_000,
            );
            assert_eq!(
                validate_selection_tree(std::slice::from_ref(&node), &accept_policy),
                Ok(DEPTH)
            );
        })
        .expect("failed to spawn constrained-stack test thread");

    handle
        .join()
        .expect("deep selection tree overflowed or panicked on 512 KiB stack");
}
