use super::*;

#[test]
fn query_guard_config_rejects_zero_and_unbounded_limits() {
    assert_eq!(
        QueryGuardConfig::try_new(0, 10, 100, false),
        Err(GraphqlGuardError::ZeroGuardLimit("max_depth"))
    );
    assert_eq!(
        QueryGuardConfig::try_new(6, 0, 100, false),
        Err(GraphqlGuardError::ZeroGuardLimit("max_aliases"))
    );
    assert_eq!(
        QueryGuardConfig::try_new(6, 10, 0, false),
        Err(GraphqlGuardError::ZeroGuardLimit("max_complexity"))
    );
    assert_eq!(
        QueryGuardConfig::try_new(MAX_ALLOWED_DEPTH + 1, 10, 100, false),
        Err(GraphqlGuardError::GuardLimitTooLarge {
            field: "max_depth",
            value: MAX_ALLOWED_DEPTH + 1,
            max: MAX_ALLOWED_DEPTH,
        })
    );
    assert_eq!(
        QueryGuardConfig::try_new(6, MAX_ALLOWED_ALIASES + 1, 100, false),
        Err(GraphqlGuardError::GuardLimitTooLarge {
            field: "max_aliases",
            value: MAX_ALLOWED_ALIASES + 1,
            max: MAX_ALLOWED_ALIASES,
        })
    );
    assert_eq!(
        QueryGuardConfig::try_new(6, 10, MAX_ALLOWED_COMPLEXITY + 1, false),
        Err(GraphqlGuardError::GuardLimitTooLarge {
            field: "max_complexity",
            value: MAX_ALLOWED_COMPLEXITY + 1,
            max: MAX_ALLOWED_COMPLEXITY,
        })
    );

    let cfg = QueryGuardConfig::try_new(3, 2, 50, false).expect("valid config");
    assert_eq!(cfg.max_depth(), 3);
    assert_eq!(cfg.max_aliases(), 2);
    assert_eq!(cfg.max_complexity(), 50);
    assert!(!cfg.allow_introspection());
    assert!(validate_selection_tree(&[SelectionNode::field("id", 1)], &cfg).is_ok());
}

#[test]
fn guard_enforces_introspection_typename_depth_aliases_and_scalar_list_complexity() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("graphql_guard.rs"))
        .expect("graphql_guard.rs must parse cleanly");
    ast.assert_non_exhaustive(
        "src/graphql_guard.rs",
        &["GraphqlGuardError", "BatchLoaderError"],
    )
    .expect("حارس #[non_exhaustive] على GraphqlGuardError و BatchLoaderError");

    let cfg = QueryGuardConfig::try_new(3, 2, 50, false).expect("valid QueryGuardConfig");

    // 1) حجب __schema و __type بينما يُسمح بـ __typename (GraphQL Spec §4.1)
    assert_eq!(
        validate_selection_tree(&[SelectionNode::field("__schema", 1)], &cfg),
        Err(GraphqlGuardError::IntrospectionDisabled)
    );
    let with_typename = vec![
        SelectionNode::field("node", 1).with_children(vec![SelectionNode::field("__typename", 1)]),
    ];
    assert_eq!(validate_selection_tree(&with_typename, &cfg), Ok(2));

    // 2) رفض تجاوز العمق (عمق 4 > 3)
    let deep = vec![SelectionNode::field("org", 1).with_children(vec![
        SelectionNode::field("team", 1).with_children(vec![
            SelectionNode::field("member", 1).with_children(vec![SelectionNode::field("email", 1)]),
        ]),
    ])];
    assert_eq!(
        validate_selection_tree(&deep, &cfg),
        Err(GraphqlGuardError::DepthExceeded { depth: 4, max: 3 })
    );

    // 3) رفض هجوم الأسماء المستعارة (Alias Batching DoS)
    let aliased = vec![
        SelectionNode::field("login", 5).with_alias("a1"),
        SelectionNode::field("login", 5).with_alias("a2"),
        SelectionNode::field("login", 5).with_alias("a3"),
    ];
    assert_eq!(
        validate_selection_tree(&aliased, &cfg),
        Err(GraphqlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
    );

    // 4) مضاعف القائمة السلمية الورقية: 2 * 30 = 60 > 50
    let scalar_list = vec![SelectionNode::field("tags", 2).with_list_multiplier(30)];
    assert_eq!(
        validate_selection_tree(&scalar_list, &cfg),
        Err(GraphqlGuardError::ComplexityExceeded { cost: 60, max: 50 })
    );

    // 5) استعلام سليم مع مضاعف قائمة وأبناء: 1 + 2 * 5 = 11 <= 50
    let ok_query = vec![
        SelectionNode::field("orders", 1)
            .with_list_multiplier(5)
            .with_children(vec![SelectionNode::field("total", 2)]),
    ];
    assert_eq!(validate_selection_tree(&ok_query, &cfg), Ok(11));

    // 6) قائمة كائنات متداخلة تحتوي قائمة قيم بدائية: 1 + 5 * (1 * 4) = 21 <= 50
    let nested_with_scalar_list = vec![
        SelectionNode::field("posts", 1)
            .with_list_multiplier(5)
            .with_children(vec![
                SelectionNode::field("tags", 1).with_list_multiplier(4),
            ]),
    ];
    assert_eq!(
        validate_selection_tree(&nested_with_scalar_list, &cfg),
        Ok(21)
    );
}

#[test]
fn fragment_cycle_detector_rejects_cycles_and_allows_diamonds() {
    // 1) دورة صريحة: fragment FragA on User { ...FragB } و fragment FragB on User { ...FragA }
    let cyclic = HashMap::from([
        ("FragA".to_string(), vec!["FragB".to_string()]),
        ("FragB".to_string(), vec!["FragA".to_string()]),
    ]);
    assert!(matches!(
        detect_cyclic_fragments(&cyclic),
        Err(GraphqlGuardError::CyclicFragment(_))
    ));

    // 2) دورة ذاتية: fragment SelfLoop on User { ...SelfLoop }
    let self_cycle = HashMap::from([("SelfLoop".to_string(), vec!["SelfLoop".to_string()])]);
    assert_eq!(
        detect_cyclic_fragments(&self_cycle),
        Err(GraphqlGuardError::CyclicFragment("SelfLoop".to_string()))
    );

    // 3) دورة ثلاثية (A -> B -> C -> A) ودورة معزولة داخل مخطط يحتوي أيضًا ماسة صالحة
    let three_cycle = HashMap::from([
        ("A".to_string(), vec!["B".to_string()]),
        ("B".to_string(), vec!["C".to_string()]),
        ("C".to_string(), vec!["A".to_string()]),
    ]);
    assert!(matches!(
        detect_cyclic_fragments(&three_cycle),
        Err(GraphqlGuardError::CyclicFragment(_))
    ));

    // 4) مخطط ماسي صالح: Root -> [Left, Right], Left -> [Shared], Right -> [Shared]
    let diamond = HashMap::from([
        (
            "Root".to_string(),
            vec!["Left".to_string(), "Right".to_string()],
        ),
        ("Left".to_string(), vec!["Shared".to_string()]),
        ("Right".to_string(), vec!["Shared".to_string()]),
        ("Shared".to_string(), vec![]),
    ]);
    assert_eq!(detect_cyclic_fragments(&diamond), Ok(()));

    let mut disconnected_with_cycle = diamond;
    disconnected_with_cycle.insert("X".to_string(), vec!["Y".to_string()]);
    disconnected_with_cycle.insert("Y".to_string(), vec!["X".to_string()]);
    assert!(matches!(
        detect_cyclic_fragments(&disconnected_with_cycle),
        Err(GraphqlGuardError::CyclicFragment(_))
    ));

    // 5) مخطط فارغ صالح
    let empty: HashMap<String, Vec<String>> = HashMap::new();
    assert_eq!(detect_cyclic_fragments(&empty), Ok(()));
    assert_eq!(validate_fragment_graph(&empty, 10), Ok(0));

    // تفويض الحقول عبر ActorContext المختوم ونطاقات صادرة عن الخادم
    let mut issuer = AuthIssuer::try_new().unwrap();
    issuer
        .register_session(
            "tok-profile",
            ("user-alice", ActorRole::Member, ["profile:read"]),
        )
        .unwrap();
    issuer
        .register_session(
            "tok-pii",
            ("user-bob", ActorRole::Member, ["profile:read", "pii:read"]),
        )
        .unwrap();
    assert!(
        issuer
            .register_session("tok-bad", ("user-x", ActorRole::Member, ["  "]))
            .is_err()
    );
    assert!(!format!("{issuer:?}").contains("tok-pii"));

    let anon = ActorContext::anonymous();
    let alice = ActorContext::authenticate("tok-profile", &issuer).unwrap();
    let bob = ActorContext::authenticate("tok-pii", &issuer).unwrap();

    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &alice),
        Err(GraphqlGuardError::FieldUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(require_field_scope("User.ssn", "pii:read", &bob), Ok(()));
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &anon),
        Err(GraphqlGuardError::Unauthenticated)
    );
    assert_eq!(
        require_field_scope("User.ssn", "   ", &bob),
        Err(GraphqlGuardError::FieldUnauthorized {
            field: "User.ssn".into(),
            required_scope: "   ".into(),
        })
    );
}

fn build_diamond_graph(prefix: &str, levels: usize) -> HashMap<String, Vec<String>> {
    let mut graph = HashMap::with_capacity(levels + 1);
    for level in 1..=levels {
        let next = level + 1;
        graph.insert(
            format!("{prefix}{level}"),
            vec![format!("{prefix}{next}"), format!("{prefix}{next}")],
        );
    }
    graph.insert(format!("{prefix}{}", levels + 1), vec![]);
    graph
}

#[test]
fn acyclic_diamond_fragment_bomb_is_rejected_in_linear_time() {
    // قنبلة مقاطع ماسية من 20 مستوى (F1 -> [F2, F2] ... F20 -> [F21, F21]):
    // لا توجد أي دورة، لكن التوسع يبلغ 2^21 - 1 = 2,097,151 عقدة!
    let diamond_20 = build_diamond_graph("F", 20);

    let err = validate_fragment_graph(&diamond_20, 1_000).unwrap_err();
    assert!(
        matches!(
            err,
            GraphqlGuardError::FragmentExpansionExceeded {
                expanded,
                max: 1_000
            } if expanded > 1_000
        ),
        "expected FragmentExpansionExceeded, got {err:?}"
    );

    // قنبلة ماسية من 64 مستوى لا تسبّب تجاوز عدد صحيح ولا وقتًا أسيًا بفضل memoization + saturating_add
    let diamond_64 = build_diamond_graph("D", 64);
    assert!(matches!(
        validate_fragment_graph(&diamond_64, 10_000),
        Err(GraphqlGuardError::FragmentExpansionExceeded { max: 10_000, .. })
    ));

    // استمرار كشف الدورات بخطأ مستقل CyclicFragment
    let cyclic = HashMap::from([
        ("A".to_string(), vec!["B".to_string()]),
        ("B".to_string(), vec!["A".to_string()]),
    ]);
    assert!(matches!(
        validate_fragment_graph(&cyclic, 1_000),
        Err(GraphqlGuardError::CyclicFragment(_))
    ));

    // مخطط لا دائري صغير ضمن الميزانية (1 + 2 * 1 = 3 عقد)
    let small_dag = HashMap::from([
        (
            "Root".to_string(),
            vec!["Leaf".to_string(), "Leaf".to_string()],
        ),
        ("Leaf".to_string(), vec![]),
    ]);
    assert_eq!(validate_fragment_graph(&small_dag, 10), Ok(3));
}

#[test]
fn deep_linear_fragment_chain_is_stack_safe_on_small_thread_stack() {
    // تشغيل الاختبار داخل خيط بمكدس مضغوط (512 KiB) لإثبات انعدام الاستدعاء العودي
    // مع سلسلة خطية من 20,000 مقطع (تُسبّب Stack Overflow فوريًا في DFS العودي).
    let handle = std::thread::Builder::new()
        .name("graphql-deep-chain-stack-test".into())
        .stack_size(512 * 1024)
        .spawn(|| {
            const CHAIN_LEN: usize = 20_000;
            let mut chain = HashMap::with_capacity(CHAIN_LEN);
            for i in 0..CHAIN_LEN {
                let next = if i + 1 < CHAIN_LEN {
                    vec![format!("F{}", i + 1)]
                } else {
                    vec![]
                };
                chain.insert(format!("F{i}"), next);
            }

            // 1) detect_cyclic_fragments يمر بلا تجاوز مكدس على سلسلة 20,000 مقطع
            assert_eq!(detect_cyclic_fragments(&chain), Ok(()));

            // 2) validate_fragment_graph مع ميزانية محدودة يرفض السلسلة بخطأ منظم
            assert_eq!(
                validate_fragment_graph(&chain, 1_000),
                Err(GraphqlGuardError::FragmentExpansionExceeded {
                    expanded: 1_001,
                    max: 1_000,
                })
            );

            // 3) إغلاق السلسلة بدورة في نهايتها يُكتَشف بـ CyclicFragment بلا تجاوز مكدس
            chain.insert(format!("F{}", CHAIN_LEN - 1), vec!["F0".to_string()]);
            assert!(matches!(
                detect_cyclic_fragments(&chain),
                Err(GraphqlGuardError::CyclicFragment(_))
            ));

            // 4) شجرة اختيار عميقة (20,000 مستوى) تُرفض بـ DepthExceeded بلا تجاوز مكدس
            let mut node = SelectionNode::field("leaf", 1);
            for _ in 1..CHAIN_LEN {
                node = SelectionNode::field("nested", 1).with_children(vec![node]);
            }
            let reject_cfg = QueryGuardConfig::try_new(CHAIN_LEN - 1, 10, 100_000, false)
                .expect("valid deep-chain QueryGuardConfig");
            assert_eq!(
                validate_selection_tree(std::slice::from_ref(&node), &reject_cfg),
                Err(GraphqlGuardError::DepthExceeded {
                    depth: CHAIN_LEN,
                    max: CHAIN_LEN - 1,
                })
            );

            // عقد مستعارة من شرائح محلية (Cow::Borrowed) تعمل بلا تخصيصات نصية
            let local_field = String::from("viewer");
            let local_alias = String::from("v1");
            let borrowed_roots =
                [SelectionNode::field(local_field.as_str(), 2).with_alias(local_alias.as_str())];
            assert!(matches!(borrowed_roots[0].field, Cow::Borrowed("viewer")));
            assert_eq!(validate_selection_tree(&borrowed_roots, &reject_cfg), Ok(2));
        })
        .expect("failed to spawn constrained-stack test thread");

    handle
        .join()
        .expect("deep linear fragment chain or selection tree overflowed on 512 KiB stack");
}

#[test]
fn request_batch_loader_batches_deduplicates_and_caches_per_request() {
    let db: HashMap<u64, &'static str> = HashMap::from([(1, "Alice"), (2, "Bob"), (3, "Carol")]);

    let mut loader = RequestBatchLoader::new(|ids: &[u64]| {
        ids.iter()
            .filter_map(|id| db.get(id).map(|&name| (*id, name)))
            .collect()
    });

    // 6 طلبات تتضمن مكررات ومفتاحًا غائبًا (99) -> استدعاء دفعي واحد فقط
    let authors = loader
        .load_many(&[1, 2, 1, 99, 3, 2])
        .expect("within default cache capacity");
    assert_eq!(
        authors,
        vec![
            Some("Alice"),
            Some("Bob"),
            Some("Alice"),
            None,
            Some("Carol"),
            Some("Bob"),
        ]
    );
    assert_eq!(loader.batch_calls(), 1);

    // استدعاء لاحق للمفاتيح نفسها (بما فيها المفتاح الغائب 99) -> 0 استدعاءات إضافية
    let cached = loader
        .load_many(&[1, 99, 3])
        .expect("cached keys must not fail");
    assert_eq!(cached, vec![Some("Alice"), None, Some("Carol")]);
    assert_eq!(loader.batch_calls(), 1);
}

#[test]
fn request_batch_loader_rejects_growth_past_max_cache_entries() {
    let db: HashMap<u64, &'static str> = HashMap::from([(1, "Alice"), (2, "Bob"), (3, "Carol")]);
    let mut loader = RequestBatchLoader::with_max_cache_entries(
        |ids: &[u64]| {
            ids.iter()
                .filter_map(|id| db.get(id).map(|&name| (*id, name)))
                .collect()
        },
        2,
    );
    assert_eq!(loader.max_cache_entries(), 2);

    assert_eq!(
        loader.load_many(&[1, 2, 1]),
        Ok(vec![Some("Alice"), Some("Bob"), Some("Alice")])
    );
    assert_eq!(loader.cached_len(), 2);
    assert_eq!(loader.batch_calls(), 1);

    // مفتاح جديد ثالث يتجاوز السقف ويُرفض بفشل مغلق قبل استدعاء batch_fn
    assert_eq!(
        loader.load_many(&[3]),
        Err(BatchLoaderError::CacheCapacityExceeded)
    );
    assert_eq!(loader.cached_len(), 2);
    assert_eq!(loader.batch_calls(), 1);
}
