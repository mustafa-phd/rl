use super::*;

// --- اختبارات درس 2.1: الهياكل، التعدادات (ADTs)، match، if let، و let...else ---

#[test]
fn lesson_2_1_exhaustive_match_formats_all_variants() {
    let anon = AccessEvent::Anonymous;
    let admin = AccessEvent::Token {
        user_id: 1,
        role: "admin".into(),
    };
    let member = AccessEvent::Token {
        user_id: 42,
        role: "viewer".into(),
    };
    let admin_like = AccessEvent::Token {
        user_id: 3,
        role: "admin-ro".into(),
    };
    let revoked = AccessEvent::Revoked {
        user_id: 9,
        reason: "expired".into(),
    };

    assert_eq!(format_access_event(&anon), "anon");
    assert_eq!(format_access_event(&admin), "admin#1");
    assert_eq!(format_access_event(&member), "user#42:viewer");
    assert_eq!(format_access_event(&admin_like), "user#3:admin-ro");
    assert_eq!(format_access_event(&revoked), "revoked#9:expired");
}

#[test]
fn lesson_2_1_if_let_and_let_else_extract_valid_data() {
    let admin = AccessEvent::Token {
        user_id: 7,
        role: "admin".into(),
    };
    let viewer = AccessEvent::Token {
        user_id: 8,
        role: "viewer".into(),
    };
    let revoked = AccessEvent::Revoked {
        user_id: 7,
        reason: "admin".into(),
    };
    assert_eq!(extract_admin_id(&admin), Some(7));
    assert_eq!(extract_admin_id(&viewer), None);
    assert_eq!(extract_admin_id(&revoked), None);
    assert_eq!(extract_admin_id(&AccessEvent::Anonymous), None);

    assert_eq!(
        parse_endpoint("  api.local : 8443  "),
        Some(("api.local", 8443))
    );
    assert_eq!(parse_endpoint("localhost:1"), Some(("localhost", 1)));
    assert_eq!(
        parse_endpoint("localhost:65535"),
        Some(("localhost", 65535))
    );
    assert_eq!(parse_endpoint(":443"), None);
    assert_eq!(parse_endpoint("api.local:0"), None);
    assert_eq!(parse_endpoint("api.local:not_a_port"), None);
    assert_eq!(parse_endpoint("missing_colon"), None);
    assert_eq!(parse_endpoint("   :443"), None);
    assert_eq!(parse_endpoint("api.local:80:extra"), None);
    assert_eq!(parse_endpoint("api.local:70000"), None);
    assert_eq!(parse_endpoint(""), None);
}

// --- اختبارات درسي 2.2 و 2.3: التعميم، الأنواع المرتبطة، و dyn Trait ---

#[test]
fn lesson_2_2_generic_bounds_find_max_metric() {
    let counters = [
        Counter {
            name: "req",
            count: 15,
        },
        Counter {
            name: "err",
            count: 42,
        },
        Counter {
            name: "retry",
            count: 7,
        },
    ];
    assert_eq!(counters[0].label(), "req=15");
    assert_eq!(max_metric_value(&counters), Some(42));
    assert_eq!(max_metric_value::<Counter>(&[]), None);

    let gauges = [
        Gauge {
            name: "mem",
            level: u64::MAX,
        },
        Gauge {
            name: "cpu",
            level: 10,
        },
    ];
    assert_eq!(max_metric_value(&gauges), Some(u64::MAX));
}

#[test]
fn lesson_2_3_associated_type_decoder_and_dyn_dispatch() {
    assert_eq!(run_decoder(&ByteLenDecoder, b"rust-systems"), 12);
    assert_eq!(run_decoder(&ByteLenDecoder, b""), 0);

    struct CustomMetric(u64);
    impl Metric for CustomMetric {
        fn name(&self) -> &str {
            "custom"
        }
        fn value(&self) -> u64 {
            self.0
        }
    }

    let c = Counter {
        name: "packets",
        count: 30,
    };
    let g = Gauge {
        name: "cpu",
        level: 70,
    };
    let m = CustomMetric(25);
    let mixed: [&dyn Metric; 3] = [&c, &g, &m];
    assert_eq!(sum_dynamic_metrics(&mixed), 125);
    assert_eq!(sum_dynamic_metrics(&[]), 0);
}

#[test]
fn lesson_2_3_and_2_5_dyn_where_self_sized_and_hrtb() {
    let c = Counter {
        name: "ops",
        count: 99,
    };
    let g = Gauge {
        name: "temp",
        level: 64,
    };
    // `Metric` تظل متوافقة مع `dyn` رغم وجود الدالة العامة `tagged_label<U>` بفضل `where Self: Sized`
    let dyn_ref: &dyn Metric = &c;
    assert_eq!(dyn_ref.value(), 99);
    assert_eq!(c.tagged_label("/s"), "ops=99/s");
    assert_eq!(g.tagged_label('C'), "temp=64C");

    let stripped = apply_trimmed_local("  prefix:payload  ", |s| {
        s.strip_prefix("prefix:").unwrap_or(s)
    });
    assert_eq!(stripped, "payload");
    assert_eq!(apply_trimmed_local("   hello   ", |s| s), "hello");
}

// --- اختبارات درس 2.4: المؤشرات الذكية والتعديل الداخلي ---

#[test]
fn lesson_2_4_cow_borrows_clean_paths_and_owns_normalized() {
    let runtime_clean = String::from("/etc/hosts");
    let clean = normalize_slashes(&runtime_clean);
    assert!(matches!(clean, Cow::Borrowed("/etc/hosts")));
    assert!(std::ptr::eq(clean.as_ref(), runtime_clean.as_str()));

    let empty = normalize_slashes("");
    assert!(matches!(empty, Cow::Borrowed("")));

    let single = normalize_slashes("/");
    assert!(matches!(single, Cow::Borrowed("/")));

    let fixed = normalize_slashes("/var//log///app");
    assert!(matches!(fixed, Cow::Owned(_)));
    assert_eq!(fixed, "/var/log/app");

    let only_slashes = normalize_slashes("/////");
    assert!(matches!(only_slashes, Cow::Owned(_)));
    assert_eq!(only_slashes, "/");

    let many_slashes = normalize_slashes("//a/////b//");
    assert!(matches!(many_slashes, Cow::Owned(_)));
    assert_eq!(many_slashes, "/a/b/");

    crate::redaction::tests::assert_cow_redaction_bridge_cases();
}

#[test]
fn lesson_2_4_refcell_interior_mutability_records_entries() {
    let buf = AuditBuffer::new();
    assert!(buf.is_empty());
    buf.record("login");
    buf.record("grant");
    assert_eq!(buf.len(), 2);

    let mut snap = buf.snapshot();
    assert_eq!(snap, vec!["login".to_string(), "grant".to_string()]);
    snap.push("tampered".to_string());
    assert_eq!(buf.len(), 2);

    buf.record("logout");
    assert_eq!(
        buf.snapshot(),
        vec![
            "login".to_string(),
            "grant".to_string(),
            "logout".to_string()
        ]
    );
}

#[test]
fn lesson_2_4_rc_weak_avoids_reference_cycles() {
    let root = TreeNode::new("root");
    let leaf_a = TreeNode::new("leaf-a");
    let leaf_b = TreeNode::new("leaf-b");
    TreeNode::add_child(&root, &leaf_a);
    TreeNode::add_child(&root, &leaf_b);

    assert_eq!(root.child_count(), 2);
    assert_eq!(Rc::strong_count(&root), 1);
    assert_eq!(Rc::weak_count(&root), 2);
    assert_eq!(leaf_a.parent_name(), Some("root"));
    assert_eq!(leaf_b.parent_name(), Some("root"));

    drop(root);
    assert_eq!(leaf_a.parent_name(), None);
    assert_eq!(leaf_b.parent_name(), None);
}

// --- اختبارات درس 2.5: المكررات الكسولة والدوال المغلقة ---

#[test]
fn lesson_2_5_lazy_iterator_pipeline_and_short_circuit_collect() {
    let logs = [
        "INFO ok",
        "ERR disk",
        "WARN slow",
        "ERR timeout",
        "ERR ",
        "ERR",
        "err lowercase",
        "INFO done",
    ];
    assert_eq!(sum_err_payload_lens(&logs), (3, 11));
    assert_eq!(sum_err_payload_lens(&["INFO only"]), (0, 0));
    assert_eq!(sum_err_payload_lens(&[]), (0, 0));

    assert_eq!(
        parse_all_ports([" 80", "443 ", "8080"]).unwrap(),
        vec![80, 443, 8080]
    );
    assert_eq!(parse_all_ports([]).unwrap(), Vec::<u16>::new());
    // التحقق من قصر الدائرة بعدّ العناصر المسحوبة فعليًا: التوقف فور أول خطأ دون تقييم البقية
    let evaluated_invalid = std::cell::Cell::new(0usize);
    let counted_invalid = ["80", "bad", "99999", "8080"].into_iter().inspect(|_| {
        evaluated_invalid.set(evaluated_invalid.get() + 1);
    });
    let err_invalid_first = parse_all_ports(counted_invalid).unwrap_err();
    assert_eq!(
        *err_invalid_first.kind(),
        std::num::IntErrorKind::InvalidDigit
    );
    assert_eq!(evaluated_invalid.get(), 2);

    let evaluated_overflow = std::cell::Cell::new(0usize);
    let counted_overflow = ["80", "99999", "bad"].into_iter().inspect(|_| {
        evaluated_overflow.set(evaluated_overflow.get() + 1);
    });
    let err_overflow_first = parse_all_ports(counted_overflow).unwrap_err();
    assert_eq!(
        *err_overflow_first.kind(),
        std::num::IntErrorKind::PosOverflow
    );
    assert_eq!(evaluated_overflow.get(), 2);
}

#[test]
fn lesson_2_5_closures_fn_fnmut_and_fnonce() {
    let env_tag = String::from("node");
    let tagger = move |msg: &str| format!("{env_tag}:{msg}");
    assert_eq!(
        call_twice_fn("init", "ready", tagger),
        ("node:init".to_string(), "node:ready".to_string())
    );

    let mut captured = Vec::new();
    let matched = apply_threshold_counter(&[5, 25, 10, 40, 20], 20, |v| captured.push(v));
    assert_eq!(matched, 2);
    assert_eq!(captured, vec![25, 40]);
    assert_eq!(apply_threshold_counter(&[], 0, |_| {}), 0);

    let suffix = String::from("-done");
    let res = run_once_with_prefix("job", move |mut s| {
        s.push_str(&suffix);
        drop(suffix);
        s
    });
    assert_eq!(res, "job-done");
}

// --- اختبارات درسي 2.6 و 2.6ب: نمط Typestate و Newtype ---

#[test]
fn port_rejects_zero_and_accepts_valid_values() {
    let lib_ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
        .expect("lib.rs must parse cleanly");
    lib_ast
        .assert_non_exhaustive("src/lib.rs", &["ConnError"])
        .expect("حارس #[non_exhaustive] على ConnError");
    lib_ast
        .assert_newtype_private("src/lib.rs", "Port")
        .expect("حارس خصوصية الحقل الداخلي في Port");

    assert_eq!(Port::new(0), Err(ConnError::InvalidPort));
    assert_eq!(Port::new(1).unwrap().get(), 1);
    assert_eq!(Port::new(65535).unwrap().get(), 65535);
    let port = Port::new(8443).expect("المنفذ 8443 صالح");
    assert_eq!(port.get(), 8443);
    assert_eq!(std::mem::size_of::<Port>(), std::mem::size_of::<u16>());
    assert_eq!(std::mem::align_of::<Port>(), std::mem::align_of::<u16>());
}

#[test]
fn phantom_state_is_zero_sized() {
    fn assert_sealed<S: ConnectionState>() {}
    assert_sealed::<Disconnected>();
    assert_sealed::<Connected>();
    assert_sealed::<Authenticated>();

    assert_eq!(std::mem::size_of::<Disconnected>(), 0);
    assert_eq!(std::mem::size_of::<Connected>(), 0);
    assert_eq!(std::mem::size_of::<Authenticated>(), 0);
    assert_eq!(std::mem::size_of::<PhantomData<fn() -> Connected>>(), 0);
    assert_eq!(
        std::mem::size_of::<Connection<Disconnected>>(),
        std::mem::size_of::<Connection<Authenticated>>()
    );

    // تحقّق فعلي من عدم قبول المنفذ الصفري ومن صلاحية انتقال الحالة
    assert_eq!(Port::new(0), Err(ConnError::InvalidPort));
    let port = Port::new(443).unwrap();
    let connected = Connection::new("edge.local", port).connect().unwrap();
    assert_eq!(connected.host(), "edge.local");
    assert_eq!(connected.port().get(), 443);
}

#[test]
fn connection_is_send_and_debug_even_with_non_send_non_debug_state() {
    use rl_test_utils::assert_send;
    fn assert_debug<T: fmt::Debug>() {}

    assert_send::<Connection<Disconnected>>();
    assert_send::<Connection<Connected>>();
    assert_send::<Connection<Authenticated>>();

    // علامة حالة `!Send` و `!Debug`: يضمن `PhantomData<fn() -> State>` عدم وراثة `!Send`،
    // كما يضمن التنفيذ اليدوي لـ `Debug` عدم فرض قيد `State: Debug`.
    struct NonSendNonDebugState(#[expect(dead_code, reason = "علامة اختبار فقط")] Rc<()>);
    impl sealed::Sealed for NonSendNonDebugState {}
    impl ConnectionState for NonSendNonDebugState {}

    assert_send::<Connection<NonSendNonDebugState>>();
    assert_debug::<Connection<NonSendNonDebugState>>();

    let conn = Connection::new("api.local", Port::new(8443).unwrap());
    let formatted = format!("{conn:?}");
    assert!(formatted.contains("Connection"));
    assert!(formatted.contains("api.local"));
    assert!(formatted.contains("8443"));
}

#[test]
fn valid_typestate_lifecycle_succeeds() {
    let port = Port::new(443).unwrap();
    let conn = Connection::new("api.internal", port);
    assert_eq!(conn.host(), "api.internal");
    assert_eq!(conn.port().get(), 443);

    let conn = conn.connect().expect("يجب أن ينجح الاتصال");
    let conn = conn
        .authenticate("tok_secret_42")
        .expect("يجب أن تنجح المصادقة");
    let resp = conn
        .send_command("  PING  ")
        .expect("يجب أن ينجح إرسال الأمر");
    assert_eq!(resp, "api.internal:443> PING");

    let disconnected = conn.disconnect();
    assert_eq!(disconnected.host(), "api.internal");
    assert_eq!(disconnected.port().get(), 443);

    // إعادة الاتصال بعد القطع تثبت الحفاظ على الحقول وسلامة الدورة الكاملة
    let reconnected = disconnected.connect().expect("يجب أن تنجح إعادة الاتصال");
    assert_eq!(reconnected.host(), "api.internal");
}

#[test]
fn invalid_inputs_are_rejected_at_each_stage() {
    let port = Port::new(8080).unwrap();

    assert_eq!(
        Connection::new("", port).connect().unwrap_err(),
        ConnError::EmptyHost
    );
    assert_eq!(
        Connection::new("  \t\n ", port).connect().unwrap_err(),
        ConnError::EmptyHost
    );

    let connected = Connection::new("db.local", port).connect().unwrap();
    assert_eq!(
        connected.authenticate("bad_token").unwrap_err(),
        ConnError::InvalidToken
    );

    let connected = Connection::new("db.local", port).connect().unwrap();
    assert_eq!(
        connected.authenticate("tok_").unwrap_err(),
        ConnError::InvalidToken
    );

    let connected = Connection::new("db.local", port).connect().unwrap();
    assert_eq!(
        connected.authenticate("atok_123").unwrap_err(),
        ConnError::InvalidToken
    );

    let authed = Connection::new("db.local", port)
        .connect()
        .unwrap()
        .authenticate("tok_ok")
        .unwrap();
    assert_eq!(
        authed.send_command("   ").unwrap_err(),
        ConnError::EmptyCommand
    );
    assert_eq!(
        authed.send_command("\t\n").unwrap_err(),
        ConnError::EmptyCommand
    );
}

// --- اختبارات درس 2.7: HashMap Entry API و BTreeMap و BinaryHeap ---

#[test]
fn lesson_2_7_hashmap_entry_api_counts_frequencies() {
    let counts = count_frequencies(&["rust", "sys", "rust", "sec", "rust"]);
    assert_eq!(counts.get("rust"), Some(&3));
    assert_eq!(counts.get("sys"), Some(&1));
    assert_eq!(counts.get("sec"), Some(&1));
    assert_eq!(counts.len(), 3);
    assert!(count_frequencies(&[]).is_empty());
}

#[test]
fn lesson_2_7_btreemap_range_query_returns_ordered_entries() {
    let services = BTreeMap::from([(443, "https"), (22, "ssh"), (80, "http"), (8080, "alt")]);
    assert_eq!(
        ports_in_range(&services, 1, 1024),
        vec![(22, "ssh"), (80, "http"), (443, "https")]
    );
    assert_eq!(ports_in_range(&services, 80, 80), vec![(80, "http")]);
    assert_eq!(ports_in_range(&services, 9000, 9999), vec![]);
    assert_eq!(ports_in_range(&services, 500, 100), vec![]);
}

#[test]
fn lesson_2_7_binary_heap_selects_top_k_priorities() {
    let tasks = [
        (1, "info"),
        (9, "critical"),
        (5, "warn"),
        (7, "alert"),
        (7, "zebra"),
    ];
    assert_eq!(
        top_k_priorities(&tasks, 2),
        vec![(9, "critical"), (7, "zebra")]
    );
    assert_eq!(top_k_priorities(&tasks, 0), vec![]);
    assert_eq!(top_k_priorities(&tasks, 10).len(), 5);
    assert_eq!(
        top_k_priorities(&tasks, 10),
        vec![
            (9, "critical"),
            (7, "zebra"),
            (7, "alert"),
            (5, "warn"),
            (1, "info")
        ]
    );
    assert_eq!(top_k_priorities(&[], 3), vec![]);
}
