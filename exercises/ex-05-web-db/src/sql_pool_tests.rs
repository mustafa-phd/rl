use super::*;

#[test]
fn prepared_query_keeps_static_sql_and_binds_parameters_safely() {
    let sql = "SELECT id FROM users WHERE email = $1 AND active = $2";
    let q = PreparedQuery::new(sql).bind_text("' OR '1'='1").bind_int(1);

    assert_eq!(q.sql(), sql);
    assert_eq!(
        q.params(),
        &[
            SqlParam::Text(String::from("' OR '1'='1")),
            SqlParam::Int(1),
        ]
    );
}

#[test]
fn build_where_filter_assigns_sequential_placeholders_without_injection() {
    assert_eq!(
        build_where_filter(Some(21), Some("admin")),
        (
            String::from("age >= $1 AND role = $2"),
            vec![SqlParam::Int(21), SqlParam::Text(String::from("admin"))],
        )
    );
    assert_eq!(
        build_where_filter(None, Some("user")),
        (
            String::from("role = $1"),
            vec![SqlParam::Text(String::from("user"))],
        )
    );
    assert_eq!(
        build_where_filter(Some(18), None),
        (String::from("age >= $1"), vec![SqlParam::Int(18)])
    );
    assert_eq!(build_where_filter(None, None), (String::new(), Vec::new()));

    // حمولة حقن SQL تبقى داخل المعاملات المربوطة ولا تدخل نص الاستعلام
    for payload in [
        "' OR '1'='1",
        "'; DROP TABLE users; --",
        "admin' UNION SELECT password FROM secrets --",
    ] {
        let (clause, params) = build_where_filter(None, Some(payload));
        assert_eq!(clause, "role = $1");
        assert_eq!(params, vec![SqlParam::Text(String::from(payload))]);
    }

    // CMU 15-445 Hash Inner Join: يربط الطلبات بالعملاء المطابقين بترتيب orders ويستبعد غير المطابق
    let customers = vec![
        CustomerRecord {
            id: 1,
            name: "Alice".into(),
        },
        CustomerRecord {
            id: 2,
            name: "Bob".into(),
        },
    ];
    let orders = vec![
        OrderRecord {
            order_id: 101,
            customer_id: 2,
            amount_cents: 4_500,
        },
        OrderRecord {
            order_id: 102,
            customer_id: 999,
            amount_cents: 1_000,
        },
        OrderRecord {
            order_id: 103,
            customer_id: 1,
            amount_cents: 9_900,
        },
    ];
    assert_eq!(
        hash_inner_join_orders(&customers, &orders),
        vec![
            JoinedOrderRecord {
                order_id: 101,
                customer_name: "Bob".into(),
                amount_cents: 4_500,
            },
            JoinedOrderRecord {
                order_id: 103,
                customer_name: "Alice".into(),
                amount_cents: 9_900,
            },
        ]
    );
    assert!(hash_inner_join_orders(&[], &orders).is_empty());
}

#[test]
fn pool_enforces_max_connections_and_releases_automatically_on_drop() {
    let pool = Pool::new(2);
    assert_eq!(pool.max_connections(), 2);
    assert_eq!(pool.active(), 0);

    let g1 = pool.acquire().expect("first slot must succeed");
    assert_eq!(pool.active(), 1);
    let g2 = pool.acquire().expect("second slot must succeed");
    assert_eq!(pool.active(), 2);
    assert_eq!(pool.acquire().unwrap_err(), PoolError::Exhausted);
    assert_eq!(pool.active(), 2);

    drop(g1);
    assert_eq!(pool.active(), 1);
    let g3 = pool.acquire().expect("reclaimed slot must succeed");
    assert_eq!(pool.active(), 2);

    drop(g2);
    drop(g3);
    assert_eq!(pool.active(), 0);

    let zero_pool = Pool::new(0);
    assert_eq!(zero_pool.acquire().unwrap_err(), PoolError::Exhausted);
}

#[test]
fn pool_guard_drop_reclaims_slot_on_early_return_and_panic() {
    let pool = Pool::new(1);

    let early_return = || -> Result<(), &'static str> {
        let _guard = pool.acquire().expect("slot must be acquired");
        assert_eq!(pool.active(), 1);
        assert_eq!(pool.acquire().unwrap_err(), PoolError::Exhausted);
        Err("query failed")?;
        Ok(())
    };
    assert_eq!(early_return(), Err("query failed"));
    assert_eq!(pool.active(), 0);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = pool
            .acquire()
            .expect("slot must be available after ? error");
        assert_eq!(pool.active(), 1);
        panic!("simulated query panic");
    }));
    assert!(panicked.is_err());
    assert_eq!(pool.active(), 0);

    let _reacquired = pool
        .acquire()
        .expect("slot must be reclaimed automatically after panic");
    assert_eq!(pool.active(), 1);
}
