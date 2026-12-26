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
fn pool_enforces_max_connections_and_releases_without_underflow() {
    let mut pool = Pool::new(2);
    assert_eq!(pool.max_connections(), 2);
    assert_eq!(pool.active(), 0);

    assert_eq!(pool.acquire(), Ok(1));
    assert_eq!(pool.acquire(), Ok(2));
    assert_eq!(pool.acquire(), Err(PoolError::Exhausted));
    assert_eq!(pool.active(), 2);

    pool.release();
    assert_eq!(pool.active(), 1);
    assert_eq!(pool.acquire(), Ok(2));

    pool.release();
    pool.release();
    pool.release(); // لا فيضان سالب عند التحرير الزائد
    assert_eq!(pool.active(), 0);

    let mut zero_pool = Pool::new(0);
    assert_eq!(zero_pool.acquire(), Err(PoolError::Exhausted));
}
