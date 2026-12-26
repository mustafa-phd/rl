use super::*;

#[tokio::test]
async fn insert_item_returning_fetches_full_row_in_single_query() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    assert_eq!(store.query_count(), 0);

    let inserted = store
        .insert_item_returning("nour", "staff-engineer")
        .await
        .unwrap();
    assert_eq!(store.query_count(), 1);
    assert!(inserted.id > 0);
    assert_eq!(inserted.name, "nour");
    assert_eq!(inserted.role, "staff-engineer");

    // خرق قيد UNIQUE يُرفض صراحةً دون إدراج صف مكرر
    assert!(
        store
            .insert_item_returning("nour", "duplicate")
            .await
            .is_err()
    );
    assert_eq!(store.get_by_id(inserted.id).await.unwrap(), Some(inserted));
}

#[tokio::test]
async fn crud_operations_work_in_memory() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    let id = store.insert_item("tariq", "principal").await.unwrap();
    let fetched = store.get_by_id(id).await.unwrap().unwrap();

    assert_eq!(fetched.id, id);
    assert_eq!(fetched.name, "tariq");
    assert_eq!(fetched.role, "principal");
    assert_eq!(store.find_by_name("tariq").await.unwrap(), Some(fetched));
    assert_eq!(store.count_items().await.unwrap(), 1);
}

#[tokio::test]
async fn parameterized_queries_neutralize_sql_injection() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    store.insert_item("admin", "owner").await.unwrap();

    // محاولة تجاوز شرط WHERE عبر حقن SQL
    let bypass = store.find_by_name("' OR '1'='1").await.unwrap();
    assert!(bypass.is_none());

    // محاولة إسقاط الجدول عبر حقن SQL
    let drop_attempt = store.find_by_name("'; DROP TABLE items; --").await.unwrap();
    assert!(drop_attempt.is_none());

    // الجدول ما زال سليمًا والبيانات محفوظة
    assert_eq!(store.count_items().await.unwrap(), 1);
    assert_eq!(
        store.find_by_name("admin").await.unwrap().map(|i| i.role),
        Some("owner".into())
    );
}

#[tokio::test]
async fn transaction_rolls_back_on_constraint_violation() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    store.insert_item("alice", "engineer").await.unwrap();

    // العنصر الثاني يخرق قيد UNIQUE على العمود name -> تتراجع المعاملة بالكامل
    let err = store
        .insert_batch_atomic(&[("bob", "reviewer"), ("alice", "duplicate")])
        .await;
    assert!(err.is_err());

    // لم يُحفظ "bob" لأن المعاملة تراجعت ذرّيًا
    assert!(store.find_by_name("bob").await.unwrap().is_none());
    assert_eq!(store.count_items().await.unwrap(), 1);
}

#[tokio::test]
async fn file_backed_store_enables_wal_busy_timeout_and_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("level05_wal.db");

    {
        let store = LibsqlStore::open_file(&db_path).await.unwrap();
        assert_wal_pragmas(&store).await;
        store.insert_item("layla", "sre").await.unwrap();
        assert_eq!(store.count_items().await.unwrap(), 1);
    }

    // إعادة فتح نفس الملف تثبت بقاء البيانات ونمط WAL على القرص.
    let reopened = LibsqlStore::open_file(&db_path).await.unwrap();
    assert_wal_pragmas(&reopened).await;
    let item = reopened.find_by_name("layla").await.unwrap().unwrap();
    assert_eq!(item.role, "sre");
    assert_eq!(reopened.count_items().await.unwrap(), 1);
}

#[tokio::test]
async fn wal_mode_allows_concurrent_readers_during_active_write_transaction() {
    let (_dir, _db_path, store) = open_temp_file_store("level05_concurrent.db").await;
    store.insert_item("initial", "admin").await.unwrap();

    let writer_conn = store.open_connection().await.unwrap();
    let reader_conn = store.open_connection().await.unwrap();

    // يبدأ الكاتب معاملة BEGIN IMMEDIATE ويدرج صفًا غير مُعتَمد بعد.
    let tx = writer_conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .await
        .unwrap();
    tx.execute(
        "INSERT INTO items (name, role) VALUES (?1, ?2)",
        params!["pending_writer", "engineer"],
    )
    .await
    .unwrap();

    let read_count = async || -> i64 {
        let mut rows = reader_conn
            .query("SELECT COUNT(*) FROM items", ())
            .await
            .unwrap();
        rows.next().await.unwrap().unwrap().get(0).unwrap()
    };

    // أثناء احتفاظ الكاتب بقفل الكتابة، يقرأ القارئ المتزامن اللقطة المعتمدة فورًا دون حجب!
    assert_eq!(read_count().await, 1);

    // بعد الاعتماد (commit) يرى القارئ الصف الجديد.
    tx.commit().await.unwrap();
    assert_eq!(read_count().await, 2);
}

#[tokio::test]
async fn begin_immediate_batch_commits_and_rolls_back_atomically() {
    let (_dir, _db_path, store) = open_temp_file_store("level05_immediate.db").await;

    // 1. اعتماد ناجح لدفعة داخل BEGIN IMMEDIATE
    store
        .insert_batch_immediate(&[("omar", "backend"), ("hana", "security")])
        .await
        .unwrap();
    assert_eq!(store.count_items().await.unwrap(), 2);

    // 2. خرق قيد UNIQUE داخل BEGIN IMMEDIATE يُعيد المعاملة بالكامل دون حفظ جزئي
    let err = store
        .insert_batch_immediate(&[("zain", "dba"), ("omar", "duplicate")])
        .await;
    assert!(err.is_err());
    assert!(store.find_by_name("zain").await.unwrap().is_none());
    assert_eq!(store.count_items().await.unwrap(), 2);
}

#[tokio::test]
async fn foreign_keys_pragma_is_enabled_on_every_connection() {
    let mem_store = LibsqlStore::open_in_memory().await.unwrap();
    assert!(mem_store.foreign_keys_enabled().await.unwrap());

    let (_dir, _db_path, file_store) = open_temp_file_store("level05_fk.db").await;
    assert!(file_store.foreign_keys_enabled().await.unwrap());

    let extra_conn = file_store.open_connection().await.unwrap();
    let mut rows = extra_conn.query("PRAGMA foreign_keys", ()).await.unwrap();
    let fk_val: i64 = rows.next().await.unwrap().unwrap().get(0).unwrap();
    assert_eq!(fk_val, 1);
}

#[tokio::test]
async fn open_connection_on_in_memory_returns_explicit_error() {
    let mem_store = LibsqlStore::open_in_memory().await.unwrap();
    let err = mem_store.open_connection().await.unwrap_err();
    assert!(
        matches!(err, LibsqlError::InMemoryAdditionalConnectionUnsupported),
        "expected explicit InMemoryAdditionalConnectionUnsupported error, got: {err:?}"
    );
    assert!(err.to_string().contains(":memory:"));
}

#[tokio::test]
async fn ping_runs_select_1_on_empty_and_populated_tables() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    let before = store.query_count();
    store.ping().await.unwrap();
    assert_eq!(store.query_count() - before, 1);

    store.insert_item("item-1", "alice").await.unwrap();
    store.insert_item("item-2", "bob").await.unwrap();
    let before_pop = store.query_count();
    store.ping().await.unwrap();
    assert_eq!(store.query_count() - before_pop, 1);
}

#[tokio::test]
async fn get_by_id_for_owner_enforces_owner_predicate_in_sql() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    let alice_item = store
        .insert_item_returning("secret-note", "alice")
        .await
        .unwrap();

    let owner_hit = store
        .get_by_id_for_owner(alice_item.id, "alice")
        .await
        .unwrap();
    assert_eq!(owner_hit.as_ref(), Some(&alice_item));

    let foreign_miss = store
        .get_by_id_for_owner(alice_item.id, "bob")
        .await
        .unwrap();
    assert_eq!(foreign_miss, None);

    let missing_id = store.get_by_id_for_owner(999_999, "alice").await.unwrap();
    assert_eq!(missing_id, None);
}

#[tokio::test]
async fn real_sql_injection_leaks_rows_with_format_and_returns_zero_with_params() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    store.init_users_and_orders_schema().await.unwrap();

    store.insert_user("alice", "member").await.unwrap();
    store.insert_user("bob", "member").await.unwrap();
    store.insert_user("admin", "superadmin").await.unwrap();

    let payload = "' OR '1'='1";

    // 1. الاستعلام المصاب بدمج النص (`format!`) يسرّب فعلًا جميع الصفوف بما فيها حساب admin!
    let leaked_rows: Vec<(String, String)> = store
        .with_connection(async |conn| {
            let vulnerable_sql =
                format!("SELECT username, role FROM users WHERE username = '{payload}'");
            let mut rows = conn.query(&vulnerable_sql, ()).await?;
            let mut leaked = Vec::new();
            while let Some(row) = rows.next().await? {
                leaked.push((row.get(0)?, row.get(1)?));
            }
            Ok(leaked)
        })
        .await
        .unwrap();

    assert_eq!(
        leaked_rows.len(),
        3,
        "vulnerable string-formatted SQL must actually leak all 3 rows"
    );
    assert!(
        leaked_rows
            .iter()
            .any(|(u, r)| u == "admin" && r == "superadmin"),
        "vulnerable SQL must leak the admin row, got: {leaked_rows:?}"
    );

    // 2. الاستعلام المعلَّم (`params![payload]`) بالحمولة نفسها يعيد 0 صفوف!
    let safe_rows = store.find_users_by_username_safe(payload).await.unwrap();
    assert!(
        safe_rows.is_empty(),
        "parameterized query must return 0 rows for SQLi payload, got: {safe_rows:?}"
    );

    // 3. الاستعلام المعلَّم لاسم مستخدم شرعي يعيد صفّه فقط.
    let alice_rows = store.find_users_by_username_safe("alice").await.unwrap();
    assert_eq!(alice_rows.len(), 1);
    assert_eq!(alice_rows[0].username, "alice");
    assert_eq!(alice_rows[0].role, "member");
}

#[tokio::test]
async fn relational_inner_join_left_join_and_foreign_key_enforcement() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    store.init_users_and_orders_schema().await.unwrap();

    let alice_id = store.insert_user("alice", "member").await.unwrap();
    let bob_id = store.insert_user("bob", "member").await.unwrap();
    let _charlie_id = store.insert_user("charlie", "member").await.unwrap();

    store.insert_order(alice_id, 1500).await.unwrap();
    store.insert_order(alice_id, 2500).await.unwrap();
    store.insert_order(bob_id, 900).await.unwrap();

    // خرق المفتاح الأجنبي (`FOREIGN KEY`) لـ user_id غير موجود يُرفض صراحةً.
    assert!(store.insert_order(999_999, 500).await.is_err());

    // INNER JOIN يعيد المستخدمين الذين لديهم طلبات فقط (يستبعد charlie).
    let inner = store.query_user_orders_inner_join().await.unwrap();
    assert_eq!(
        inner,
        vec![
            ("alice".to_string(), 1500),
            ("alice".to_string(), 2500),
            ("bob".to_string(), 900),
        ]
    );

    // LEFT JOIN يعيد جميع المستخدمين بمن فيهم charlie بقيمة None.
    let left = store.query_user_orders_left_join().await.unwrap();
    assert_eq!(
        left,
        vec![
            UserOrderRow {
                username: "alice".to_string(),
                order_total_cents: Some(1500),
            },
            UserOrderRow {
                username: "alice".to_string(),
                order_total_cents: Some(2500),
            },
            UserOrderRow {
                username: "bob".to_string(),
                order_total_cents: Some(900),
            },
            UserOrderRow {
                username: "charlie".to_string(),
                order_total_cents: None,
            },
        ]
    );
}

#[tokio::test]
async fn btree_index_changes_explain_query_plan_from_scan_to_search_using_index() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    store.init_users_and_orders_schema().await.unwrap();

    let alice_id = store.insert_user("alice", "member").await.unwrap();
    store.insert_order(alice_id, 1000).await.unwrap();

    // قبل إنشاء الفهرس: مسح كامل للجدول (SCAN orders).
    let before_plan = store.explain_orders_by_user_plan().await.unwrap();
    let before_joined = before_plan.join(" | ");
    assert!(
        before_joined.contains("SCAN orders"),
        "expected full table SCAN before index, got: {before_joined}"
    );
    assert!(
        !before_joined.contains("USING INDEX"),
        "did not expect USING INDEX before CREATE INDEX, got: {before_joined}"
    );

    // بعد إنشاء فهرس B-Tree: بحث مفهرس (SEARCH orders USING INDEX idx_orders_user_id).
    store.create_orders_user_index().await.unwrap();
    let after_plan = store.explain_orders_by_user_plan().await.unwrap();
    let after_joined = after_plan.join(" | ");
    assert!(
        after_joined.contains("SEARCH orders USING INDEX idx_orders_user_id"),
        "expected SEARCH ... USING INDEX idx_orders_user_id after CREATE INDEX, got: {after_joined}"
    );
}

#[tokio::test]
async fn atomic_user_and_order_transaction_commits_and_rolls_back_on_error() {
    let store = LibsqlStore::open_in_memory().await.unwrap();
    store.init_users_and_orders_schema().await.unwrap();

    // 1. BEGIN / COMMIT ناجح يحفظ المستخدم والطلب معًا.
    let (uid, oid) = store
        .create_user_with_order_atomic("dina", "customer", 4200)
        .await
        .unwrap();
    assert!(uid > 0 && oid > 0);
    assert_eq!(
        store
            .find_users_by_username_safe("dina")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.query_user_orders_inner_join().await.unwrap(),
        vec![("dina".to_string(), 4200)]
    );

    // 2. فشل قيد CHECK (total_cents <= 0) يؤدي إلى ROLLBACK كامل فلا يُحفظ المستخدم "eve".
    let err = store
        .create_user_with_order_atomic("eve", "customer", -100)
        .await;
    assert!(err.is_err());
    assert!(
        store
            .find_users_by_username_safe("eve")
            .await
            .unwrap()
            .is_empty(),
        "rolled-back user must not persist after order CHECK failure"
    );
}
