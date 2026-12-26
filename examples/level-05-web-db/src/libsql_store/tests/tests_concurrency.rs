use super::*;

async fn assert_concurrent_batches_have_zero_nested_begin_errors(store: Arc<LibsqlStore>) {
    const TASKS: usize = 12;
    const ITEMS_PER_BATCH: usize = 5;

    let barrier = Arc::new(Barrier::new(TASKS));
    let mut handles = Vec::with_capacity(TASKS);

    for task_idx in 0..TASKS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let owned: Vec<(String, String)> = (0..ITEMS_PER_BATCH)
                .map(|item_idx| {
                    (
                        format!("batch_t{task_idx}_i{item_idx}"),
                        format!("role_{task_idx}"),
                    )
                })
                .collect();
            let refs: Vec<(&str, &str)> = owned
                .iter()
                .map(|(n, r)| (n.as_str(), r.as_str()))
                .collect();

            barrier.wait().await;
            if task_idx % 2 == 0 {
                store.insert_batch_immediate(&refs).await
            } else {
                store.insert_batch_atomic(&refs).await
            }
        }));
    }

    for handle in handles {
        let result = handle.await.unwrap();
        assert!(
            result.is_ok(),
            "concurrent batch failed unexpectedly: {result:?}"
        );
    }

    assert_eq!(
        store.count_items().await.unwrap(),
        (TASKS * ITEMS_PER_BATCH) as i64
    );
}

async fn assert_zero_dirty_reads_during_failing_batches(store: Arc<LibsqlStore>) {
    use std::sync::atomic::AtomicBool;

    store.insert_item("seed_row", "owner").await.unwrap();

    const WRITERS: usize = 4;
    const READERS: usize = 4;
    const ROUNDS: usize = 8;

    let barrier = Arc::new(Barrier::new(WRITERS + READERS));
    let done = Arc::new(AtomicBool::new(false));
    let dirty_reads = Arc::new(AtomicUsize::new(0));

    let mut writer_handles = Vec::with_capacity(WRITERS);
    for w in 0..WRITERS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        writer_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            run_failing_anchor_batches(&store, w, ROUNDS, 12, "uncommitted", "temp", "seed_row")
                .await;
        }));
    }

    let mut reader_handles = Vec::with_capacity(READERS);
    for _ in 0..READERS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let done = Arc::clone(&done);
        let dirty_reads = Arc::clone(&dirty_reads);
        reader_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            while !done.load(Ordering::Acquire) {
                if store.count_items().await.unwrap() != 1 {
                    dirty_reads.fetch_add(1, Ordering::Relaxed);
                }
                tokio::task::yield_now().await;
            }
        }));
    }

    for h in writer_handles {
        h.await.unwrap();
    }
    done.store(true, Ordering::Release);
    for h in reader_handles {
        h.await.unwrap();
    }

    assert_eq!(dirty_reads.load(Ordering::Relaxed), 0);
    assert_eq!(store.count_items().await.unwrap(), 1);
}

async fn assert_acknowledged_inserts_survive_concurrent_rollbacks(store: Arc<LibsqlStore>) {
    store.insert_item("conflict_anchor", "owner").await.unwrap();

    const INSERTERS: usize = 24;
    const ROLLBACK_WORKERS: usize = 6;
    const ROLLBACK_ROUNDS: usize = 8;

    let barrier = Arc::new(Barrier::new(INSERTERS + ROLLBACK_WORKERS));
    let mut insert_handles = Vec::with_capacity(INSERTERS);
    let mut rollback_handles = Vec::with_capacity(ROLLBACK_WORKERS);

    for idx in 0..INSERTERS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        insert_handles.push(tokio::spawn(async move {
            let name = format!("ack_item_{idx}");
            barrier.wait().await;
            let id = store.insert_item(&name, "writer").await.unwrap();
            (id, name)
        }));
    }

    for w in 0..ROLLBACK_WORKERS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        rollback_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            run_failing_anchor_batches(
                &store,
                w,
                ROLLBACK_ROUNDS,
                10,
                "rb",
                "ephemeral",
                "conflict_anchor",
            )
            .await;
        }));
    }

    let mut acknowledged = Vec::with_capacity(INSERTERS);
    for h in insert_handles {
        acknowledged.push(h.await.unwrap());
    }
    for h in rollback_handles {
        h.await.unwrap();
    }

    assert_eq!(store.count_items().await.unwrap(), (1 + INSERTERS) as i64);
    for (id, name) in acknowledged {
        let item = store.find_by_name(&name).await.unwrap();
        assert!(
            item.is_some(),
            "acknowledged insert '{name}' (id={id}) was lost after concurrent rollback"
        );
        assert_eq!(item.unwrap().id, id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_store_concurrent_transactions_are_isolated() {
    // 1. Concurrent batches with zero nested-BEGIN errors + active WAL/FK/busy_timeout
    let (_dir1, _, store1) = open_temp_file_store("batches.db").await;
    assert_wal_pragmas(&store1).await;
    assert!(store1.foreign_keys_enabled().await.unwrap());
    assert_concurrent_batches_have_zero_nested_begin_errors(Arc::new(store1)).await;

    // 2. Zero dirty reads during failing write batches
    let (_dir2, _, store2) = open_temp_file_store("dirty_reads.db").await;
    assert_zero_dirty_reads_during_failing_batches(Arc::new(store2)).await;

    // 3. Zero lost acknowledged insert_item writes on concurrent batch rollback
    let (_dir3, _, store3) = open_temp_file_store("rollback_loss.db").await;
    assert_acknowledged_inserts_survive_concurrent_rollbacks(Arc::new(store3)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_memory_store_concurrent_transactions_are_serialized() {
    // 1. Concurrent batches with zero nested-BEGIN errors
    let store1 = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
    assert!(store1.foreign_keys_enabled().await.unwrap());
    assert_eq!(store1.busy_timeout_ms().await.unwrap(), 5000);
    assert_concurrent_batches_have_zero_nested_begin_errors(store1).await;

    // 2. Zero dirty reads during failing write batches
    let store2 = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
    assert_zero_dirty_reads_during_failing_batches(store2).await;

    // 3. Zero lost acknowledged insert_item writes on concurrent batch rollback
    let store3 = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
    assert_acknowledged_inserts_survive_concurrent_rollbacks(store3).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_file_waits_for_concurrent_write_lock_instead_of_sqlite_busy() {
    use std::time::Duration;
    use tokio::sync::oneshot;

    let (_dir, db_path, initial_store) =
        open_temp_file_store("level05_open_file_busy_timeout.db").await;
    let writer_conn = initial_store.open_connection().await.unwrap();

    let (lock_acquired_tx, lock_acquired_rx) = oneshot::channel();
    let writer_handle = tokio::spawn(async move {
        let tx = writer_conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await
            .unwrap();
        tx.execute(
            "INSERT INTO items (name, role) VALUES (?1, ?2)",
            params!["concurrent_writer_row", "maintainer"],
        )
        .await
        .unwrap();
        lock_acquired_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(75)).await;
        tx.commit().await.unwrap();
    });

    lock_acquired_rx.await.unwrap();

    let reopened = LibsqlStore::open_file(&db_path)
        .await
        .expect("open_file must wait for active write lock via busy_timeout instead of failing with SQLITE_BUSY");
    writer_handle.await.unwrap();

    assert_wal_pragmas(&reopened).await;
    assert!(reopened.foreign_keys_enabled().await.unwrap());
    let item = reopened
        .find_by_name("concurrent_writer_row")
        .await
        .unwrap()
        .expect("committed row from concurrent writer must be visible");
    assert_eq!(item.role, "maintainer");
}

#[tokio::test]
async fn file_pool_reuses_preconfigured_connections_and_discards_failed_tx_connections() {
    let (_dir, _db_path, store) = open_temp_file_store("level05_pool_reuse.db").await;
    let pool = file_pool(&store);

    // الاتصال المبدئي من open_file مهيأ مسبقًا ومحفوظ داخل المجمّع (PRAGMA مرة واحدة فقط)
    assert_eq!(pool.pragma_setup_count(), 1);
    assert_eq!(pool.idle_len(), 1);

    // 20 عملية متتالية (قراءة وكتابة ومعاملة ناجحة) تعيد استخدام نفس الاتصال دون إعادة تشغيل PRAGMA
    for i in 0..10 {
        let name = format!("pooled_item_{i}");
        let id = store.insert_item(&name, "worker").await.unwrap();
        let fetched = store.get_by_id(id).await.unwrap().unwrap();
        assert_eq!(fetched.name, name);
    }
    assert!(store.foreign_keys_enabled().await.unwrap());
    assert_eq!(store.busy_timeout_ms().await.unwrap(), 5000);
    store
        .insert_batch_immediate(&[("batch_ok_1", "ops"), ("batch_ok_2", "ops")])
        .await
        .unwrap();

    assert_eq!(
        pool.pragma_setup_count(),
        1,
        "sequential file queries must reuse pooled connection without re-running PRAGMAs"
    );
    assert_eq!(pool.idle_len(), 1);

    // عند فشل معاملة (خرق UNIQUE) يُتخلَّص من الاتصال الملوّث بدل إعادته للمجمّع
    let err = store
        .insert_batch_immediate(&[("temp_discard", "ops"), ("batch_ok_1", "dup")])
        .await;
    assert!(err.is_err());
    assert_eq!(
        pool.idle_len(),
        0,
        "failed transaction connection must be discarded instead of returned to pool"
    );

    // الاستعلام التالي يفتح اتصالًا نظيفًا مهيأً بـ PRAGMA مرة واحدة ثم يعيد استخدامه
    assert_eq!(store.count_items().await.unwrap(), 12);
    assert_eq!(pool.pragma_setup_count(), 2);
    assert_eq!(pool.idle_len(), 1);
    assert!(store.foreign_keys_enabled().await.unwrap());
    assert_eq!(pool.pragma_setup_count(), 2);
}

#[tokio::test]
async fn file_pool_returns_pool_closed_error_when_semaphore_is_closed() {
    let (_dir, _db_path, store) = open_temp_file_store("level05_pool_closed.db").await;
    let pool = file_pool(&store);

    pool.semaphore.close();

    let direct_err = pool.with_conn(async |_conn| Ok(())).await.unwrap_err();
    assert!(
        matches!(direct_err, LibsqlError::PoolClosed),
        "expected LibsqlError::PoolClosed from FilePool::with_conn, got: {direct_err:?}"
    );
    assert!(direct_err.to_string().contains("closed"));

    let store_err = store.count_items().await.unwrap_err();
    assert!(
        matches!(store_err, LibsqlError::PoolClosed),
        "expected LibsqlError::PoolClosed from LibsqlStore::count_items, got: {store_err:?}"
    );
}
