use super::*;

#[test]
fn libsql_positional_query_binds_params_without_interpolation() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("db_tx.rs"))
        .expect("db_tx.rs must parse cleanly");
    ast.assert_non_exhaustive("src/db_tx.rs", &["DbTxError"])
        .expect("حارس #[non_exhaustive] على DbTxError");

    let q = build_libsql_insert_item("' OR '1'='1", "'; DROP TABLE items; --");

    assert_eq!(
        q.sql(),
        "INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id"
    );
    assert_eq!(
        q.params(),
        &[
            LibsqlParam::Text("' OR '1'='1".to_string()),
            LibsqlParam::Text("'; DROP TABLE items; --".to_string()),
        ]
    );
    assert_eq!(q.validate_placeholders(), Ok(()));

    let with_int_and_null =
        LibsqlPositionalQuery::new("UPDATE items SET role = ?1, score = ?2 WHERE id = ?3")
            .bind_null()
            .bind_int(42)
            .bind_int(7);
    assert_eq!(
        with_int_and_null.params(),
        &[LibsqlParam::Null, LibsqlParam::Int(42), LibsqlParam::Int(7)]
    );
    assert_eq!(with_int_and_null.validate_placeholders(), Ok(()));
}

#[test]
fn libsql_positional_query_detects_placeholder_mismatch() {
    let missing_second =
        LibsqlPositionalQuery::new("INSERT INTO items (name, role) VALUES (?1, ?2)")
            .bind_text("alice");
    assert_eq!(
        missing_second.validate_placeholders(),
        Err(DbTxError::PlaceholderMismatch {
            expected: 2,
            provided: 1,
        })
    );

    let gap_in_indices = LibsqlPositionalQuery::new("SELECT * FROM items WHERE a = ?1 AND b = ?3")
        .bind_int(1)
        .bind_int(2)
        .bind_int(3);
    assert_eq!(
        gap_in_indices.validate_placeholders(),
        Err(DbTxError::PlaceholderMismatch {
            expected: 3,
            provided: 3,
        })
    );

    let zero_index = LibsqlPositionalQuery::new("SELECT * FROM items WHERE id = ?0").bind_int(1);
    assert_eq!(
        zero_index.validate_placeholders(),
        Err(DbTxError::PlaceholderMismatch {
            expected: 0,
            provided: 1,
        })
    );
}

#[test]
fn startup_pragmas_require_busy_timeout_before_wal_and_foreign_keys() {
    let valid = [
        PragmaCmd::BusyTimeout(5000),
        PragmaCmd::ForeignKeys(true),
        PragmaCmd::SynchronousNormal,
        PragmaCmd::JournalModeWal,
    ];
    assert_eq!(validate_startup_pragmas(&valid), Ok(()));

    let wal_first = [
        PragmaCmd::JournalModeWal,
        PragmaCmd::BusyTimeout(5000),
        PragmaCmd::ForeignKeys(true),
    ];
    assert_eq!(
        validate_startup_pragmas(&wal_first),
        Err(DbTxError::MissingBusyTimeoutBeforeWal)
    );

    let zero_timeout = [
        PragmaCmd::BusyTimeout(0),
        PragmaCmd::ForeignKeys(true),
        PragmaCmd::JournalModeWal,
    ];
    assert_eq!(
        validate_startup_pragmas(&zero_timeout),
        Err(DbTxError::ZeroBusyTimeout)
    );

    let missing_fk = [PragmaCmd::BusyTimeout(5000), PragmaCmd::JournalModeWal];
    assert_eq!(
        validate_startup_pragmas(&missing_fk),
        Err(DbTxError::MissingForeignKeys)
    );
}

fn expect_acquired(outcome: Result<WriterLockOutcome<'_>, DbTxError>) -> LockGuard<'_> {
    match outcome {
        Ok(WriterLockOutcome::Acquired(guard)) => guard,
        other => panic!("expected Ok(WriterLockOutcome::Acquired(_)), got {other:?}"),
    }
}

fn expect_queued(outcome: Result<WriterLockOutcome<'_>, DbTxError>) -> LockGuard<'_> {
    match outcome {
        Ok(WriterLockOutcome::Queued(guard)) => guard,
        other => panic!("expected Ok(WriterLockOutcome::Queued(_)), got {other:?}"),
    }
}

#[test]
fn begin_deferred_upgrade_deadlocks_while_begin_immediate_serializes() {
    // 1. معاملتان BEGIN DEFERRED تقرآن معًا: تنجح الأولى في الترقية إلى RESERVED،
    //    وتفشل الثانية فورًا بـ WriteUpgradeDeadlock حتى مع busy_timeout > 0!
    let deferred_coord = LockCoordinator::new(5000);
    let mut g1 = expect_acquired(deferred_coord.begin(1, TxBehavior::Deferred));
    let mut g2 = expect_acquired(deferred_coord.begin(2, TxBehavior::Deferred));
    assert_eq!(g1.tx_id(), 1);
    assert_eq!(g2.tx_id(), 2);
    assert_eq!(deferred_coord.active_shared_readers(), 2);
    assert_eq!(g1.upgrade_to_write(), Ok(()));
    assert_eq!(deferred_coord.reserved_writer(), Some(1));
    assert_eq!(deferred_coord.active_shared_readers(), 2);
    assert_eq!(g2.upgrade_to_write(), Err(DbTxError::WriteUpgradeDeadlock));
    drop(g1);
    assert_eq!(deferred_coord.reserved_writer(), None);
    assert_eq!(deferred_coord.active_shared_readers(), 1);
    drop(g2);
    assert_eq!(deferred_coord.active_shared_readers(), 0);

    // 2. BEGIN IMMEDIATE مع busy_timeout > 0 يصطف الكتّاب في طابور FIFO ويُرقّي التالي تلقائيًا عند Drop
    let immediate_coord = LockCoordinator::new(5000);
    let g10 = expect_acquired(immediate_coord.begin(10, TxBehavior::Immediate));
    assert_eq!(immediate_coord.reserved_writer(), Some(10));
    assert_eq!(immediate_coord.waiting_writers(), 0);
    let g11 = expect_queued(immediate_coord.begin(11, TxBehavior::Immediate));
    assert_eq!(immediate_coord.reserved_writer(), Some(10));
    assert_eq!(immediate_coord.waiting_writers(), 1);
    let g12 = expect_queued(immediate_coord.begin(12, TxBehavior::Immediate));
    assert_eq!(immediate_coord.waiting_writers(), 2);

    drop(g10);
    assert_eq!(immediate_coord.reserved_writer(), Some(11));
    assert_eq!(immediate_coord.waiting_writers(), 1);
    drop(g11);
    assert_eq!(immediate_coord.reserved_writer(), Some(12));
    assert_eq!(immediate_coord.waiting_writers(), 0);
    drop(g12);
    assert_eq!(immediate_coord.reserved_writer(), None);
    assert_eq!(immediate_coord.waiting_writers(), 0);

    // 3. BEGIN IMMEDIATE مع busy_timeout == 0 يرفض الكاتب الثاني فورًا بـ WriteLockBusy
    let no_wait_coord = LockCoordinator::new(0);
    let _g20 = expect_acquired(no_wait_coord.begin(20, TxBehavior::Immediate));
    assert_eq!(
        no_wait_coord.begin(21, TxBehavior::Immediate).unwrap_err(),
        DbTxError::WriteLockBusy
    );
    assert_eq!(no_wait_coord.reserved_writer(), Some(20));
    assert_eq!(no_wait_coord.waiting_writers(), 0);
}

#[test]
fn lock_coordinator_preserves_readers_and_rejects_invalid_transitions() {
    let coord = LockCoordinator::new(5000);

    // تداخل قارئ Deferred مع كاتب Immediate + كاتب ثانٍ في الطابور
    let mut g1 = expect_acquired(coord.begin(1, TxBehavior::Deferred));
    let g10 = expect_acquired(coord.begin(10, TxBehavior::Immediate));
    let mut g11 = expect_queued(coord.begin(11, TxBehavior::Immediate));
    assert_eq!(coord.active_shared_readers(), 1);
    assert_eq!(coord.reserved_writer(), Some(10));
    assert_eq!(coord.waiting_writers(), 1);

    // رفض المعرّفات المكررة (سواء النشطة أو المنتظِرة في الطابور)
    assert_eq!(
        coord.begin(1, TxBehavior::Deferred).unwrap_err(),
        DbTxError::TransactionAlreadyActive(1)
    );
    assert_eq!(
        coord.begin(11, TxBehavior::Immediate).unwrap_err(),
        DbTxError::TransactionAlreadyActive(11)
    );

    // رفض ترقية معاملة ما زالت في طابور الانتظار
    assert_eq!(
        g11.upgrade_to_write(),
        Err(DbTxError::UnknownTransaction(11))
    );
    // ومحاولة ترقية قارئ Deferred أثناء وجود كاتب RESERVED تُفشل بـ Deadlock فوري
    assert_eq!(g1.upgrade_to_write(), Err(DbTxError::WriteUpgradeDeadlock));

    // إسقاط الكاتب Immediate يرقّي الكاتب التالي دون المساس بعداد القراء المشتركين
    drop(g10);
    assert_eq!(coord.reserved_writer(), Some(11));
    assert_eq!(coord.waiting_writers(), 0);
    assert_eq!(coord.active_shared_readers(), 1);

    // إسقاط الكاتب 11 يبقي القارئ 1 نشطًا حتى يُسقَط هو نفسه
    drop(g11);
    assert_eq!(coord.reserved_writer(), None);
    assert_eq!(coord.active_shared_readers(), 1);

    drop(g1);
    assert_eq!(coord.active_shared_readers(), 0);
}

#[test]
fn lock_guard_drop_releases_and_promotes_fifo_waiter_on_early_return_and_panic() {
    let coord = LockCoordinator::new(5000);

    // 1) عودة مبكرة عبر `?` تحرّر القفل وترقّي الكاتب التالي تلقائيًا
    let early_return = || -> Result<(), &'static str> {
        let _active = expect_acquired(coord.begin(100, TxBehavior::Immediate));
        let _queued = expect_queued(coord.begin(101, TxBehavior::Immediate));
        assert_eq!(coord.reserved_writer(), Some(100));
        assert_eq!(coord.waiting_writers(), 1);
        Err("sql constraint violation")?;
        Ok(())
    };
    assert_eq!(early_return(), Err("sql constraint violation"));
    assert_eq!(coord.reserved_writer(), None);
    assert_eq!(coord.waiting_writers(), 0);

    // 2) ذعر (`panic`) أثناء حمل قفل RESERVED يحرّر القفل ويرقّي الكاتب التالي المنتظر في الطابور
    let mut queued_outside: Option<LockGuard<'_>> = None;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _active = expect_acquired(coord.begin(200, TxBehavior::Immediate));
        queued_outside = Some(expect_queued(coord.begin(201, TxBehavior::Immediate)));
        assert_eq!(coord.reserved_writer(), Some(200));
        assert_eq!(coord.waiting_writers(), 1);
        panic!("simulated tx panic");
    }));
    assert!(panicked.is_err());
    assert_eq!(coord.reserved_writer(), Some(201));
    assert_eq!(coord.waiting_writers(), 0);

    drop(queued_outside);
    assert_eq!(coord.reserved_writer(), None);
    assert_eq!(coord.waiting_writers(), 0);
}

#[test]
fn acid_log_commits_atomically_and_rolls_back_on_error() {
    let mut log = AcidKvLog::new();
    assert!(log.is_empty());

    log.insert_batch_atomic(&[("alice", "engineer"), ("bob", "reviewer")])
        .expect("initial batch must commit");
    assert_eq!(log.len(), 2);
    assert_eq!(log.get("alice"), Some("engineer"));
    assert_eq!(log.get("bob"), Some("reviewer"));
    assert_eq!(log.rolled_back_count(), 0);

    // العنصر الثاني يخرق التفرد -> يجب تراجع "charlie" بالكامل دون حفظ جزئي
    let err = log.insert_batch_atomic(&[("charlie", "dba"), ("alice", "duplicate")]);
    assert_eq!(err, Err(DbTxError::DuplicateKey("alice".to_string())));
    assert_eq!(log.get("charlie"), None);
    assert_eq!(log.len(), 2);
    assert_eq!(log.rolled_back_count(), 1);
}

#[test]
fn acid_uncommitted_transaction_rolls_back_on_drop() {
    let mut log = AcidKvLog::new();
    {
        let mut tx = log.begin_write();
        tx.insert_unique("seed", "committed").unwrap();
        tx.commit();
    }
    assert_eq!(log.get("seed"), Some("committed"));
    assert_eq!(log.rolled_back_count(), 0);

    // إسقاط معاملة كتابة دون استدعاء commit() -> تراجع تلقائي عبر Drop
    {
        let mut tx = log.begin_write();
        tx.insert_unique("ghost", "uncommitted").unwrap();
        drop(tx);
    }

    assert_eq!(log.get("seed"), Some("committed"));
    assert_eq!(log.get("ghost"), None);
    assert_eq!(log.len(), 1);
    assert_eq!(log.rolled_back_count(), 1);
}

#[test]
fn lock_coordinator_enforces_active_tx_and_writer_queue_bounds() {
    let coord = LockCoordinator::with_limits(5000, 2, 1);
    assert_eq!(coord.max_active_txs(), 2);
    assert_eq!(coord.max_waiting_writers(), 1);

    let _r1 = expect_acquired(coord.begin(1, TxBehavior::Deferred));
    let _w2 = expect_acquired(coord.begin(2, TxBehavior::Immediate));
    assert_eq!(
        coord.begin(3, TxBehavior::Deferred).unwrap_err(),
        DbTxError::TxCapacityExceeded { max: 2 }
    );

    let _q3 = expect_queued(coord.begin(3, TxBehavior::Immediate));
    assert_eq!(
        coord.begin(4, TxBehavior::Immediate).unwrap_err(),
        DbTxError::WriterQueueFull { max: 1 }
    );
    assert_eq!(coord.waiting_writers(), 1);
}

#[test]
fn acid_kv_log_enforces_max_entries_and_rolls_back_overflow_batch() {
    let mut log = AcidKvLog::with_capacity(2);
    assert_eq!(log.max_entries(), 2);

    assert_eq!(log.insert_batch_atomic(&[("k1", "v1")]), Ok(()));
    assert_eq!(log.len(), 1);

    // دفعة تتجاوز السقف 2 تتراجع بالكامل دون حفظ جزئي
    assert_eq!(
        log.insert_batch_atomic(&[("k2", "v2"), ("k3", "v3")]),
        Err(DbTxError::KvCapacityExceeded { max: 2 })
    );
    assert_eq!(log.get("k2"), None);
    assert_eq!(log.get("k3"), None);
    assert_eq!(log.len(), 1);
    assert_eq!(log.rolled_back_count(), 1);
}
