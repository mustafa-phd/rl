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

#[test]
fn begin_deferred_upgrade_deadlocks_while_begin_immediate_serializes() {
    // 1. معاملتان BEGIN DEFERRED تقرآن معًا: تنجح الأولى في الترقية إلى RESERVED،
    //    وتفشل الثانية فورًا بـ WriteUpgradeDeadlock حتى مع busy_timeout > 0!
    let mut deferred_coord = LockCoordinator::new(5000);
    assert_eq!(
        deferred_coord.begin(1, TxBehavior::Deferred),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(
        deferred_coord.begin(2, TxBehavior::Deferred),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(deferred_coord.active_shared_readers(), 2);
    assert_eq!(
        deferred_coord.upgrade_to_write(1),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(deferred_coord.reserved_writer(), Some(1));
    assert_eq!(deferred_coord.active_shared_readers(), 2);
    assert_eq!(
        deferred_coord.upgrade_to_write(2),
        Err(DbTxError::WriteUpgradeDeadlock)
    );
    deferred_coord.release(1);
    assert_eq!(deferred_coord.reserved_writer(), None);
    assert_eq!(deferred_coord.active_shared_readers(), 1);
    deferred_coord.release(2);
    assert_eq!(deferred_coord.active_shared_readers(), 0);

    // 2. BEGIN IMMEDIATE مع busy_timeout > 0 يصطف الكتّاب في طابور FIFO ويُرقّي التالي عند release
    let mut immediate_coord = LockCoordinator::new(5000);
    assert_eq!(
        immediate_coord.begin(10, TxBehavior::Immediate),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(immediate_coord.reserved_writer(), Some(10));
    assert_eq!(immediate_coord.waiting_writers(), 0);
    assert_eq!(
        immediate_coord.begin(11, TxBehavior::Immediate),
        Ok(WriterLockOutcome::Queued)
    );
    assert_eq!(immediate_coord.reserved_writer(), Some(10));
    assert_eq!(immediate_coord.waiting_writers(), 1);
    assert_eq!(
        immediate_coord.begin(12, TxBehavior::Immediate),
        Ok(WriterLockOutcome::Queued)
    );
    assert_eq!(immediate_coord.waiting_writers(), 2);

    immediate_coord.release(10);
    assert_eq!(immediate_coord.reserved_writer(), Some(11));
    assert_eq!(immediate_coord.waiting_writers(), 1);
    immediate_coord.release(11);
    assert_eq!(immediate_coord.reserved_writer(), Some(12));
    assert_eq!(immediate_coord.waiting_writers(), 0);
    immediate_coord.release(12);
    assert_eq!(immediate_coord.reserved_writer(), None);
    assert_eq!(immediate_coord.waiting_writers(), 0);

    // 3. BEGIN IMMEDIATE مع busy_timeout == 0 يرفض الكاتب الثاني فورًا بـ WriteLockBusy
    let mut no_wait_coord = LockCoordinator::new(0);
    assert_eq!(
        no_wait_coord.begin(20, TxBehavior::Immediate),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(
        no_wait_coord.begin(21, TxBehavior::Immediate),
        Err(DbTxError::WriteLockBusy)
    );
    assert_eq!(no_wait_coord.reserved_writer(), Some(20));
    assert_eq!(no_wait_coord.waiting_writers(), 0);
}

#[test]
fn lock_coordinator_preserves_readers_and_rejects_invalid_transitions() {
    let mut coord = LockCoordinator::new(5000);

    // تداخل قارئ Deferred مع كاتب Immediate + كاتب ثانٍ في الطابور
    assert_eq!(
        coord.begin(1, TxBehavior::Deferred),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(
        coord.begin(10, TxBehavior::Immediate),
        Ok(WriterLockOutcome::Acquired)
    );
    assert_eq!(
        coord.begin(11, TxBehavior::Immediate),
        Ok(WriterLockOutcome::Queued)
    );
    assert_eq!(coord.active_shared_readers(), 1);
    assert_eq!(coord.reserved_writer(), Some(10));
    assert_eq!(coord.waiting_writers(), 1);

    // رفض المعرّفات المكررة (سواء النشطة أو المنتظِرة في الطابور)
    assert_eq!(
        coord.begin(1, TxBehavior::Deferred),
        Err(DbTxError::TransactionAlreadyActive(1))
    );
    assert_eq!(
        coord.begin(11, TxBehavior::Immediate),
        Err(DbTxError::TransactionAlreadyActive(11))
    );

    // رفض ترقية معاملة غير نشطة أو ما زالت في طابور الانتظار
    assert_eq!(
        coord.upgrade_to_write(999),
        Err(DbTxError::UnknownTransaction(999))
    );
    assert_eq!(
        coord.upgrade_to_write(11),
        Err(DbTxError::UnknownTransaction(11))
    );
    // ومحاولة ترقية قارئ Deferred أثناء وجود كاتب RESERVED تُفشل بـ Deadlock فوري
    assert_eq!(
        coord.upgrade_to_write(1),
        Err(DbTxError::WriteUpgradeDeadlock)
    );

    // تحرير معرّف غير معروف لا يغيّر أي حالة (no-op)
    coord.release(999);
    assert_eq!(coord.active_shared_readers(), 1);
    assert_eq!(coord.reserved_writer(), Some(10));
    assert_eq!(coord.waiting_writers(), 1);

    // تحرير الكاتب Immediate يرقّي الكاتب التالي دون المساس بعداد القراء المشتركين
    coord.release(10);
    assert_eq!(coord.reserved_writer(), Some(11));
    assert_eq!(coord.waiting_writers(), 0);
    assert_eq!(coord.active_shared_readers(), 1);

    // إعادة تحرير المعرّف المُحرَّر مسبقًا لا تؤثر في القراء أو الكاتب الحالي
    coord.release(10);
    assert_eq!(coord.reserved_writer(), Some(11));
    assert_eq!(coord.active_shared_readers(), 1);

    // تحرير الكاتب 11 يبقي القارئ 1 نشطًا حتى يُحرَّر هو نفسه
    coord.release(11);
    assert_eq!(coord.reserved_writer(), None);
    assert_eq!(coord.active_shared_readers(), 1);

    coord.release(1);
    assert_eq!(coord.active_shared_readers(), 0);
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
