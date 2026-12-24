//! التمرين 11 (درس 5.2): ربط معاملات `libsql` (`?1`/`?2`)، ترتيب `PRAGMA` وأقفال `BEGIN IMMEDIATE`،
//! وسجل معاملات `ACID` في الذاكرة بالتراجع التلقائي عند الخطأ أو الإسقاط (`Drop`) بصفر تبعيات خارجية:
//! - **`LibsqlPositionalQuery` و `build_libsql_insert_item`:** ربط معاملات `?1` و `?2` دون دمج نصي (`format!`)
//!   مع التحقق من تطابق عدد المعاملات المربوطة مع العناصر النائبة في قالب SQL الثابت.
//! - **`validate_startup_pragmas` و `LockCoordinator`:** فرض `PRAGMA busy_timeout > 0` قبل `PRAGMA journal_mode = WAL`
//!   وتفعيل `PRAGMA foreign_keys = ON`، ونمذجة اختناق الترقية (`Write-Upgrade Deadlock`) في `BEGIN DEFERRED`
//!   مقابل تسلسل الكتابة المنضبط في `BEGIN IMMEDIATE`.
//! - **`AcidKvLog` و `AcidWriteTx`:** اعتماد ذرّي (`commit`)، وتراجع كامل عند خرق قيد التفرد (`DuplicateKey`)
//!   في `insert_batch_atomic`، وتراجع تلقائي عند إسقاط معاملة غير معتمدة (`Drop`).
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db db_tx
//! ```

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

/// أخطاء ربط الاستعلامات وتهيئة `PRAGMA` والأقفال ومعاملات `ACID`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbTxError {
    /// عدم تطابق عدد المعاملات المربوطة مع أعلى موضع `?N` في قالب SQL (أو وجود فجوة/فهرس صفري).
    PlaceholderMismatch { expected: usize, provided: usize },
    /// محاولة تفعيل `PRAGMA journal_mode = WAL` قبل ضبط `PRAGMA busy_timeout` بمهلة موجبة.
    MissingBusyTimeoutBeforeWal,
    /// مهلة `PRAGMA busy_timeout` تساوي `0`؛ يؤدي ذلك إلى فشل فوري بـ `SQLITE_BUSY` تحت التزاحم.
    ZeroBusyTimeout,
    /// لم يُفعَّل `PRAGMA foreign_keys = ON` في تسلسل تهيئة الاتصال.
    MissingForeignKeys,
    /// اختناق ترقية قفل الكتابة (`SHARED -> RESERVED`) في `BEGIN DEFERRED` عندما تحجز معاملة أخرى
    /// قفل `RESERVED` بالفعل؛ يُعيد SQLite حينها `SQLITE_BUSY` فورًا متجاهلًا `busy_timeout`.
    WriteUpgradeDeadlock,
    /// قفل الكتابة محجوز ومهلة `busy_timeout == 0`، فرفض `BEGIN IMMEDIATE` الحجز فورًا.
    WriteLockBusy,
    /// محاولة بدء معاملة بمعرّف نشط أو منتظر بالفعل في المنسّق.
    TransactionAlreadyActive(u64),
    /// محاولة ترقية معاملة غير نشطة (غير مسجّلة أو مُحرَّرة أو ما زالت منتظِرة في طابور الكُتّاب).
    UnknownTransaction(u64),
    /// خرق قيد التفرد (`UNIQUE`) على المفتاح المذكور.
    DuplicateKey(String),
}

// ============================================================================
// القسم أ: ربط معاملات `libsql` الموضعية (`?1`، `?2`) دون دمج نصي
// ============================================================================

/// قيمة معامل مربوط في استعلام `libsql` مفصولة كليًا عن نص SQL لمنع الحقن.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibsqlParam {
    /// قيمة نصية مربوطة.
    Text(String),
    /// قيمة عددية مربوطة.
    Int(i64),
    /// قيمة فارغة (`NULL`).
    Null,
}

/// استعلام `libsql` معلَّم يشترط قالب SQL ثابتًا (`&'static str`) ومعاملات موضعية (`?1`, `?2`, ...).
///
/// لماذا؟ دمج مدخلات المستخدم عبر `format!` يسمح بتغيير بنية SQL (SQL Injection)،
/// بينما يفصل `LibsqlPositionalQuery` قالب الاستعلام الثابت عن قيم المعاملات المربوطة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibsqlPositionalQuery {
    sql: &'static str,
    params: Vec<LibsqlParam>,
}

impl LibsqlPositionalQuery {
    /// أنشئ استعلام `libsql` جديدًا بقالب SQL ثابت (`&'static str`) دون معاملات بعد.
    pub fn new(sql: &'static str) -> Self {
        Self {
            sql,
            params: Vec::new(),
        }
    }

    /// أعد قالب SQL الثابت.
    pub fn sql(&self) -> &'static str {
        self.sql
    }

    /// أعد شريحة المعاملات المربوطة بترتيب مواضعها (`?1`, `?2`, ...).
    pub fn params(&self) -> &[LibsqlParam] {
        &self.params
    }

    /// اربط قيمة نصية (`LibsqlParam::Text`) في الموضع التالي دون تعديل نص SQL.
    pub fn bind_text(self, _value: &str) -> Self {
        todo!("implement LibsqlPositionalQuery::bind_text")
    }

    /// اربط قيمة عددية (`LibsqlParam::Int`) في الموضع التالي.
    pub fn bind_int(self, _value: i64) -> Self {
        todo!("implement LibsqlPositionalQuery::bind_int")
    }

    /// اربط قيمة `NULL` (`LibsqlParam::Null`) في الموضع التالي.
    pub fn bind_null(self) -> Self {
        todo!("implement LibsqlPositionalQuery::bind_null")
    }

    /// تحقّق أن جميع العناصر النائبة الموضعية (`?1`، `?2`، ...) في `self.sql`
    /// تتطابق مع عدد المعاملات المربوطة `self.params.len()`:
    ///
    /// - استخرج كل رقم يلي الحرف `'?'` مباشرةً (`?1` -> `1`، `?2` -> `2`، ...).
    /// - إذا وُجد فهرس يساوي `0` (مثل `?0`)، أعد `Err(DbTxError::PlaceholderMismatch { expected: 0, provided: self.params.len() })`.
    /// - ليكن `max_idx` أعلى رقم موضع ظهر في الاستعلام (أو `0` إن لم يوجد أي عنصر نائب).
    /// - تحقّق أن كل فهرس من `1..=max_idx` قد ظهر فعلًا (لا فجوات مثل `?1` و `?3` دون `?2`)،
    ///   وأن `max_idx == self.params.len()`؛ وإلا أعد
    ///   `Err(DbTxError::PlaceholderMismatch { expected: max_idx, provided: self.params.len() })`.
    pub fn validate_placeholders(&self) -> Result<(), DbTxError> {
        todo!("implement LibsqlPositionalQuery::validate_placeholders")
    }
}

/// ابنِ استعلام إدراج عنصر في جدول `items` بأسلوب `libsql` المرجعي:
/// `"INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id"`
/// مع ربط `_name` في `?1` و `_role` في `?2` دون أي دمج نصي (`format!`).
pub fn build_libsql_insert_item(_name: &str, _role: &str) -> LibsqlPositionalQuery {
    todo!("implement build_libsql_insert_item")
}

// ============================================================================
// القسم ب: ترتيب تهيئة `PRAGMA` ونمذجة `BEGIN IMMEDIATE` مقابل `BEGIN DEFERRED`
// ============================================================================

/// أوامر `PRAGMA` القياسية عند تهيئة اتصال SQLite / `libsql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PragmaCmd {
    /// `PRAGMA busy_timeout = <ms>` — يجب أن يسبق `JournalModeWal` بمهلة موجبة.
    BusyTimeout(u64),
    /// `PRAGMA foreign_keys = ON/OFF` — إلزامي على كل اتصال جديد.
    ForeignKeys(bool),
    /// `PRAGMA synchronous = NORMAL` — يوازن الأداء والسلامة مع `WAL`.
    SynchronousNormal,
    /// `PRAGMA journal_mode = WAL` — يطلب قفلًا على القاعدة لذا يجب أن يلي `BusyTimeout`.
    JournalModeWal,
}

/// تحقّق من صحة تسلسل أوامر `PRAGMA` عند فتح اتصال SQLite / `libsql`:
///
/// 1. إذا ظهر `PragmaCmd::BusyTimeout(0)` أعد `Err(DbTxError::ZeroBusyTimeout)`.
/// 2. إذا ظهر `PragmaCmd::JournalModeWal` قبل أي `PragmaCmd::BusyTimeout(ms)` حيث `ms > 0`،
///    أعد `Err(DbTxError::MissingBusyTimeoutBeforeWal)`.
/// 3. يجب أن يتضمّن التسلسل `PragmaCmd::ForeignKeys(true)` (وألّا ينتهي بتعطيلها عبر `ForeignKeys(false)`)،
///    وإلا أعد `Err(DbTxError::MissingForeignKeys)`.
///
/// لماذا؟ كل اتصال جديد يبدأ بـ `busy_timeout = 0`؛ تشغيل `PRAGMA journal_mode = WAL` أولًا
/// ينهار فورًا بـ `SQLITE_BUSY` إذا كان هناك كاتب نشط آخر.
pub fn validate_startup_pragmas(_cmds: &[PragmaCmd]) -> Result<(), DbTxError> {
    todo!("implement validate_startup_pragmas")
}

/// سلوك بدء المعاملة في SQLite / `libsql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxBehavior {
    /// `BEGIN DEFERRED`: يبدأ بقفل قراءة (`SHARED`) ويؤجّل طلب قفل الكتابة (`RESERVED`) لأول كتابة.
    Deferred,
    /// `BEGIN IMMEDIATE`: يحجز قفل الكتابة (`RESERVED`) فورًا منذ السطر الأول للمعاملة.
    Immediate,
}

/// حالة قفل كل معاملة نشطة داخل `LockCoordinator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxLockState {
    /// معاملة `BEGIN DEFERRED` تحمل قفل قراءة مشتركًا (`SHARED`) فقط.
    Shared,
    /// معاملة `BEGIN DEFERRED` بدأت بقفل `SHARED` ثم رُقّيت بنجاح إلى `RESERVED` (وتظل تُحتسَب ضمن القراء النشطين).
    UpgradedReserved,
    /// معاملة `BEGIN IMMEDIATE` حجزت قفل الكتابة (`RESERVED`) مباشرةً دون احتسابها كقارئ `SHARED`.
    ImmediateReserved,
}

/// نتيجة محاولة حجز أو ترقية قفل الكتابة في المنسّق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterLockOutcome {
    /// حُجز القفل المطلوب فورًا دون انتظار.
    Acquired,
    /// كان قفل الكتابة (`RESERVED`) محجوزًا، فاصطفّت معاملة `BEGIN IMMEDIATE` في طابور الانتظار (FIFO) ضمن `busy_timeout`.
    Queued,
}

/// نموذج حتمي لأقفال القراءة/الكتابة في SQLite / `libsql` يتتبّع حالة كل معاملة في جدول أقفال
/// (`BTreeMap<u64, TxLockState>`) وطابور انتظار FIFO لكُتّاب `BEGIN IMMEDIATE` (`VecDeque<u64>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockCoordinator {
    tx_locks: BTreeMap<u64, TxLockState>,
    writer_queue: VecDeque<u64>,
    reserved_writer: Option<u64>,
    busy_timeout_ms: u64,
}

impl LockCoordinator {
    /// أنشئ منسّق أقفال بمهلة انتظار `busy_timeout_ms` (بالمللي ثانية).
    pub fn new(busy_timeout_ms: u64) -> Self {
        Self {
            tx_locks: BTreeMap::new(),
            writer_queue: VecDeque::new(),
            reserved_writer: None,
            busy_timeout_ms,
        }
    }

    /// عدد المعاملات التي تحمل قفل القراءة المشترك (`SHARED`) حاليًا
    /// (مشتقٌّ من المعاملات ذات الحالة `TxLockState::Shared` أو `TxLockState::UpgradedReserved` فقط).
    pub fn active_shared_readers(&self) -> usize {
        self.tx_locks
            .values()
            .filter(|state| matches!(state, TxLockState::Shared | TxLockState::UpgradedReserved))
            .count()
    }

    /// معرّف المعاملة المالكة لقفل الكتابة (`RESERVED`) حاليًا إن وُجدت.
    pub const fn reserved_writer(&self) -> Option<u64> {
        self.reserved_writer
    }

    /// عدد معاملات `BEGIN IMMEDIATE` المصطفّة حاليًا في طابور انتظار قفل الكتابة (FIFO).
    pub fn waiting_writers(&self) -> usize {
        self.writer_queue.len()
    }

    /// مهلة الانتظار المضبوطة عبر `PRAGMA busy_timeout`.
    pub const fn busy_timeout_ms(&self) -> u64 {
        self.busy_timeout_ms
    }

    /// ابدأ معاملة جديدة بالمعرّف `_tx_id` والسلوك `_behavior`:
    ///
    /// - إذا كان المعرّف نشطًا بالفعل أو منتظرًا في طابور الكُتّاب، أعد `TransactionAlreadyActive`.
    /// - في حالة `TxBehavior::Deferred`: سجّل المعاملة بحالة قراءة مشتركة `Shared` وأعد `Acquired`.
    /// - في حالة `TxBehavior::Immediate`:
    ///   - إذا لم يوجد كاتب محجوز حاليًا: احجز قفل الكتابة للمعاملة بحالة `ImmediateReserved` وأعد `Acquired`.
    ///   - إذا كان قفل الكتابة محجوزًا لمعاملة أخرى:
    ///     - عند `busy_timeout_ms > 0`: أضف المعاملة إلى نهاية طابور الانتظار (FIFO) وأعد `Queued`.
    ///     - عند `busy_timeout_ms == 0`: ارفض فورًا بـ `WriteLockBusy`.
    pub fn begin(
        &mut self,
        _tx_id: u64,
        _behavior: TxBehavior,
    ) -> Result<WriterLockOutcome, DbTxError> {
        todo!("implement LockCoordinator::begin")
    }

    /// حاول ترقية معاملة `BEGIN DEFERRED` نشطة من قفل `SHARED` إلى قفل الكتابة `RESERVED`:
    ///
    /// - إذا لم تكن `tx_id` موجودة في `self.tx_locks` (غير معروفة أو مُحرَّرة أو ما زالت في `writer_queue`):
    ///   أعد `Err(DbTxError::UnknownTransaction(tx_id))`.
    /// - إذا كانت المعاملة تملك `RESERVED` بالفعل (`TxLockState::UpgradedReserved` أو `TxLockState::ImmediateReserved`):
    ///   أعد `Ok(WriterLockOutcome::Acquired)`.
    /// - إذا كانت المعاملة في حالة `TxLockState::Shared`:
    ///   - إذا كان `self.reserved_writer.is_some()` (معاملة أخرى تحجز `RESERVED` بالفعل):
    ///     أعد `Err(DbTxError::WriteUpgradeDeadlock)` فورًا حتى لو كان `self.busy_timeout_ms > 0`
    ///     (لأن SQLite لا ينتظر في اختناق الترقية!).
    ///   - وإلا (`self.reserved_writer` يساوي `None` حتى مع وجود قراء `SHARED` آخرين):
    ///     اضبط `self.reserved_writer = Some(tx_id)` وحدّث حالتها إلى `TxLockState::UpgradedReserved`
    ///     وأعد `Ok(WriterLockOutcome::Acquired)`.
    pub fn upgrade_to_write(&mut self, _tx_id: u64) -> Result<WriterLockOutcome, DbTxError> {
        todo!("implement LockCoordinator::upgrade_to_write")
    }

    /// حرّر أقفال المعاملة `_tx_id` عند الانتهاء (`COMMIT` أو `ROLLBACK`):
    ///
    /// - أزل المعاملة من جدول الأقفال النشطة ومن طابور الانتظار إن كانت منتظِرة فيه.
    /// - إذا كانت المعاملة تحمل قفل الكتابة (`RESERVED`)، حرّر القفل؛ وإذا وُجد كاتب منتظر في مقدّمة طابور FIFO،
    ///   رقّهِ فورًا ليصبح الكاتب المحجوز بحالة `ImmediateReserved`.
    /// - استدعاء `release` لمعرّف غير معروف أو مُحرَّر مسبقًا يجب أن يكون عملية آمنة بلا أثر (no-op).
    pub fn release(&mut self, _tx_id: u64) {
        todo!("implement LockCoordinator::release")
    }
}

// ============================================================================
// القسم ج: سجل معاملات `ACID` في الذاكرة (اعتماد ذرّي + تراجع عند الخطأ و `Drop`)
// ============================================================================

/// سجل مفتاح/قيمة في الذاكرة يطبّق ذرّية `ACID` عبر معاملات كتابة مؤقتة (`AcidWriteTx`):
/// لا تصبح أي كتابة مرئية في `committed` إلا عند استدعاء `commit()`، وتتراجع تلقائيًا عند الخطأ
/// أو عند إسقاط (`Drop`) المعاملة قبل الاعتماد (بأسلوب `redb` في `examples/level-05-web-db/src/kv_store.rs`).
#[derive(Debug, Default)]
pub struct AcidKvLog {
    committed: BTreeMap<String, String>,
    rolled_back_txs: usize,
}

impl AcidKvLog {
    /// أنشئ سجل معاملات فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// اقرأ قيمة مفتاح معتمد (`committed`) فقط؛ الكتابات غير المعتمدة غير مرئية هنا.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.committed.get(key).map(String::as_str)
    }

    /// عدد المفاتيح المعتمدة حاليًا في السجل.
    pub fn len(&self) -> usize {
        self.committed.len()
    }

    /// يعيد `true` إذا لم توجد مفاتيح معتمدة بعد.
    pub fn is_empty(&self) -> bool {
        self.committed.is_empty()
    }

    /// عدد المعاملات التي تراجعت (تلقائيًا عبر `Drop` أو بسبب خطأ قبل `commit`).
    pub const fn rolled_back_count(&self) -> usize {
        self.rolled_back_txs
    }

    /// افتح معاملة كتابة جديدة تستعير السجل حصريًا (`&mut Self`) لضمان كاتب واحد في كل لحظة.
    pub fn begin_write(&mut self) -> AcidWriteTx<'_> {
        AcidWriteTx {
            log: self,
            staged: Vec::new(),
            committed: false,
        }
    }

    /// أدرج دفعة كاملة من الأزواج `(key, value)` داخل معاملة `ACID` واحدة:
    ///
    /// - عند فشل أي عنصر (مثل مفتاح مكرر)، يجب أن تتراجع المعاملة بالكامل دون حفظ جزئي.
    /// - عند نجاح الجميع، تُعتمَد الكتابات ذرّيًا.
    pub fn insert_batch_atomic(&mut self, _entries: &[(&str, &str)]) -> Result<(), DbTxError> {
        todo!("implement AcidKvLog::insert_batch_atomic")
    }
}

/// معاملة كتابة مؤقتة على `AcidKvLog` تطبّق التراجع التلقائي عبر `Drop` إذا سقطت دون `commit()`.
#[derive(Debug)]
pub struct AcidWriteTx<'a> {
    log: &'a mut AcidKvLog,
    staged: Vec<(String, String)>,
    committed: bool,
}

impl AcidWriteTx<'_> {
    /// سجّل زوجًا جديدًا في منطقة التجهيز (`self.staged`) مع فرض قيد التفرد (`UNIQUE`):
    ///
    /// - إذا كان `_key` موجودًا في `self.log.committed` أو في `self.staged`،
    ///   أعد `Err(DbTxError::DuplicateKey(key.to_string()))` دون تعديل الحالة.
    /// - وإلا جهّز الزوج داخل المعاملة وأعد `Ok(())`.
    pub fn insert_unique(&mut self, _key: &str, _value: &str) -> Result<(), DbTxError> {
        todo!("implement AcidWriteTx::insert_unique")
    }

    /// اعتمد جميع الكتابات المجهّزة ذرّيًا في `self.log.committed` دون تفعيل التراجع عند `Drop`.
    pub fn commit(self) {
        todo!("implement AcidWriteTx::commit")
    }
}

impl Drop for AcidWriteTx<'_> {
    /// عند إسقاط معاملة لم تُعتمَد، تراجع تلقائيًا بتفريغ الكتابات المجهّزة وزيادة عدّاد التراجعات بمقدار 1
    /// (دون `panic!` أبدًا داخل `Drop`).
    fn drop(&mut self) {
        if !self.committed {
            // ثابت مكسور عمدًا (آمن من Double-Panic أثناء التراجع): أكمل التراجع التلقائي هنا.
            let _ = (&self.log.rolled_back_txs, &self.staged);
        }
    }
}

#[cfg(test)]
#[path = "db_tx_tests.rs"]
mod tests;
