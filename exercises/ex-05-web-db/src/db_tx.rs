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
        todo!("حوّل self إلى mut self وأضف LibsqlParam::Text(value.to_string()) ثم أعد self")
    }

    /// اربط قيمة عددية (`LibsqlParam::Int`) في الموضع التالي.
    pub fn bind_int(self, _value: i64) -> Self {
        todo!("حوّل self إلى mut self وأضف LibsqlParam::Int(value) ثم أعد self")
    }

    /// اربط قيمة `NULL` (`LibsqlParam::Null`) في الموضع التالي.
    pub fn bind_null(self) -> Self {
        todo!("حوّل self إلى mut self وأضف LibsqlParam::Null ثم أعد self")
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
        todo!(
            "افحص مواضع ?1/?2/... في self.sql وتحقق من عدم وجود ?0 أو فجوات وتطابق max_idx مع self.params.len()"
        )
    }
}

/// ابنِ استعلام إدراج عنصر في جدول `items` بأسلوب `libsql` المرجعي:
/// `"INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id"`
/// مع ربط `_name` في `?1` و `_role` في `?2` دون أي دمج نصي (`format!`).
///
/// راجع المرجع الحي في `examples/level-05-web-db/src/libsql_store.rs`.
pub fn build_libsql_insert_item(_name: &str, _role: &str) -> LibsqlPositionalQuery {
    todo!(
        "أنشئ LibsqlPositionalQuery بقالب INSERT ... VALUES (?1, ?2) RETURNING id واربط name و role"
    )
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
    todo!(
        "تحقق من BusyTimeout(> 0) قبل JournalModeWal ومن تفعيل ForeignKeys(true) في تسلسل التهيئة"
    )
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
    /// - إذا كان `_tx_id` مسجّلًا بالفعل في `self.tx_locks` أو منتظرًا في `self.writer_queue`،
    ///   أعد `Err(DbTxError::TransactionAlreadyActive(tx_id))`.
    /// - في حالة `TxBehavior::Deferred`:
    ///   سجّل `self.tx_locks.insert(tx_id, TxLockState::Shared)` وأعد `Ok(WriterLockOutcome::Acquired)`.
    /// - في حالة `TxBehavior::Immediate`:
    ///   - إذا كان `self.reserved_writer` يساوي `None`:
    ///     اضبط `self.reserved_writer = Some(tx_id)` وسجّل `TxLockState::ImmediateReserved` في `self.tx_locks`
    ///     ثم أعد `Ok(WriterLockOutcome::Acquired)`.
    ///   - إذا كان `self.reserved_writer` محجوزًا لمعاملة أخرى:
    ///     - إن كان `self.busy_timeout_ms > 0`: ادفع `tx_id` إلى نهاية `self.writer_queue`
    ///       وأعد `Ok(WriterLockOutcome::Queued)`.
    ///     - إن كان `self.busy_timeout_ms == 0`: أعد `Err(DbTxError::WriteLockBusy)`.
    pub fn begin(
        &mut self,
        _tx_id: u64,
        _behavior: TxBehavior,
    ) -> Result<WriterLockOutcome, DbTxError> {
        todo!(
            "ارفض tx_id المكرر بـ TransactionAlreadyActive، وسجّل Deferred كـ Shared أو Immediate كـ ImmediateReserved/Queued ضمن busy_timeout"
        )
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
        todo!(
            "تحقق من وجود tx_id في tx_locks (وإلا UnknownTransaction)، واسمح بأول ترقية عند خلو reserved_writer، وارفض الترقية الثانية بـ WriteUpgradeDeadlock"
        )
    }

    /// حرّر أقفال المعاملة `_tx_id` عند الانتهاء (`COMMIT` أو `ROLLBACK`):
    ///
    /// - احذف `tx_id` من `self.tx_locks` ومن `self.writer_queue` (إن كانت منتظِرة في الطابور).
    /// - إذا كان `self.reserved_writer == Some(tx_id)`:
    ///   اجعله `None`، ثم إذا وُجد كاتب منتظر في مقدّمة `self.writer_queue.pop_front()`،
    ///   رقّهِ فورًا إلى `self.reserved_writer = Some(next_tx)` وسجّله في `self.tx_locks` بحالة `TxLockState::ImmediateReserved`.
    /// - استدعاء `release` لمعرّف غير معروف أو مُحرَّر مسبقًا يجب أن يكون عملية آمنة بلا أثر (no-op).
    pub fn release(&mut self, _tx_id: u64) {
        todo!(
            "احذف tx_id من tx_locks و writer_queue، وحرّر reserved_writer مع ترقية أول كاتب منتظر بـ pop_front إن وُجد"
        )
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
    /// - افتح `let mut tx = self.begin_write();`.
    /// - أدرج كل زوج عبر `tx.insert_unique(k, v)?`.
    /// - عند فشل أي عنصر (مثل مفتاح مكرر)، يسقط `tx` تلقائيًا فيتراجع كل ما سُجّل قبله دون حفظ جزئي.
    /// - عند نجاح الجميع، استدعِ `tx.commit()` وأعد `Ok(())`.
    pub fn insert_batch_atomic(&mut self, _entries: &[(&str, &str)]) -> Result<(), DbTxError> {
        todo!("افتح begin_write وأدرج كل عنصر عبر insert_unique ثم اعتمد بـ commit()")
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
    /// - وإلا ادفع `(key.to_string(), value.to_string())` إلى `self.staged` وأعد `Ok(())`.
    pub fn insert_unique(&mut self, _key: &str, _value: &str) -> Result<(), DbTxError> {
        todo!("تحقق من عدم وجود key في committed أو staged ثم أضفه إلى self.staged")
    }

    /// اعتمد جميع الكتابات المجهّزة ذرّيًا في `self.log.committed`:
    ///
    /// - حوّل `self` إلى `mut self`.
    /// - انقل جميع أزواج `self.staged.drain(..)` إلى `self.log.committed`.
    /// - اضبط `self.committed = true` حتى لا يُنفّذ `Drop` التراجع التلقائي.
    pub fn commit(self) {
        todo!("انقل self.staged إلى self.log.committed واضبط self.committed = true")
    }
}

impl Drop for AcidWriteTx<'_> {
    /// عند إسقاط معاملة لم تُعتمَد (`!self.committed`):
    /// فرّغ `self.staged.clear()` وزد `self.log.rolled_back_txs += 1` (دون `panic!` أبدًا داخل `Drop`).
    fn drop(&mut self) {
        if !self.committed {
            // ثابت مكسور عمدًا (آمن من Double-Panic أثناء التراجع):
            // أفرغ self.staged وزد self.log.rolled_back_txs بمقدار 1 لإتمام التراجع التلقائي.
            let _ = (&self.log.rolled_back_txs, &self.staged);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libsql_positional_query_binds_params_without_interpolation() {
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

        let gap_in_indices =
            LibsqlPositionalQuery::new("SELECT * FROM items WHERE a = ?1 AND b = ?3")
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

        let zero_index =
            LibsqlPositionalQuery::new("SELECT * FROM items WHERE id = ?0").bind_int(1);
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
}
