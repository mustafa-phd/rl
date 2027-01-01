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

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;

/// السقف الافتراضي لعدد المعاملات النشطة في جدول أقفال [`LockCoordinator`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_ACTIVE_TXS: usize = 1_024;

/// السقف الافتراضي لعدد الكُتّاب المنتظرين في طابور FIFO داخل [`LockCoordinator`].
pub const DEFAULT_MAX_WAITING_WRITERS: usize = 256;

/// السقف الافتراضي لعدد المفاتيح المعتمدة داخل [`AcidKvLog`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_KV_ENTRIES: usize = 10_000;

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
    /// تجاوز عدد المعاملات النشطة في جدول أقفال [`LockCoordinator`] السقف المسموح (فشل مغلق).
    TxCapacityExceeded { max: usize },
    /// امتلاء طابور انتظار الكُتّاب FIFO في [`LockCoordinator`] (فشل مغلق).
    WriterQueueFull { max: usize },
    /// تجاوز عدد المفاتيح داخل [`AcidKvLog`] السقف المسموح (فشل مغلق مع تراجع المعاملة).
    KvCapacityExceeded { max: usize },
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
        todo!("اربط القيمة النصية في `LibsqlPositionalQuery::bind_text` دون تعديل قالب SQL")
    }

    /// اربط قيمة عددية (`LibsqlParam::Int`) في الموضع التالي.
    pub fn bind_int(self, _value: i64) -> Self {
        todo!("اربط القيمة العددية في `LibsqlPositionalQuery::bind_int`")
    }

    /// اربط قيمة `NULL` (`LibsqlParam::Null`) في الموضع التالي.
    pub fn bind_null(self) -> Self {
        todo!("اربط قيمة `NULL` في `LibsqlPositionalQuery::bind_null`")
    }

    /// يتحقق من سلامة العناصر النائبة الموضعية (`?1`, `?2`, ...) في `self.sql` وتطابقها مع `self.params.len()`.
    ///
    /// **العقد وحالات الحافة:** يُرفَض الفهرس الصفري (`?0`) وأي فجوة في الترقيم (مثل `?1` و`?3` دون `?2`)
    /// وأي اختلاف بين أعلى فهرس وعدد المعاملات المربوطة بخطأ `DbTxError::PlaceholderMismatch`.
    pub fn validate_placeholders(&self) -> Result<(), DbTxError> {
        todo!(
            "تحقّق من العناصر النائبة `?1..` وتطابق عددها مع المعاملات في `LibsqlPositionalQuery::validate_placeholders`"
        )
    }
}

/// ابنِ استعلام إدراج عنصر في جدول `items` بأسلوب `libsql` المرجعي:
/// `"INSERT INTO items (name, role) VALUES (?1, ?2) RETURNING id"`
/// مع ربط `_name` في `?1` و `_role` في `?2` دون أي دمج نصي (`format!`).
pub fn build_libsql_insert_item(_name: &str, _role: &str) -> LibsqlPositionalQuery {
    todo!(
        "ابنِ استعلام إدراج عنصر في `build_libsql_insert_item` باستخدام معاملات `?1` و`?2` دون دمج نصي"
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

/// يتحقق من صحة تسلسل أوامر `PRAGMA` عند فتح اتصال SQLite / `libsql`.
///
/// **الثوابت الأمنية:** يجب أن يسبق `BusyTimeout(ms > 0)` أي `JournalModeWal` (`MissingBusyTimeoutBeforeWal`)،
/// وتُرفَض المهلة الصفرية (`ZeroBusyTimeout`)، ويجب أن ينتهي التسلسل بتفعيل `ForeignKeys(true)` (`MissingForeignKeys`).
pub fn validate_startup_pragmas(_cmds: &[PragmaCmd]) -> Result<(), DbTxError> {
    todo!(
        "تحقّق من ترتيب أوامر التهيئة في `validate_startup_pragmas`: مهلة موجبة قبل WAL وتفعيل `foreign_keys`"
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

/// حارس قفل `RAII` أحادي الملكية (`!Copy` و`!Clone`) لمعاملة داخل [`LockCoordinator`].
///
/// يحرّر أقفال المعاملة تلقائيًا عند الإسقاط (`Drop`) — سواء انتهت المعاملة طبيعيًا أو خرجت مبكرًا
/// عبر `?` أو حدث ذعر (`panic`) — ويرقّي الكاتب التالي في طابور `FIFO` تلقائيًا دون أي `panic!`.
pub struct LockGuard<'a> {
    coordinator: &'a LockCoordinator,
    tx_id: u64,
}

impl fmt::Debug for LockGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockGuard")
            .field("tx_id", &self.tx_id)
            .finish()
    }
}

impl LockGuard<'_> {
    /// يعيد معرّف المعاملة المرتبط بهذا الحارس.
    pub const fn tx_id(&self) -> u64 {
        self.tx_id
    }

    /// يحاول ترقية معاملة `BEGIN DEFERRED` نشطة من `SHARED` إلى قفل الكتابة `RESERVED`.
    ///
    /// **العقد وحالات الحافة:** المعاملة غير النشطة أو التي ما زالت منتظِرة في طابور الكُتّاب تُرفَض
    /// بـ `UnknownTransaction`؛ المالكة لـ `RESERVED` أصلًا تعيد `Ok(())`؛ وإذا كانت معاملة أخرى
    /// تملك `RESERVED` يُعاد `WriteUpgradeDeadlock` فورًا حتى عند `busy_timeout_ms > 0`،
    /// وإلا تُرقَّى المعاملة إلى `UpgradedReserved`.
    pub fn upgrade_to_write(&mut self) -> Result<(), DbTxError> {
        let _ = (self.coordinator, self.tx_id);
        todo!(
            "رقِّ المعاملة النشطة من `SHARED` إلى `RESERVED` في `LockGuard::upgrade_to_write` مع رصد `WriteUpgradeDeadlock`"
        )
    }
}

impl Drop for LockGuard<'_> {
    /// يحرّر أقفال المعاملة عند الإسقاط (`COMMIT` أو `ROLLBACK` أو عودة `?` أو ذعر)
    /// ويرقّي الكاتب التالي في طابور FIFO تلقائيًا دون أي `panic!`.
    fn drop(&mut self) {
        if let Ok(mut state) = self.coordinator.state.try_borrow_mut() {
            let _ = state.tx_locks.remove(&self.tx_id);
            let _ = state.queued_writers.remove(&self.tx_id);
            if state.reserved_writer == Some(self.tx_id) {
                state.reserved_writer = None;
                while let Some(next_writer) = state.writer_queue.pop_front() {
                    if state.queued_writers.remove(&next_writer) {
                        state
                            .tx_locks
                            .insert(next_writer, TxLockState::ImmediateReserved);
                        state.reserved_writer = Some(next_writer);
                        break;
                    }
                }
            }
        }
    }
}

/// نتيجة محاولة حجز قفل المعاملة في [`LockCoordinator`].
#[derive(Debug)]
pub enum WriterLockOutcome<'a> {
    /// حُجز القفل المطلوب فورًا دون انتظار؛ يُحرَّر القفل تلقائيًا عند إسقاط [`LockGuard`].
    Acquired(LockGuard<'a>),
    /// كان قفل الكتابة (`RESERVED`) محجوزًا، فاصطفّت معاملة `BEGIN IMMEDIATE` في طابور الانتظار (FIFO)
    /// ضمن `busy_timeout`؛ يحرّر [`LockGuard`] المعاملة من الطابور أو بعد ترقيتها تلقائيًا عند الإسقاط.
    Queued(LockGuard<'a>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockCoordinatorState {
    tx_locks: BTreeMap<u64, TxLockState>,
    writer_queue: VecDeque<u64>,
    queued_writers: HashSet<u64>,
    reserved_writer: Option<u64>,
    max_active_txs: usize,
    max_waiting_writers: usize,
}

/// نموذج حتمي محدود السعة لأقفال القراءة/الكتابة في SQLite / `libsql` يتتبّع حالة كل معاملة في جدول أقفال
/// (`BTreeMap<u64, TxLockState>`) وطابور انتظار FIFO لكُتّاب `BEGIN IMMEDIATE` (`VecDeque<u64>`)
/// بتعديل داخلي آمن (`RefCell`) وحراس `RAII` ([`LockGuard`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockCoordinator {
    state: RefCell<LockCoordinatorState>,
    busy_timeout_ms: u64,
}

impl LockCoordinator {
    /// أنشئ منسّق أقفال بمهلة انتظار `busy_timeout_ms` وبالسقوف الافتراضية
    /// ([`DEFAULT_MAX_ACTIVE_TXS`] و [`DEFAULT_MAX_WAITING_WRITERS`]).
    pub fn new(busy_timeout_ms: u64) -> Self {
        Self::with_limits(
            busy_timeout_ms,
            DEFAULT_MAX_ACTIVE_TXS,
            DEFAULT_MAX_WAITING_WRITERS,
        )
    }

    /// أنشئ منسّق أقفال بمهلة انتظار وسقوف صريحة للمعاملات النشطة (`max_active_txs`) وطابور الكُتّاب (`max_waiting_writers`).
    pub fn with_limits(
        busy_timeout_ms: u64,
        max_active_txs: usize,
        max_waiting_writers: usize,
    ) -> Self {
        Self {
            state: RefCell::new(LockCoordinatorState {
                tx_locks: BTreeMap::new(),
                writer_queue: VecDeque::new(),
                queued_writers: HashSet::new(),
                reserved_writer: None,
                max_active_txs,
                max_waiting_writers,
            }),
            busy_timeout_ms,
        }
    }

    /// السقف الأقصى لعدد المعاملات النشطة في جدول الأقفال.
    pub fn max_active_txs(&self) -> usize {
        self.state.borrow().max_active_txs
    }

    /// السقف الأقصى لعدد الكُتّاب المصطفّين في طابور FIFO.
    pub fn max_waiting_writers(&self) -> usize {
        self.state.borrow().max_waiting_writers
    }

    /// عدد المعاملات التي تحمل قفل القراءة المشترك (`SHARED`) حاليًا
    /// (مشتقٌّ من المعاملات ذات الحالة `TxLockState::Shared` أو `TxLockState::UpgradedReserved` فقط).
    pub fn active_shared_readers(&self) -> usize {
        self.state
            .borrow()
            .tx_locks
            .values()
            .filter(|state| matches!(state, TxLockState::Shared | TxLockState::UpgradedReserved))
            .count()
    }

    /// معرّف المعاملة المالكة لقفل الكتابة (`RESERVED`) حاليًا إن وُجدت.
    pub fn reserved_writer(&self) -> Option<u64> {
        self.state.borrow().reserved_writer
    }

    /// عدد معاملات `BEGIN IMMEDIATE` المصطفّة حاليًا في طابور انتظار قفل الكتابة (FIFO).
    pub fn waiting_writers(&self) -> usize {
        self.state.borrow().queued_writers.len()
    }

    /// مهلة الانتظار المضبوطة عبر `PRAGMA busy_timeout`.
    pub const fn busy_timeout_ms(&self) -> u64 {
        self.busy_timeout_ms
    }

    /// ابدأ معاملة جديدة بالمعرّف `_tx_id` والسلوك `_behavior` وأعد حارس [`LockGuard`] ضمن [`WriterLockOutcome`]:
    ///
    /// - إذا كان المعرّف نشطًا بالفعل أو منتظرًا في طابور الكُتّاب، أعد `TransactionAlreadyActive`.
    /// - في حالة `TxBehavior::Deferred`: إذا بلغ `tx_locks.len() >= max_active_txs` أعد `TxCapacityExceeded { max }` بفشل مغلق؛
    ///   وإلا سجّل المعاملة بحالة قراءة مشتركة `Shared` وأعد `Acquired(guard)`.
    /// - في حالة `TxBehavior::Immediate`:
    ///   - إذا لم يوجد كاتب محجوز حاليًا: إذا بلغ `tx_locks.len() >= max_active_txs` أعد `TxCapacityExceeded { max }`؛
    ///     وإلا احجز قفل الكتابة للمعاملة بحالة `ImmediateReserved` وأعد `Acquired(guard)`.
    ///   - إذا كان قفل الكتابة محجوزًا لمعاملة أخرى:
    ///     - عند `busy_timeout_ms > 0`: إذا بلغ `writer_queue.len() >= max_waiting_writers` أعد `WriterQueueFull { max }`؛
    ///       وإلا أضف المعاملة إلى نهاية طابور الانتظار (FIFO) وأعد `Queued(guard)`.
    ///     - عند `busy_timeout_ms == 0`: ارفض فورًا بـ `WriteLockBusy`.
    pub fn begin(
        &self,
        _tx_id: u64,
        _behavior: TxBehavior,
    ) -> Result<WriterLockOutcome<'_>, DbTxError> {
        let _ = (&self.state, self.busy_timeout_ms);
        todo!(
            "ابدأ المعاملة في `LockCoordinator::begin` وفق `Deferred` أو `Immediate` مع فرض سقفي `max_active_txs` و`max_waiting_writers`"
        )
    }
}

// ============================================================================
// القسم ج: سجل معاملات `ACID` في الذاكرة (اعتماد ذرّي + تراجع عند الخطأ و `Drop`)
// ============================================================================

/// سجل مفتاح/قيمة محدود السعة في الذاكرة يطبّق ذرّية `ACID` عبر معاملات كتابة مؤقتة (`AcidWriteTx`):
/// لا تصبح أي كتابة مرئية في `committed` إلا عند استدعاء `commit()`، وتتراجع تلقائيًا عند الخطأ
/// أو عند إسقاط (`Drop`) المعاملة قبل الاعتماد (بأسلوب `redb` في `examples/level-05-web-db/src/kv_store.rs`).
#[derive(Debug)]
pub struct AcidKvLog {
    committed: BTreeMap<String, String>,
    rolled_back_txs: usize,
    max_entries: usize,
}

impl Default for AcidKvLog {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_KV_ENTRIES)
    }
}

impl AcidKvLog {
    /// أنشئ سجل معاملات فارغًا بالسقف الافتراضي ([`DEFAULT_MAX_KV_ENTRIES`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// أنشئ سجل معاملات فارغًا بسقف صريح (`max_entries`) لعدد المفاتيح المعتمدة.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            committed: BTreeMap::new(),
            rolled_back_txs: 0,
            max_entries,
        }
    }

    /// السقف الأقصى لعدد المفاتيح المعتمدة في السجل.
    pub const fn max_entries(&self) -> usize {
        self.max_entries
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
        let max_staged = self.max_entries;
        AcidWriteTx {
            log: self,
            staged: Vec::new(),
            max_staged,
            committed: false,
        }
    }

    /// أدرج دفعة كاملة من الأزواج `(key, value)` داخل معاملة `ACID` واحدة:
    ///
    /// - عند فشل أي عنصر (مثل مفتاح مكرر)، يجب أن تتراجع المعاملة بالكامل دون حفظ جزئي.
    /// - عند نجاح الجميع، تُعتمَد الكتابات ذرّيًا.
    pub fn insert_batch_atomic(&mut self, _entries: &[(&str, &str)]) -> Result<(), DbTxError> {
        todo!(
            "أدرج الدفعة ذرّيًا في `AcidKvLog::insert_batch_atomic` بحيث تتراجع المعاملة بالكامل عند أي خطأ"
        )
    }
}

/// معاملة كتابة مؤقتة على `AcidKvLog` تطبّق التراجع التلقائي عبر `Drop` إذا سقطت دون `commit()`.
#[derive(Debug)]
pub struct AcidWriteTx<'a> {
    log: &'a mut AcidKvLog,
    staged: Vec<(String, String)>,
    max_staged: usize,
    committed: bool,
}

impl AcidWriteTx<'_> {
    /// السقف الأقصى لعدد العناصر المجهَّزة داخل هذه المعاملة (موروث من `AcidKvLog::max_entries`).
    pub const fn max_staged(&self) -> usize {
        self.max_staged
    }
    /// سجّل زوجًا جديدًا في منطقة التجهيز (`self.staged`) مع فرض قيد التفرد (`UNIQUE`) وسقف السعة:
    ///
    /// - إذا كان `_key` موجودًا في `self.log.committed` أو في `self.staged`،
    ///   أعد `Err(DbTxError::DuplicateKey(key.to_string()))` دون تعديل الحالة.
    /// - إذا بلغ `self.log.committed.len() + self.staged.len() >= self.log.max_entries`،
    ///   أعد `Err(DbTxError::KvCapacityExceeded { max: self.log.max_entries })` بفشل مغلق.
    /// - وإلا جهّز الزوج داخل المعاملة وأعد `Ok(())`.
    pub fn insert_unique(&mut self, _key: &str, _value: &str) -> Result<(), DbTxError> {
        let _ = self.log.max_entries;
        todo!(
            "جهّز الزوج الفريد في `AcidWriteTx::insert_unique` مع رفض التكرار وتجاوز سقف `max_entries`"
        )
    }

    /// اعتمد جميع الكتابات المجهّزة ذرّيًا في `self.log.committed` دون تفعيل التراجع عند `Drop`.
    pub fn commit(self) {
        todo!("اعتمد جميع الكتابات المجهَّزة ذرّيًا في `AcidWriteTx::commit` وأوقِف التراجع عند `Drop`")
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
