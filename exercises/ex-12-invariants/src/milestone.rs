//! # تحدي الإنجاز للمستوى 12 (`Capstone Milestone`): دفتر ثوابت مختوم + طابور إغلاق منظّم
//!
//! يجمع هذا التحدي مبادئ المستوى 12 كاملةً بصفر تبعيات خارجية وتحت `#![forbid(unsafe_code)]`:
//! 1. **آلة حالة مختومة للتحويلات (`TransferRequest<S, ACCOUNTS>`):**
//!    تمنع تسوية أي تحويل غير مصرَّح به وقت الترجمة عبر `mod sealed` و `PhantomData<fn() -> S>`
//!    والانتقالات الخطّية (`Pending -> Authorized -> Settled`).
//! 2. **دفتر أرصدة حافظ للثوابت (`Ledger<ACCOUNTS>`):**
//!    يفرض حفظ الكتلة النقدية (`sum(balances) == total_supply`)، ورتابة أرقام التسلسل (`seq`)،
//!    وحراسة فهارس الحسابات عبر [`BoundedIndex`]، وانعدام التحويل الذاتي أو الفيضان، والذرية الكاملة
//!    عند الفشل (لا تعديل جزئي على الإطلاق).
//! 3. **آلة حالة الضغط العكسي والإغلاق المنظّم (`DrainQueue<T, N>`):**
//!    تجمع [`RingQueue`] مع دورة حياة صريحة (`Running -> Draining -> Stopped`) تحفظ الثابت
//!    `accepted == drained + queued_len` في كل لحظة وتفرّغ العناصر المقبولة بترتيب FIFO بلا فقدان.

use core::marker::PhantomData;
use secret_primitives::{CtDigest32, ZeroizeOnDrop, hmac_framing::DomainHmacVerifier};

use crate::{BoundedIndex, PositiveBalance, RingQueue};

/// وحدة ختم خاصة تمنع أي شيفرة خارجية من تزوير حالة جديدة للسمة [`TransferState`].
mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`TransferRequest`] في الحالات المعتمدة فقط.
pub trait TransferState: sealed::Sealed {}

/// الحالة الابتدائية: طلب تحويل بانتظار التفويض (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending(());
/// الحالة الوسيطة: طلب تحويل مفوَّض وجاهز للتسوية على الدفتر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorized(());
/// الحالة النهائية: طلب تحويل مُسوَّى نهائيًا على الدفتر.
///
/// ```compile_fail,E0423
/// use ex_12_invariants::milestone::Settled;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Settled(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled(());

impl sealed::Sealed for Pending {}
impl sealed::Sealed for Authorized {}
impl sealed::Sealed for Settled {}

impl TransferState for Pending {}
impl TransferState for Authorized {}
impl TransferState for Settled {}

/// أخطاء الدفتر الصريحة عند انتهاك أي ثابت رياضي أو شرط مسبق.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    /// مجموع الأرصدة الابتدائية يفيض عن `u64::MAX`.
    SupplyOverflow,
    /// لا يُسمح بتحويل من حساب إلى نفسه (`from == to`).
    SameAccount,
    /// رقم التسلسل `seq` ليس أكبر صراحةً من آخر رقم تسلسل مُسوَّى.
    NonMonotonicSeq,
    /// رصيد الحساب المرسِل أقل من مبلغ التحويل المطلوب.
    InsufficientFunds,
}

/// طلب تحويل محروس بآلة حالة مختومة (`Sealed Typestate`) بصفر كلفة تشغيل للعلامة.
///
/// ```compile_fail,E0277
/// use ex_12_invariants::milestone::TransferState;
///
/// struct Forged;
/// impl TransferState for Forged {}
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TransferRequest<S: TransferState, const ACCOUNTS: usize> {
    from: BoundedIndex<ACCOUNTS>,
    to: BoundedIndex<ACCOUNTS>,
    amount: PositiveBalance,
    seq: u64,
    _state: PhantomData<fn() -> S>,
}

impl<S: TransferState, const ACCOUNTS: usize> TransferRequest<S, ACCOUNTS> {
    /// فهرس الحساب المرسِل المحروس ضمن `[0, ACCOUNTS)`.
    pub const fn from(&self) -> BoundedIndex<ACCOUNTS> {
        self.from
    }

    /// فهرس الحساب المستقبِل المحروس ضمن `[0, ACCOUNTS)`.
    pub const fn to(&self) -> BoundedIndex<ACCOUNTS> {
        self.to
    }

    /// مبلغ التحويل الموجب دائمًا (`> 0`).
    pub const fn amount(&self) -> PositiveBalance {
        self.amount
    }

    /// رقم التسلسل الرتيب للتحويل.
    pub const fn seq(&self) -> u64 {
        self.seq
    }
}

/// سمة التحقق من تفويض طلب التحويل [`TransferRequest`] المرتبطة بـ `(from, to, amount, seq)`
/// وشريحة رمز التفويض، لمنع العمى المنطقي (`authorized: bool`) وقت الترجمة،
/// وهي مختومة عبر `mod sealed` لمنع الحزم الخارجية من تزوير مدقّق تفويض متساهل:
///
/// ```compile_fail,E0277
/// use ex_12_invariants::milestone::TransferAuthVerifier;
///
/// struct ForgedVerifier;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر mod sealed الخاص لمنع تزوير مدقّق التفويض
/// impl TransferAuthVerifier for ForgedVerifier {
///     fn verify_transfer_auth(
///         &self,
///         _from: usize,
///         _to: usize,
///         _amount: u64,
///         _seq: u64,
///         _token: &[u8],
///     ) -> bool {
///         true
///     }
/// }
/// ```
pub trait TransferAuthVerifier: sealed::Sealed {
    /// يتحقق من صحة `token` لتفويض التحويل من `from` إلى `to` بمبلغ `amount` ورقم تسلسل `seq`.
    fn verify_transfer_auth(
        &self,
        from: usize,
        to: usize,
        amount: u64,
        seq: u64,
        token: &[u8],
    ) -> bool;
}

/// بادئة النطاق القانونية لرموز تفويض [`KeyedTransferVerifier`] لمنع إعادة التشغيل عبر النطاقات.
pub const TRANSFER_MAC_DOMAIN: &[u8] = b"transfer-v1";

/// مدقّق تفويض مشفَّر (`HMAC-SHA256` مفصول النطاق `transfer-v1`) يربط رمز التفويض بـ
/// `(from, to, amount, seq)` ومفتاح سري بطول 32 بايت عبر النواة المشتركة [`DomainHmacVerifier`]،
/// مع مقارنة ثابتة الزمن لوسوم [`CtDigest32`]، وحجب المفتاح في `Debug`
/// (`KeyedTransferVerifier([REDACTED])`)، وحذف `Clone`/`Copy`/`PartialEq`/`Eq`، والتصفير
/// المتطاير التلقائي عند الإسقاط (`ZeroizeOnDrop`).
///
/// ```
/// use ex_12_invariants::milestone::KeyedTransferVerifier;
///
/// let key = [0xA7u8; 32];
/// let verifier = KeyedTransferVerifier::new(key);
/// assert!(core::mem::needs_drop::<KeyedTransferVerifier>());
/// let compact = format!("{verifier:?}");
/// let pretty = format!("{verifier:#?}");
/// assert_eq!(compact, "KeyedTransferVerifier([REDACTED])");
/// assert_eq!(pretty, "KeyedTransferVerifier([REDACTED])");
/// for output in [&compact, &pretty] {
///     assert!(!output.contains("167"));
///     assert!(!output.contains("a7"));
///     assert!(!output.contains("A7"));
/// }
/// ```
///
/// ```compile_fail,E0369
/// use ex_12_invariants::milestone::KeyedTransferVerifier;
///
/// let a = KeyedTransferVerifier::new([0x11u8; 32]);
/// let b = KeyedTransferVerifier::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
pub struct KeyedTransferVerifier {
    inner: DomainHmacVerifier,
}

impl sealed::Sealed for KeyedTransferVerifier {}

impl ZeroizeOnDrop for KeyedTransferVerifier {}

impl core::fmt::Debug for KeyedTransferVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedTransferVerifier([REDACTED])")
    }
}

impl KeyedTransferVerifier {
    /// يُنشئ مدقّق تفويض `HMAC-SHA256` مرتبطًا بمفتاح سري بطول 32 بايت ونطاق `transfer-v1`.
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            inner: DomainHmacVerifier::new(TRANSFER_MAC_DOMAIN, "KeyedTransferVerifier", key),
        }
    }

    /// يحسب رمز التفويض `HMAC-SHA256` بطول 32 بايت فوق الحقول القانونية `(from, to, amount, seq)`.
    pub fn compute_token(&self, from: usize, to: usize, amount: u64, seq: u64) -> CtDigest32 {
        let from_bytes = (from as u64).to_be_bytes();
        let to_bytes = (to as u64).to_be_bytes();
        let amount_bytes = amount.to_be_bytes();
        let seq_bytes = seq.to_be_bytes();
        self.inner
            .compute_tag(&[&from_bytes, &to_bytes, &amount_bytes, &seq_bytes])
    }
}

impl TransferAuthVerifier for KeyedTransferVerifier {
    fn verify_transfer_auth(
        &self,
        from: usize,
        to: usize,
        amount: u64,
        seq: u64,
        token: &[u8],
    ) -> bool {
        let from_bytes = (from as u64).to_be_bytes();
        let to_bytes = (to as u64).to_be_bytes();
        let amount_bytes = amount.to_be_bytes();
        let seq_bytes = seq.to_be_bytes();
        self.inner
            .verify_tag(&[&from_bytes, &to_bytes, &amount_bytes, &seq_bytes], token)
    }
}

impl<const ACCOUNTS: usize> TransferRequest<Pending, ACCOUNTS> {
    /// أنشئ طلب تحويل في حالة [`Pending`].
    ///
    /// - يرفض التحويل الذاتي (`from == to`) بـ `Err(LedgerError::SameAccount)`.
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    pub fn new(
        from: BoundedIndex<ACCOUNTS>,
        to: BoundedIndex<ACCOUNTS>,
        amount: PositiveBalance,
        seq: u64,
    ) -> Result<Self, LedgerError> {
        todo!("تحقق من اختلاف الحسابين وأنشئ TransferRequest<Pending, ACCOUNTS>")
    }

    /// فوّض طلب التحويل بالانتقال الخطّي (`Move`) المرتبط بمدقّق التفويض [`TransferAuthVerifier`]:
    /// - عند اجتياز `verifier.verify_transfer_auth(self.from.get(), self.to.get(), self.amount.get(), self.seq, token)`:
    ///   أعد `Ok(TransferRequest<Authorized, ACCOUNTS>)` بالبيانات نفسها.
    /// - عند فشل التحقق: أعد `Err(self)` لإبقاء الطلب في حالة [`Pending`] دون تعديل.
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    pub fn authorize(
        self,
        token: &[u8],
        verifier: &impl TransferAuthVerifier,
    ) -> Result<TransferRequest<Authorized, ACCOUNTS>, Self> {
        todo!(
            "تحقّق من التفويض عبر verifier.verify_transfer_auth ثم انقل الطلب إلى Authorized أو أعد Err(self)"
        )
    }
}

/// دفتر أرصدة محدود الحسابات يفرض حفظ الكتلة النقدية والرتابة التسلسلية بلا `unsafe`.
///
/// الثوابت المحروسة بعد كل عملية:
/// - **حفظ القيمة (`Conservation of Value`):** مجموع `balances` يساوي `total_supply` دون فيضان.
/// - **الرتابة (`Monotonicity`):** `applied_txs` يزداد بمقدار `1` عند كل تسوية ناجحة ولا ينقص أبدًا،
///   وكل `seq` مقبول يكون أكبر صراحةً من `last_seq` السابق.
/// - **الذرية (`Atomicity`):** أي عملية فاشلة تترك حالة الدفتر دون أي تغيير.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger<const ACCOUNTS: usize> {
    balances: [u64; ACCOUNTS],
    total_supply: u64,
    applied_txs: u64,
    last_seq: Option<u64>,
}

impl<const ACCOUNTS: usize> Ledger<ACCOUNTS> {
    /// أنشئ دفترًا من أرصدة ابتدائية مع التحقق من عدم فيضان المجموع الكلي (`total_supply`).
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    pub fn new(initial_balances: [u64; ACCOUNTS]) -> Result<Self, LedgerError> {
        todo!("احسب total_supply دون فيضان وأعد SupplyOverflow عند تجاوز u64::MAX")
    }

    /// اقرأ رصيد الحساب المحروس بفهرس [`BoundedIndex<ACCOUNTS>`].
    pub fn balance(&self, account: BoundedIndex<ACCOUNTS>) -> u64 {
        self.balances.get(account.get()).copied().unwrap_or(0)
    }

    /// المجموع الكلي الثابت للأرصدة في الدفتر.
    pub const fn total_supply(&self) -> u64 {
        self.total_supply
    }

    /// العدد الرتيب للتحويلات المُسوَّاة بنجاح.
    pub const fn applied_txs(&self) -> u64 {
        self.applied_txs
    }

    /// آخر رقم تسلسل مُسوَّى (أو `None` قبل أول تحويل).
    pub const fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// تحقّق تشغيلي من حفظ الكتلة النقدية: هل مجموع الأرصدة الحالية يساوي `total_supply` بلا فيضان؟
    pub fn verify_conservation(&self) -> bool {
        todo!("تحقق من أن مجموع balances يساوي total_supply دون فيضان")
    }

    /// سوِّ طلب تحويل مفوَّض (`Authorized`) على الدفتر وأعده بحالة [`Settled`].
    ///
    /// ```compile_fail,E0308
    /// use ex_12_invariants::{BoundedIndex, PositiveBalance};
    /// use ex_12_invariants::milestone::{Ledger, TransferRequest};
    ///
    /// let mut ledger = Ledger::new([100, 50]).unwrap();
    /// let from = BoundedIndex::<2>::new(0).unwrap();
    /// let to = BoundedIndex::<2>::new(1).unwrap();
    /// let amount = PositiveBalance::new(10).unwrap();
    /// let pending = TransferRequest::new(from, to, amount, 1).unwrap();
    /// // ❌ خطأ ترجمة E0308: لا يمكن تسوية طلب `Pending` على الدفتر قبل اجتياز `authorize`
    /// let _ = ledger.apply(pending);
    /// ```
    ///
    /// شروط القبول بالترتيب:
    /// 1. إذا كان `last_seq` موجودًا وكان `req.seq() <= prev`، أعد `Err((LedgerError::NonMonotonicSeq, req))`.
    /// 2. إذا كان رصيد `req.from()` أقل من `req.amount().get()`، أعد `Err((LedgerError::InsufficientFunds, req))`.
    /// 3. وإلا حدّث رصيدَي `from` و `to` دون فيضان، وحدّث `last_seq` و `applied_txs`، وأعد `Ok(Settled)`.
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    pub fn apply(
        &mut self,
        req: TransferRequest<Authorized, ACCOUNTS>,
    ) -> Result<
        TransferRequest<Settled, ACCOUNTS>,
        (LedgerError, TransferRequest<Authorized, ACCOUNTS>),
    > {
        todo!("افرض الرتابة وكفاية الرصيد وحفظ الكتلة النقدية مع ذرية كاملة عند الفشل")
    }
}

/// مراحل دورة حياة خدمة الاستقبال والإغلاق المنظّم (`Graceful Shutdown / Drain`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicePhase {
    /// تقبل عناصر جديدة ضمن سعة الطابور `N`.
    Running,
    /// ترفض أي عنصر جديد بـ `ShuttingDown` وتواصل تفريغ العناصر المقبولة مسبقًا بترتيب FIFO.
    Draining,
    /// أُغلق الاستقبال وفُرّغ الطابور بالكامل (`queued_len == 0` و `accepted == drained`).
    Stopped,
}

/// أخطاء الإرسال الصريحة في [`DrainQueue`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitError<T> {
    /// الطابور ممتلئ في حالة `Running` (ضغط عكسي صريح مع إرجاع العنصر).
    BackpressureFull(T),
    /// الخدمة في حالة `Draining` أو `Stopped` وترفض أي عناصر جديدة.
    ShuttingDown(T),
}

/// مقاييس الاستقبال والتفريغ والرفض في [`DrainQueue`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainMetrics {
    pub accepted: u64,
    pub drained: u64,
    pub rejected_full: u64,
    pub rejected_shutdown: u64,
}

/// طابور محدود السعة بإغلاق منظّم وتفريغ كامل يحفظ الثابت `accepted == drained + queued_len`.
#[derive(Debug)]
pub struct DrainQueue<T, const N: usize> {
    queue: RingQueue<T, N>,
    phase: ServicePhase,
    metrics: DrainMetrics,
}

impl<T, const N: usize> DrainQueue<T, N> {
    /// أنشئ طابور إغلاق منظّم فارغًا في حالة [`ServicePhase::Running`].
    pub fn new() -> Self {
        Self {
            queue: RingQueue::new(),
            phase: ServicePhase::Running,
            metrics: DrainMetrics::default(),
        }
    }

    /// المرحلة الحالية لدورة حياة الخدمة.
    pub const fn phase(&self) -> ServicePhase {
        self.phase
    }

    /// عدد العناصر المخزَّنة حاليًا بانتظار التفريغ.
    pub const fn queued_len(&self) -> usize {
        self.queue.len()
    }

    /// لقطة المقاييس الحالية.
    pub const fn metrics(&self) -> DrainMetrics {
        self.metrics
    }

    /// أرسل عنصرًا إلى الطابور وفق حالة الخدمة والضغط العكسي:
    /// - في `Draining` أو `Stopped`: زِد `rejected_shutdown` وأعد `Err(SubmitError::ShuttingDown(item))`.
    /// - في `Running`: حاول الإدراج في `RingQueue`؛ عند النجاح زِد `accepted` وأعد `Ok(())`،
    ///   وعند الامتلاء زِد `rejected_full` وأعد `Err(SubmitError::BackpressureFull(item))`.
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    pub fn submit(&mut self, item: T) -> Result<(), SubmitError<T>> {
        todo!("طبّق قواعد الاستقبال والضغط العكسي والإغلاق المنظّم مع تحديث المقاييس")
    }

    /// ابدأ الإغلاق المنظّم (عملية متكافئة بالتكرار — `Idempotent`):
    /// - إذا كانت الحالة `Running`: انتقل إلى `Stopped` فورًا إن كان الطابور فارغًا، وإلا إلى `Draining`.
    /// - إذا كانت الحالة `Draining` أو `Stopped`: لا تُغيّر الحالة.
    pub fn begin_shutdown(&mut self) {
        todo!("انقل الخدمة من Running إلى Draining أو Stopped بعملية Idempotent")
    }

    /// اسحب أقدم عنصر بترتيب FIFO وزِد `drained` عند وجود عنصر.
    ///
    /// - إذا كانت الحالة `Draining` وأصبح الطابور فارغًا بعد السحب (أو كان فارغًا)،
    ///   فانتقل تلقائيًا إلى [`ServicePhase::Stopped`].
    pub fn drain_next(&mut self) -> Option<T> {
        todo!("اسحب أقدم عنصر بترتيب FIFO وحدّث drained والانتقال إلى Stopped عند فراغ الطابور")
    }
}

impl<T, const N: usize> Default for DrainQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "milestone_tests.rs"]
mod tests;
