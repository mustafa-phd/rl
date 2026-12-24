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

/// مدقّق تفويض حتمي بصفر تبعيات خارجية يربط رمز التفويض بـ `(from, to, amount, seq)` ومفتاح سري،
/// مع حجب المفتاح في `Debug` (`KeyedTransferVerifier([REDACTED])`) وحذف `Clone`/`Copy`/`PartialEq`/`Eq`
/// المشتقة لتجنّب نسخ المفتاح أو مقارنته بوقت غير ثابت، ومسح المفتاح عند الإسقاط عبر `Drop`.
///
/// ```
/// use ex_12_invariants::milestone::KeyedTransferVerifier;
///
/// let key: u64 = 0x1234_5678_9876_5432;
/// let verifier = KeyedTransferVerifier::new(key);
/// assert!(core::mem::needs_drop::<KeyedTransferVerifier>());
/// let compact = format!("{verifier:?}");
/// let pretty = format!("{verifier:#?}");
/// assert_eq!(compact, "KeyedTransferVerifier([REDACTED])");
/// assert_eq!(pretty, "KeyedTransferVerifier([REDACTED])");
/// for output in [&compact, &pretty] {
///     assert!(!output.contains(&key.to_string()));
///     assert!(!output.contains(&format!("{key:x}")));
///     assert!(!output.contains(&format!("{key:X}")));
///     for byte in key.to_be_bytes() {
///         assert!(!output.contains(&byte.to_string()));
///         assert!(!output.contains(&format!("{byte:02x}")));
///         assert!(!output.contains(&format!("{byte:02X}")));
///     }
/// }
/// ```
///
/// ```compile_fail,E0369
/// use ex_12_invariants::milestone::KeyedTransferVerifier;
///
/// let a = KeyedTransferVerifier::new(1);
/// let b = KeyedTransferVerifier::new(1);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
pub struct KeyedTransferVerifier {
    key: u64,
}

impl sealed::Sealed for KeyedTransferVerifier {}

impl Drop for KeyedTransferVerifier {
    fn drop(&mut self) {
        self.key = 0;
        core::hint::black_box(&self.key);
    }
}

impl core::fmt::Debug for KeyedTransferVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedTransferVerifier([REDACTED])")
    }
}

impl KeyedTransferVerifier {
    /// يُنشئ مدقّق تفويض مرتبطًا بمفتاح سري.
    pub const fn new(key: u64) -> Self {
        Self { key }
    }

    /// يحسب رمز التفويض الحتمي المربوط بـ `(from, to, amount, seq)` والمفتاح السري.
    pub const fn compute_token(&self, from: usize, to: usize, amount: u64, seq: u64) -> [u8; 8] {
        let from_u64 = from as u64;
        let to_u64 = to as u64;
        let mixed = self
            .key
            .wrapping_add(from_u64.rotate_left(7))
            .wrapping_add(to_u64.rotate_left(23))
            ^ amount.rotate_right(11)
            ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        mixed.to_be_bytes()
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
        if token.len() != 8 {
            return false;
        }
        let expected = self.compute_token(from, to, amount, seq);
        // مقارنة تجميعية للتمرين الخالي من التبعيات؛ في الإنتاج استخدم `subtle::ConstantTimeEq` مع HMAC/AEAD.
        let mut diff = 0u8;
        for (e, t) in expected.iter().zip(token.iter()) {
            diff |= e ^ t;
        }
        core::hint::black_box(diff) == 0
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
        self.balances[account.get()]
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
mod tests {
    use super::*;

    fn next_u64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn milestone_ledger_conserves_supply_and_enforces_monotonic_sealed_transfers() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        ast.assert_non_exhaustive("src/milestone.rs", &["LedgerError", "SubmitError"])
            .expect("حارس #[non_exhaustive] على LedgerError و SubmitError");

        use rl_test_utils::assert_send_sync;
        assert_send_sync::<TransferRequest<Pending, 3>>();
        assert_send_sync::<TransferRequest<Authorized, 3>>();
        assert_send_sync::<TransferRequest<Settled, 3>>();
        assert_eq!(
            core::mem::size_of::<TransferRequest<Pending, 3>>(),
            core::mem::size_of::<TransferRequest<Settled, 3>>()
        );

        assert_eq!(Ledger::new([u64::MAX, 1]), Err(LedgerError::SupplyOverflow));

        let mut ledger = Ledger::new([100, 50, 25]).expect("مجموع 175 لا يفيض");
        assert_eq!(ledger.total_supply(), 175);
        assert_eq!(ledger.applied_txs(), 0);
        assert_eq!(ledger.last_seq(), None);
        assert!(ledger.verify_conservation());

        let a0 = BoundedIndex::<3>::new(0).expect("فهرس 0 صالح");
        let a1 = BoundedIndex::<3>::new(1).expect("فهرس 1 صالح");
        let a2 = BoundedIndex::<3>::new(2).expect("فهرس 2 صالح");
        let amt30 = PositiveBalance::new(30).expect("30 موجب");
        let amt200 = PositiveBalance::new(200).expect("200 موجب");

        assert_eq!(
            TransferRequest::new(a0, a0, amt30, 1),
            Err(LedgerError::SameAccount)
        );

        let verifier_key: u64 = 0xA070_1212_5EED_9999;
        let verifier = KeyedTransferVerifier::new(verifier_key);
        let compact_debug = format!("{verifier:?}");
        let pretty_debug = format!("{verifier:#?}");
        assert_eq!(compact_debug, "KeyedTransferVerifier([REDACTED])");
        assert_eq!(pretty_debug, "KeyedTransferVerifier([REDACTED])");
        for output in [&compact_debug, &pretty_debug] {
            assert!(!output.contains(&verifier_key.to_string()));
            assert!(!output.contains(&format!("{verifier_key:x}")));
            assert!(!output.contains(&format!("{verifier_key:X}")));
        }
        let pending = TransferRequest::new(a0, a1, amt30, 10).expect("طلب تحويل صالح");
        let pending = pending
            .authorize(&[], &verifier)
            .expect_err("رمز التفويض الفارغ يجب أن يُبقي الطلب في Pending");
        let wrong_seq_token = verifier.compute_token(a0.get(), a1.get(), amt30.get(), 11);
        let pending = pending
            .authorize(&wrong_seq_token, &verifier)
            .expect_err("رمز التفويض المربوط برقم تسلسل مختلف يجب أن يُرفض ويُبقي الطلب في Pending");
        let valid_token = verifier.compute_token(a0.get(), a1.get(), amt30.get(), 10);
        let authorized = pending
            .authorize(&valid_token, &verifier)
            .expect("التفويض الصالح المربوط بـ (from, to, amount, seq) ينقل الطلب إلى Authorized");

        let settled = ledger.apply(authorized).expect("التحويل الأول يجب أن ينجح");
        assert_eq!(settled.from(), a0);
        assert_eq!(settled.to(), a1);
        assert_eq!(settled.amount(), amt30);
        assert_eq!(settled.seq(), 10);
        assert_eq!(ledger.balance(a0), 70);
        assert_eq!(ledger.balance(a1), 80);
        assert_eq!(ledger.balance(a2), 25);
        assert_eq!(ledger.applied_txs(), 1);
        assert_eq!(ledger.last_seq(), Some(10));
        assert!(ledger.verify_conservation());

        // رفض إعادة التشغيل أو رقم تسلسل غير رتيب دون تغيير حالة الدفتر
        let replay_token = verifier.compute_token(a1.get(), a2.get(), amt30.get(), 10);
        let replay = TransferRequest::new(a1, a2, amt30, 10)
            .expect("طلب صالح بنيويًا")
            .authorize(&replay_token, &verifier)
            .expect("تفويض صالح");
        let (err, returned) = ledger
            .apply(replay)
            .expect_err("يجب رفض رقم التسلسل المكرر");
        assert_eq!(err, LedgerError::NonMonotonicSeq);
        assert_eq!(returned.seq(), 10);
        assert_eq!(ledger.applied_txs(), 1);

        // رفض الرصيد غير الكافي مع ذرية كاملة
        let overdraft_token = verifier.compute_token(a2.get(), a0.get(), amt200.get(), 11);
        let overdraft = TransferRequest::new(a2, a0, amt200, 11)
            .expect("طلب صالح بنيويًا")
            .authorize(&overdraft_token, &verifier)
            .expect("تفويض صالح");
        let (err, _) = ledger
            .apply(overdraft)
            .expect_err("يجب رفض السحب فوق الرصيد");
        assert_eq!(err, LedgerError::InsufficientFunds);
        assert_eq!(ledger.balance(a2), 25);
        assert_eq!(ledger.balance(a0), 70);
        assert_eq!(ledger.last_seq(), Some(10));
        assert_eq!(ledger.applied_txs(), 1);
        assert!(ledger.verify_conservation());

        // اختبار سلبي: إفساد رصيد حساب لكسر ثابت حفظ الكتلة النقدية (مجموع الأرصدة != total_supply)
        let mut drifted = ledger.clone();
        drifted.balances[0] += 1;
        assert!(
            !drifted.verify_conservation(),
            "يجب أن تكتشف verify_conservation أي انحراف بين مجموع الأرصدة و total_supply"
        );

        // اختبار سلبي: فيضان مجموع الأرصدة عن u64::MAX يجب أن يُرجع false لا panic! أو true
        let overflowed = Ledger {
            balances: [u64::MAX, 1, 0],
            total_supply: 0,
            applied_txs: 0,
            last_seq: None,
        };
        assert!(
            !overflowed.verify_conservation(),
            "يجب أن تُرجع verify_conservation القيمة false عند فيضان مجموع الأرصدة عن u64::MAX"
        );

        let saturated_overflow = Ledger {
            balances: [u64::MAX, 1, 0],
            total_supply: u64::MAX,
            applied_txs: 0,
            last_seq: None,
        };
        assert!(
            !saturated_overflow.verify_conservation(),
            "يجب أن ترفض verify_conservation الفيضان حتى لو طابق total_supply القيمة u64::MAX"
        );
    }

    #[test]
    fn milestone_drain_queue_enforces_backpressure_and_graceful_shutdown_lifecycle() {
        let mut empty_q: DrainQueue<u32, 2> = DrainQueue::new();
        assert_eq!(empty_q.phase(), ServicePhase::Running);
        empty_q.begin_shutdown();
        assert_eq!(empty_q.phase(), ServicePhase::Stopped);
        empty_q.begin_shutdown();
        assert_eq!(empty_q.phase(), ServicePhase::Stopped);
        assert_eq!(empty_q.submit(1), Err(SubmitError::ShuttingDown(1)));
        assert_eq!(empty_q.metrics().rejected_shutdown, 1);

        let mut q: DrainQueue<u32, 3> = DrainQueue::new();
        assert_eq!(q.submit(10), Ok(()));
        assert_eq!(q.submit(20), Ok(()));
        assert_eq!(q.submit(30), Ok(()));
        assert_eq!(q.submit(40), Err(SubmitError::BackpressureFull(40)));
        assert_eq!(q.queued_len(), 3);

        q.begin_shutdown();
        assert_eq!(q.phase(), ServicePhase::Draining);
        // تكرار begin_shutdown لا يغيّر الحالة
        q.begin_shutdown();
        assert_eq!(q.phase(), ServicePhase::Draining);

        assert_eq!(q.submit(50), Err(SubmitError::ShuttingDown(50)));
        assert_eq!(q.drain_next(), Some(10));
        assert_eq!(q.phase(), ServicePhase::Draining);
        assert_eq!(q.drain_next(), Some(20));
        assert_eq!(q.phase(), ServicePhase::Draining);
        assert_eq!(q.drain_next(), Some(30));
        assert_eq!(q.phase(), ServicePhase::Stopped);
        assert_eq!(q.drain_next(), None);

        let m = q.metrics();
        assert_eq!(
            m,
            DrainMetrics {
                accepted: 3,
                drained: 3,
                rejected_full: 1,
                rejected_shutdown: 1,
            }
        );
    }

    #[test]
    fn milestone_property_harness_preserves_conservation_and_drain_invariants() {
        let mut seed = 0xC0DE_1212_5EED_CAFEu64;
        let verifier = KeyedTransferVerifier::new(0xC0DE_A070_1212_0001);
        let mut ledger = Ledger::new([1_000, 2_000, 3_000, 4_000]).expect("دفتر ابتدائي صالح");
        let mut queue: DrainQueue<TransferRequest<Authorized, 4>, 4> = DrainQueue::new();

        let mut next_seq = 1u64;
        let mut prev_applied = 0u64;

        for step in 0..240u64 {
            if step == 180 {
                queue.begin_shutdown();
            }

            let op = next_u64(&mut seed) % 3;
            if op != 0 {
                let from_raw = (next_u64(&mut seed) % 4) as usize;
                let mut to_raw = (next_u64(&mut seed) % 4) as usize;
                if to_raw == from_raw {
                    to_raw = (to_raw + 1) % 4;
                }
                let from = BoundedIndex::<4>::new(from_raw).expect("فهرس ضمن 4");
                let to = BoundedIndex::<4>::new(to_raw).expect("فهرس ضمن 4");
                let amount =
                    PositiveBalance::new((next_u64(&mut seed) % 500) + 1).expect("مبلغ موجب دائمًا");
                let seq = next_seq;
                next_seq += 1;

                let mut pending =
                    TransferRequest::new(from, to, amount, seq).expect("حسابان مختلفان");
                if step.is_multiple_of(17) {
                    let forged =
                        verifier.compute_token(from.get(), to.get(), amount.get(), seq + 1);
                    pending = pending
                        .authorize(&forged, &verifier)
                        .expect_err("رمز التفويض المزوّر يجب أن يُرفض ويُعيد Pending");
                }
                let token = verifier.compute_token(from.get(), to.get(), amount.get(), seq);
                let auth = pending.authorize(&token, &verifier).expect("تفويض صالح");
                let _ = queue.submit(auth);
            } else if let Some(req) = queue.drain_next() {
                let before_balances = [
                    ledger.balance(BoundedIndex::<4>::new(0).unwrap()),
                    ledger.balance(BoundedIndex::<4>::new(1).unwrap()),
                    ledger.balance(BoundedIndex::<4>::new(2).unwrap()),
                    ledger.balance(BoundedIndex::<4>::new(3).unwrap()),
                ];
                let expected_seq = req.seq();
                match ledger.apply(req) {
                    Ok(settled) => {
                        assert_eq!(settled.seq(), expected_seq);
                        assert_eq!(ledger.applied_txs(), prev_applied + 1);
                        prev_applied = ledger.applied_txs();
                    }
                    Err((_, _)) => {
                        // الذرية: عند الفشل لا يتغيّر أي رصيد
                        for (idx, expected_bal) in before_balances.into_iter().enumerate() {
                            let acc = BoundedIndex::<4>::new(idx).unwrap();
                            assert_eq!(ledger.balance(acc), expected_bal);
                        }
                        assert_eq!(ledger.applied_txs(), prev_applied);
                    }
                }
            }

            // تحقق من ثوابت الدفتر والطابور بعد كل خطوة
            assert!(ledger.verify_conservation());
            assert_eq!(ledger.total_supply(), 10_000);
            let m = queue.metrics();
            assert_eq!(m.accepted, m.drained + (queue.queued_len() as u64));
        }

        // تفريغ ما تبقّى بعد الإغلاق المنظّم
        while let Some(req) = queue.drain_next() {
            let _ = ledger.apply(req);
            assert!(ledger.verify_conservation());
        }

        assert_eq!(queue.phase(), ServicePhase::Stopped);
        assert_eq!(queue.queued_len(), 0);
        let final_m = queue.metrics();
        assert_eq!(final_m.accepted, final_m.drained);
        assert!(final_m.rejected_shutdown > 0);
        assert!(ledger.applied_txs() > 0);
    }
}
