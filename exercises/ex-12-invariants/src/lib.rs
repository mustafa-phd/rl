//! # مختبر المستوى 12: التحقق الصوري، الثوابت المحروسة، ومشروع التخرج (`Invariants & Capstone`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` وبصفر تبعيات خارجية تُجسّد مبادئ الدروس 12.1–12.5:
//! 1. **التمرين 1 (درس 12.1 — الاختبار الخصائصي):** `rle_encode`/`rle_decode` (خاصية `Roundtrip`) و `normalize_spaces` (خاصية `Idempotence`).
//! 2. **التمرين 2 (درس 12.2 — الحساب المحدود الخالي من الفيضان):** `safe_midpoint` لحساب المنتصف بين عددين `u32` دون فيضان، و `clamp_u32` لتقييد قيمة ضمن `[lo, hi]`.
//! 3. **التمرين 3 (درس 12.3 — العقود وثوابت الحلقات):** `binary_search_sorted` مع فحوص `debug_assert!` للشرط المسبق وثابت الحلقة والشرط اللاحق.
//! 4. **التمرين 4 (درس 12.4):** `BoundedIndex<N>` و `read_slot` لحراسة ثابت الفهرس `idx < N` بالنوع.
//! 5. **التمرين 5 (درس 12.4):** `PositiveBalance::sub` لرفض الصفر والفيضان السالب (`underflow`).
//! 6. **التمرين 6 (درس 12.4):** `ValidRange` لفرض الثابت `start <= end` وحساب `len` دون فيضان سالب.
//! 7. **التمرين 7 (مشروع التخرج — درس 12.5):** الطابور الحلقي `RingQueue<T, N>` بضغط عكسي صريح وترتيب FIFO عبر دورات الالتفاف.
//! 8. **التمرين 8 (مشروع التخرج — درس 12.5):** محلّل ترويسة إطار ثنائي Big-Endian (`parse_frame_header`) بلا `panic!`.
//! 9. **التمرين 9 (درس 12.4 — آلة الحالة المختومة):** آلة الحالة `SealedTx<S>` باستخدام `mod sealed` و `PhantomData<fn() -> S>` لمنع الانتقالات غير الصالحة وتزوير الحالات وقت الترجمة.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-12-invariants
//! ```

#![forbid(unsafe_code)]

use core::marker::PhantomData;

// ============================================================================
// التمرين 1 (درس 12.1): خصائص `Roundtrip` و `Idempotence` (`rle_encode`/`rle_decode` و `normalize_spaces`)
// ============================================================================

/// رمّز شريحة البايتات `input` بترميز طول التكرار (`Run-Length Encoding`) إلى أزواج `(byte, count)`.
///
/// - يجب أن يحقق كل زوج ناتج الثابت `1 <= count <= u8::MAX`.
/// - ادمج البايتات المتتالية المتماثلة في زوج واحد حتى `u8::MAX` (255)، ثم افتح زوجًا جديدًا عند التجاوز.
/// - للشريحة الفارغة `&[]` أعد متجهًا فارغًا `Vec::new()`.
pub fn rle_encode(_input: &[u8]) -> Vec<(u8, u8)> {
    todo!("رمّز البايتات المتتالية إلى أزواج (val, count) بحيث 1 <= count <= u8::MAX")
}

/// فك ترميز أزواج `(byte, count)` الناتجة من `rle_encode` لاستعادة البايتات الأصلية.
///
/// - يجب أن تتحقق خاصية الرحلة الكاملة (`Roundtrip`): `rle_decode(&rle_encode(x)) == x` لأي شريحة `x`.
pub fn rle_decode(_encoded: &[(u8, u8)]) -> Vec<u8> {
    todo!("كرّر كل قيمة val بمقدار count مرة لإعادة بناء شريحة البايتات الأصلية")
}

/// طبّع المسافات البيضاء في النص `s` إلى مسافة واحدة بين الكلمات مع إزالة المسافات الطرفية.
///
/// - يجب أن تتحقق خاصية عدم التغيّر بالتكرار (`Idempotence`):
///   `normalize_spaces(&normalize_spaces(s)) == normalize_spaces(s)`.
///
/// تلميح: استخدم `s.split_whitespace().collect::<Vec<_>>().join(" ")`.
pub fn normalize_spaces(_s: &str) -> String {
    todo!("طبّع المسافات المتتالية والطرفية عبر split_whitespace و join(\" \")")
}

// ============================================================================
// التمرين 2 (درس 12.2): الحساب المحدود الخالي من الفيضان (`safe_midpoint` و `clamp_u32`)
// ============================================================================

/// احسب نقطة المنتصف بين `a` و `b` من نوع `u32` دون أي خطر فيضان (`overflow`).
///
/// - يجب أن تعمل الدالة حتى عند `a = u32::MAX` و `b = u32::MAX`.
/// - يجب أن تكون النتيجة تبديلية: `safe_midpoint(a, b) == safe_midpoint(b, a)`.
///
/// تلميح: تجنّب `(a + b) / 2`؛ قارن بين `a` و `b` ثم استخدم `lo + (hi - lo) / 2`.
pub fn safe_midpoint(_a: u32, _b: u32) -> u32 {
    todo!("احسب نقطة المنتصف بين a و b دون فيضان باستخدام lo + (hi - lo) / 2")
}

/// قيّد القيمة `val` ضمن النطاق المغلق `[lo, hi]` مع فرض الشرط المسبق `lo <= hi`.
///
/// - تحقّق من الشرط المسبق عبر `assert!(lo <= hi)` (المكافئ التشغيلي لعقد `#[kani::requires(lo <= hi)]`).
/// - تضمن النتيجة `res` ثلاث خصائص: `res >= lo`، و `res <= hi`، وإذا كان `lo <= val && val <= hi` فإن `res == val`.
/// - يجب أن تعمل على الحدود القصوى (`0` و `u32::MAX`) دون أي فيضان.
pub fn clamp_u32(_val: u32, _lo: u32, _hi: u32) -> u32 {
    todo!("تحقق من assert!(lo <= hi) ثم قيّد val ضمن [lo, hi]")
}

// ============================================================================
// التمرين 3 (درس 12.3): العقود وثابت الحلقة (`binary_search_sorted`)
// ============================================================================

/// ابحث ثنائيًا عن `target` داخل شريحة مرتّبة تصاعديًا `slice` مع فحوص `debug_assert!` للعقود.
///
/// العقود المطلوبة (محاكاة `requires` / `invariant` / `ensures` في Rust القياسي):
/// - **الشرط المسبق (`requires`):** تحقّق عبر `debug_assert!(slice.windows(2).all(|w| w[0] <= w[1]))`.
/// - **ثابت الحلقة (`invariant`):** حافظ على النطاق نصف المفتوح `lo <= hi && hi <= slice.len()` عبر `debug_assert!`،
///   واحسب المنتصف دون فيضان (`let mid = lo + (hi - lo) / 2`) بحيث يتناقص `hi - lo` بصرامة في كل دورة (`decreases`).
/// - **الشرط اللاحق (`ensures`):** قبل إرجاع `Some(idx)` تحقّق عبر `debug_assert!(slice[idx] == target)`،
///   وعند غياب `target` أعد `None`.
pub fn binary_search_sorted(_slice: &[u32], _target: u32) -> Option<usize> {
    todo!("أضف debug_assert! للشرط المسبق وثابت الحلقة والشرط اللاحق ونفّذ البحث الثنائي")
}

// ============================================================================
// التمرين 4 (درس 12.4): فهرس محروس بالنوع (`BoundedIndex<N>`) + قراءة آمنة
// ============================================================================

/// فهرس محروس بالنوع يضمن رياضيًا أن القيمة الداخلية تحقق دائمًا `idx < N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedIndex<const N: usize>(usize);

impl<const N: usize> BoundedIndex<N> {
    /// بوابة الإنشاء الوحيدة: أعد `Some(Self(idx))` فقط إذا كان `idx < N`، وإلا `None`.
    pub fn new(idx: usize) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل أي فهرس دون التحقق من idx < N. أصلحه!
        Some(Self(idx))
    }

    /// أعد قيمة الفهرس الداخلية المضمونة ضمن `[0, N)`.
    pub const fn get(self) -> usize {
        self.0
    }
}

/// اقرأ العنصر المقابل للفهرس المحروس `idx` من المصفوفة `table` دون إمكانية تجاوز الحدود.
///
/// تلميح: بما أن `BoundedIndex<N>` يفرض `idx.get() < N` عند الإنشاء، فإن `table[idx.get()]` آمن دائمًا.
pub fn read_slot<T: Copy, const N: usize>(_table: &[T; N], _idx: BoundedIndex<N>) -> T {
    todo!("اقرأ العنصر table[idx.get()] بعد حراسة الثابت idx < N في BoundedIndex::new")
}

// ============================================================================
// التمرين 5 (درس 12.4): رصيد موجب دائمًا (`PositiveBalance`)
// ============================================================================

/// رصيد مالي محروس بالنوع يضمن أن قيمته الداخلية أكبر من الصفر دائمًا (`value > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositiveBalance(u64);

impl PositiveBalance {
    /// بوابة الإنشاء: أعد `Some(Self(value))` فقط إذا كان `value > 0`، وإلا `None`.
    pub const fn new(value: u64) -> Option<Self> {
        if value > 0 { Some(Self(value)) } else { None }
    }

    /// أعد القيمة الداخلية للرصيد.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// اخصم `amount` من الرصيد مع الحفاظ على الثابت `> 0`.
    ///
    /// - إذا حدث فيضان سالب (`amount > self.0`) أو أصبحت النتيجة `0`، أعد `None`.
    /// - وإلا أعد `Some(PositiveBalance)` بالقيمة المتبقية.
    ///
    /// تلميح: ادمج `self.0.checked_sub(amount)` مع `Self::new`.
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, _amount: u64) -> Option<Self> {
        todo!("استخدم self.0.checked_sub(amount).and_then(Self::new) لرفض الصفر والفيضان السالب")
    }
}

// ============================================================================
// التمرين 6 (درس 12.4): نطاق صالح (`ValidRange`) بثابت `start <= end`
// ============================================================================

/// نطاق عددي محروس بحقول خاصة يفرض الثابت الرياضي `start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidRange {
    start: u32,
    end: u32,
}

impl ValidRange {
    /// بوابة الإنشاء: ارفض النطاق المقلوب (`start > end`) بـ `None`، وإلا أعد `Some(Self { start, end })`.
    pub fn new(start: u32, end: u32) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل النطاق المقلوب start > end دون تحقق. أصلحه!
        Some(Self { start, end })
    }

    /// بداية النطاق.
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// نهاية النطاق.
    pub const fn end(&self) -> u32 {
        self.end
    }

    /// طول النطاق `end - start`؛ يستحيل حدوث `underflow` لأن الثابت `start <= end` محروس عند الإنشاء.
    pub fn len(&self) -> u32 {
        todo!("أعد self.end - self.start بعد فرض الثابت start <= end في ValidRange::new")
    }

    /// يعيد `true` إذا كان النطاق فارغًا (`start == end`).
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

// ============================================================================
// التمرين 7 (مشروع التخرج — درس 12.5): طابور حلقي ثابت السعة (`RingQueue<T, N>`)
// ============================================================================

/// طابور حلقي ثابت السعة على المكدس (`Zero-Alloc`) يفرض الضغط العكسي الصريح وترتيب FIFO.
///
/// الثوابت المحروسة:
/// - `self.len <= N` دائمًا.
/// - عندما يكون `N > 0`: كلّ من `self.head < N` و `self.tail < N`.
/// - عندما يكون `N == 0`: يرفض `try_push` دائمًا بـ `Err(item)` ويعيد `try_pop` دائمًا `None` دون `panic!`.
#[derive(Debug)]
pub struct RingQueue<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> RingQueue<T, N> {
    /// أنشئ طابورًا حلقيًا فارغًا بسعة ثابتة `N`.
    pub fn new() -> Self {
        Self {
            buf: core::array::from_fn(|_| None),
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// السعة القصوى للطابور.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// عدد العناصر المخزّنة حاليًا.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` إذا كان الطابور فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// يعيد `true` إذا بلغ الطابور سعته القصوى `N`.
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// أضف عنصرًا إلى ذيل الطابور بضغط عكسي صريح.
    ///
    /// - إذا كان الطابور ممتلئًا (`self.len == N`، بما في ذلك `N == 0`)، أعد `Err(item)` دون `panic!`.
    /// - وإلا خزّن `Some(item)` في `self.buf[self.tail]`، وحدّث `self.tail` بالتفاف شرطي دون `% N`
    ///   (عبر دالة مساعدة `advance`: `let next = idx + 1; if next == N { 0 } else { next }`)،
    ///   وزد `self.len` بمقدار 1 ثم أعد `Ok(())`.
    pub fn try_push(&mut self, _item: T) -> Result<(), T> {
        let _ = (&self.buf, self.head, self.tail);
        todo!("تحقق من self.len == N لإرجاع Err(item)، ثم خزّن العنصر وحدّث tail و len")
    }

    /// أخرج أقدم عنصر من مقدمة الطابور بترتيب FIFO.
    ///
    /// - إذا كان الطابور فارغًا (`self.len == 0`)، أعد `None`.
    /// - وإلا اسحب العنصر عبر `self.buf[self.head].take()`، وحدّث `self.head` بالتفاف شرطي دون `% N`
    ///   (عبر دالة مساعدة `advance`: `let next = idx + 1; if next == N { 0 } else { next }`)،
    ///   وأنقص `self.len` بمقدار 1.
    pub fn try_pop(&mut self) -> Option<T> {
        todo!(
            "تحقق من self.len == 0 لإرجاع None، ثم اسحب self.buf[self.head].take() وحدّث head و len"
        )
    }
}

impl<T, const N: usize> Default for RingQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// التمرين 8 (مشروع التخرج — درس 12.5): محلّل ترويسة إطار Big-Endian بلا `panic!`
// ============================================================================

/// الرقم السحري المعتمد لترويسة الإطار (`"RL"`).
pub const FRAME_MAGIC: [u8; 2] = *b"RL";
/// طول الترويسة الثابت بالبايتات: `magic(2) + version(1) + kind(1) + seq(4) + payload_len(2) = 10`.
pub const FRAME_HEADER_LEN: usize = 10;
/// الحد الأقصى المسموح به لطول الحمولة.
pub const MAX_FRAME_PAYLOAD: usize = 1024;

/// ترويسة إطار صالحة مفكوكة من بايتات Big-Endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub kind: u8,
    pub seq: u32,
    pub payload_len: u16,
}

/// أخطاء فك ترويسة الإطار الصريحة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u8),
    PayloadTooLarge(usize),
}

/// حلّل ترويسة إطار ثنائي Big-Endian بطول `FRAME_HEADER_LEN` (10 بايت) دون أي `panic!`.
///
/// القواعد المطلوبة بالترتيب:
/// 1. إذا كان `raw.len() < FRAME_HEADER_LEN` أعد `Err(FrameError::Truncated)`.
/// 2. إذا لم يطابق `[raw[0], raw[1]]` القيمة `FRAME_MAGIC` أعد `Err(FrameError::InvalidMagic)`.
/// 3. إذا كان `version != 1` أعد `Err(FrameError::UnsupportedVersion(version))`.
/// 4. اقرأ `kind = raw[3]` و `seq` (Big-Endian `u32` من `raw[4..8]`) و `payload_len` (Big-Endian `u16` من `raw[8..10]`).
/// 5. إذا كان `usize::from(payload_len) > MAX_FRAME_PAYLOAD` أعد `Err(FrameError::PayloadTooLarge(usize::from(payload_len)))`.
/// 6. وإلا أعد `Ok(FrameHeader { version, kind, seq, payload_len })`.
pub fn parse_frame_header(_raw: &[u8]) -> Result<FrameHeader, FrameError> {
    todo!(
        "حلّل ترويسة الإطار Big-Endian مع التحقق من الطول والرقم السحري والإصدار وحد الحمولة بلا panic!"
    )
}

// ============================================================================
// التمرين 9 (درس 12.4): آلة الحالة المختومة (`Sealed Typestate` — `SealedTx<S>`)
// ============================================================================

/// وحدة ختم خاصة (`mod sealed`) تمنع أي حزمة خارجية من تزوير حالة جديدة للسمة [`TxState`].
mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`SealedTx`] في الحالات المعتمدة فقط.
pub trait TxState: sealed::Sealed {}

/// الحالة الابتدائية: مسودة معاملة غير موقّعة (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Draft(());
/// الحالة الوسيطة: معاملة موقّعة جاهزة للاعتماد النهائي (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed(());
/// الحالة النهائية: معاملة معتمدة لا يمكن إعادة توقيعها أو تعديلها (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0451
/// use ex_12_invariants::Committed;
///
/// // ❌ خطأ ترجمة E0451: الحقل الداخلي للعلامة خاص ولا يمكن إنشاؤها من خارج الوحدة
/// let _forged = Committed(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Committed(());

impl sealed::Sealed for Draft {}
impl sealed::Sealed for Signed {}
impl sealed::Sealed for Committed {}

impl TxState for Draft {}
impl TxState for Signed {}
impl TxState for Committed {}

/// آلة حالة معاملة محروسة بالنوع (`Sealed Typestate`) بصفر كلفة تشغيل (`0` بايت للعلامة).
///
/// - **الختم (`mod sealed`):** يمنع الشيفرة الخارجية من تنفيذ [`TxState`] على نوع مزوّر.
/// - **علامة الحالة (`PhantomData<fn() -> S>`):** تفصل الحالة عن الملكية فلا تُسرّب `!Send`/`!Sync` وتبقى صفرية الحجم.
/// - **انتقالات خطّية (`Move`):** كل انتقال يستهلك `self` بالقيمة ليمنع إعادة استخدام الحالة القديمة.
///
/// ```compile_fail
/// use ex_12_invariants::TxState;
///
/// struct Forged;
/// impl TxState for Forged {} // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail
/// use ex_12_invariants::SealedTx;
///
/// let draft = SealedTx::new_draft(1, 500);
/// let _ = draft.commit(); // ❌ خطأ ترجمة: لا يمكن اعتماد مسودة قبل التوقيع
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct SealedTx<S: TxState> {
    id: u64,
    amount: u64,
    _state: PhantomData<fn() -> S>,
}

impl<S: TxState> SealedTx<S> {
    /// معرف المعاملة.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// قيمة المعاملة.
    pub const fn amount(&self) -> u64 {
        self.amount
    }
}

impl SealedTx<Draft> {
    /// بوابة الإنشاء الوحيدة: تُنشئ معاملة في حالة المسودة [`Draft`].
    pub const fn new_draft(id: u64, amount: u64) -> Self {
        Self {
            id,
            amount,
            _state: PhantomData,
        }
    }

    /// وقّع المسودة بالانتقال الخطّي (`Move`):
    /// - عند `signature_valid == true`: أعد `Ok(SealedTx<Signed>)` بنفس `id` و `amount`.
    /// - عند `signature_valid == false`: أعد `Err(self)` لإبقاء المعاملة في حالة `Draft`.
    pub fn sign(self, _signature_valid: bool) -> Result<SealedTx<Signed>, Self> {
        todo!(
            "عند signature_valid == true انقل (id, amount) إلى SealedTx<Signed>، وإلا أعد Err(self)"
        )
    }
}

impl SealedTx<Signed> {
    /// اعتمد المعاملة الموقّعة بالانتقال الخطّي (`Move`) إلى [`Committed`].
    pub fn commit(self) -> SealedTx<Committed> {
        todo!("انقل (id, amount) من SealedTx<Signed> إلى SealedTx<Committed>")
    }
}

impl SealedTx<Committed> {
    /// أعد إيصال المعاملة المعتمدة فقط كزوج `(id, amount)`.
    pub fn receipt(&self) -> (u64, u64) {
        todo!("أعد (self.id, self.amount) للمعاملة المعتمدة")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rle_roundtrip_and_nonzero_count_property() {
        let exact_max = [0x55u8; 255];
        let over_max = [0xAAu8; 300];
        let mut pattern = Vec::new();
        for i in 0u8..40 {
            let run_len = usize::from((i % 5) + 1);
            for _ in 0..run_len {
                pattern.push(i.wrapping_mul(17));
            }
        }

        let samples: [&[u8]; 8] = [
            &[],
            &[7],
            &[0, 0, 0, 0],
            &[1, 1, 1, 2, 2, 3],
            &[9, 8, 9, 8],
            &exact_max,
            &over_max,
            &pattern,
        ];

        for sample in samples {
            let encoded = rle_encode(sample);
            assert!(
                encoded.iter().all(|&(_, count)| count >= 1),
                "يجب أن يكون كل عدّاد في RLE أكبر من أو يساوي 1"
            );
            assert_eq!(
                rle_decode(&encoded),
                sample,
                "يجب أن تستعيد rle_decode المدخل الأصلي بدقة"
            );
        }

        assert_eq!(
            rle_encode(&[1, 1, 1, 2, 2, 3]),
            vec![(1, 3), (2, 2), (3, 1)]
        );
        assert_eq!(rle_encode(&over_max), vec![(0xAA, 255), (0xAA, 45)]);
    }

    #[test]
    fn normalize_spaces_is_idempotent_and_canonical() {
        let samples = [
            ("", ""),
            ("   \t\n  ", ""),
            ("rust", "rust"),
            ("  rust   lang ", "rust lang"),
            ("\thello\t\tworld\n", "hello world"),
            ("a  b   c\r\nd", "a b c d"),
            ("  ثوابت   البرهان  ", "ثوابت البرهان"),
        ];

        for (input, expected) in samples {
            let once = normalize_spaces(input);
            assert_eq!(once, expected);
            let twice = normalize_spaces(&once);
            assert_eq!(twice, once, "يجب أن تكون normalize_spaces متكافئة بالتكرار");
            assert!(!once.starts_with(char::is_whitespace));
            assert!(!once.ends_with(char::is_whitespace));
            assert!(!once.contains("  "));
        }
    }

    #[test]
    fn safe_midpoint_handles_boundaries_and_symmetry_without_overflow() {
        assert_eq!(safe_midpoint(10, 20), 15);
        assert_eq!(safe_midpoint(20, 10), 15);
        assert_eq!(safe_midpoint(0, 0), 0);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX), u32::MAX);
        assert_eq!(safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX - 2), u32::MAX - 1);
        assert_eq!(safe_midpoint(0, u32::MAX), u32::MAX / 2);
        assert_eq!(safe_midpoint(u32::MAX, 0), u32::MAX / 2);
    }

    #[test]
    fn clamp_u32_enforces_bounds_and_preserves_in_range_values() {
        let cases = [
            (0, 10, 20, 10),
            (9, 10, 20, 10),
            (10, 10, 20, 10),
            (15, 10, 20, 15),
            (20, 10, 20, 20),
            (21, 10, 20, 20),
            (u32::MAX, 10, 20, 20),
            (0, 0, 0, 0),
            (42, 0, 0, 0),
            (0, u32::MAX, u32::MAX, u32::MAX),
            (u32::MAX, u32::MAX, u32::MAX, u32::MAX),
            (0, 0, u32::MAX, 0),
            (u32::MAX, 0, u32::MAX, u32::MAX),
        ];

        for (val, lo, hi, expected) in cases {
            let res = clamp_u32(val, lo, hi);
            assert!(res >= lo && res <= hi);
            if val >= lo && val <= hi {
                assert_eq!(res, val);
            }
            assert_eq!(res, expected);
        }

        // الشرط المسبق lo <= hi يجب أن يطلق panic! عند مخالفته
        assert!(std::panic::catch_unwind(|| clamp_u32(15, 20, 10)).is_err());
    }

    #[test]
    fn binary_search_sorted_handles_empty_boundaries_duplicates_and_missing() {
        assert_eq!(binary_search_sorted(&[], 0), None);
        assert_eq!(binary_search_sorted(&[7], 7), Some(0));
        assert_eq!(binary_search_sorted(&[7], 6), None);
        assert_eq!(binary_search_sorted(&[7], 8), None);

        let xs = [2, 5, 9, 14, 21];
        assert_eq!(binary_search_sorted(&xs, 2), Some(0));
        assert_eq!(binary_search_sorted(&xs, 9), Some(2));
        assert_eq!(binary_search_sorted(&xs, 21), Some(4));
        assert_eq!(binary_search_sorted(&xs, 0), None);
        assert_eq!(binary_search_sorted(&xs, 7), None);
        assert_eq!(binary_search_sorted(&xs, 22), None);
        assert_eq!(binary_search_sorted(&xs, u32::MAX), None);

        let dups = [1, 4, 4, 4, 9, 9];
        let idx4 = binary_search_sorted(&dups, 4).expect("يجب إيجاد القيمة المكررة 4");
        assert_eq!(dups[idx4], 4);
        let idx9 = binary_search_sorted(&dups, 9).expect("يجب إيجاد القيمة المكررة 9");
        assert_eq!(dups[idx9], 9);
        assert_eq!(binary_search_sorted(&dups, 5), None);

        // الشرط المسبق (debug_assert!) يجب أن يرفض الشريحة غير المرتّبة في وضع التطوير
        #[cfg(debug_assertions)]
        assert!(std::panic::catch_unwind(|| binary_search_sorted(&[3, 1, 2], 1)).is_err());
    }

    #[test]
    fn bounded_index_enforces_upper_bound_and_reads_slot() {
        let table = [10u32, 20, 30, 40];
        let first = BoundedIndex::<4>::new(0).expect("الفهرس 0 صالح ضمن 4");
        let mid = BoundedIndex::<4>::new(2).expect("الفهرس 2 صالح ضمن 4");
        let last = BoundedIndex::<4>::new(3).expect("الفهرس 3 صالح ضمن 4");

        assert_eq!(read_slot(&table, first), 10);
        assert_eq!(read_slot(&table, mid), 30);
        assert_eq!(read_slot(&table, last), 40);
        assert_eq!(BoundedIndex::<4>::new(4), None);
        assert_eq!(BoundedIndex::<4>::new(usize::MAX), None);
        assert_eq!(BoundedIndex::<0>::new(0), None);
    }

    #[test]
    fn positive_balance_sub_rejects_zero_and_underflow() {
        assert_eq!(PositiveBalance::new(0), None);
        let balance = PositiveBalance::new(100).expect("الرصيد 100 موجب وصالح");

        let remaining = balance.sub(40).expect("الخصم 40 يبقي رصيدًا موجبًا");
        assert_eq!(remaining.get(), 60);
        assert_eq!(balance.sub(0).map(PositiveBalance::get), Some(100));
        assert_eq!(balance.sub(100), None);
        assert_eq!(balance.sub(101), None);
        assert_eq!(balance.sub(u64::MAX), None);
    }

    #[test]
    fn valid_range_enforces_ordering_and_computes_len_without_underflow() {
        assert_eq!(ValidRange::new(10, 5), None);
        assert_eq!(ValidRange::new(u32::MAX, 0), None);

        let empty = ValidRange::new(7, 7).expect("النطاق [7, 7] صالح وفارغ");
        assert_eq!(empty.start(), 7);
        assert_eq!(empty.end(), 7);
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());

        let range = ValidRange::new(10, 25).expect("النطاق [10, 25] صالح");
        assert_eq!(range.len(), 15);
        assert!(!range.is_empty());

        let full = ValidRange::new(0, u32::MAX).expect("النطاق الكامل صالح");
        assert_eq!(full.len(), u32::MAX);
    }

    #[test]
    fn ring_queue_enforces_backpressure_and_fifo_wrap_around() {
        let mut q: RingQueue<u32, 4> = RingQueue::new();
        assert_eq!(q.capacity(), 4);
        assert!(q.is_empty());
        assert!(!q.is_full());
        assert_eq!(q.try_pop(), None);

        for i in 0..4 {
            assert_eq!(q.try_push(i), Ok(()));
        }
        assert!(q.is_full());
        assert_eq!(q.len(), 4);
        assert_eq!(q.try_push(99), Err(99));

        for step in 0..100u32 {
            assert_eq!(q.try_pop(), Some(step));
            assert_eq!(q.len(), 3);
            assert_eq!(q.try_push(step + 4), Ok(()));
            assert_eq!(q.len(), 4);
        }

        for expected in 100..104u32 {
            assert_eq!(q.try_pop(), Some(expected));
        }
        assert!(q.is_empty());
        assert_eq!(q.try_pop(), None);
    }

    #[test]
    fn ring_queue_handles_zero_capacity_and_owned_values() {
        let mut zero = RingQueue::<u8, 0>::default();
        assert_eq!(zero.capacity(), 0);
        assert!(zero.is_empty());
        assert!(zero.is_full());
        assert_eq!(zero.try_push(7), Err(7));
        assert_eq!(zero.try_pop(), None);

        let mut owned: RingQueue<String, 2> = RingQueue::new();
        assert_eq!(owned.try_push(String::from("alpha")), Ok(()));
        assert_eq!(owned.try_push(String::from("beta")), Ok(()));
        assert_eq!(
            owned.try_push(String::from("gamma")),
            Err(String::from("gamma"))
        );
        assert_eq!(owned.try_pop().as_deref(), Some("alpha"));
        assert_eq!(owned.try_push(String::from("gamma")), Ok(()));
        assert_eq!(owned.try_pop().as_deref(), Some("beta"));
        assert_eq!(owned.try_pop().as_deref(), Some("gamma"));
        assert_eq!(owned.try_pop(), None);
    }

    #[test]
    fn parse_frame_header_validates_bounds_magic_version_and_max_payload() {
        assert_eq!(parse_frame_header(&[]), Err(FrameError::Truncated));
        assert_eq!(parse_frame_header(&[0u8; 9]), Err(FrameError::Truncated));

        let bad_magic = [b'X', b'L', 1, 2, 0, 0, 0, 7, 0, 4];
        assert_eq!(
            parse_frame_header(&bad_magic),
            Err(FrameError::InvalidMagic)
        );

        let bad_ver = [b'R', b'L', 2, 2, 0, 0, 0, 7, 0, 4];
        assert_eq!(
            parse_frame_header(&bad_ver),
            Err(FrameError::UnsupportedVersion(2))
        );

        let too_large = [b'R', b'L', 1, 1, 0, 0, 0, 1, 0x04, 0x01]; // 1025 > 1024
        assert_eq!(
            parse_frame_header(&too_large),
            Err(FrameError::PayloadTooLarge(1025))
        );

        let valid = [b'R', b'L', 1, 2, 0x00, 0x00, 0x01, 0x02, 0x04, 0x00]; // seq=258, len=1024
        assert_eq!(
            parse_frame_header(&valid),
            Ok(FrameHeader {
                version: 1,
                kind: 2,
                seq: 258,
                payload_len: 1024,
            })
        );
    }

    #[test]
    fn sealed_tx_transitions_and_send_sync_zero_size() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SealedTx<Draft>>();
        assert_send_sync::<SealedTx<Signed>>();
        assert_send_sync::<SealedTx<Committed>>();

        assert_eq!(
            core::mem::size_of::<SealedTx<Draft>>(),
            core::mem::size_of::<(u64, u64)>()
        );
        assert_eq!(
            core::mem::size_of::<SealedTx<Committed>>(),
            core::mem::size_of::<(u64, u64)>()
        );

        let draft = SealedTx::new_draft(7, 500);
        let draft = draft
            .sign(false)
            .expect_err("التوقيع غير الصالح يجب أن يُبقي المعاملة في حالة Draft");
        assert_eq!(draft.id(), 7);
        assert_eq!(draft.amount(), 500);

        let signed = draft
            .sign(true)
            .expect("التوقيع الصالح يجب أن ينقل المعاملة إلى Signed");
        let committed = signed.commit();
        assert_eq!(committed.id(), 7);
        assert_eq!(committed.amount(), 500);
        assert_eq!(committed.receipt(), (7, 500));
    }
}
