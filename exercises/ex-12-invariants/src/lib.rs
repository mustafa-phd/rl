//! # مختبر المستوى 12: التحقق الصوري، الثوابت المحروسة، ومشروع التخرج (`Invariants & Capstone`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` وبصفر تبعيات خارجية تُجسّد مبادئ الدروس 12.1–12.5:
//! 1. **التمرين 1 (درس 12.1 — الاختبار الخصائصي):** `rle_encode`/`rle_decode` (خاصية `Roundtrip`) و `normalize_spaces` (خاصية `Idempotence`).
//! 2. **التمرين 2 (درس 12.2 — الحساب المحدود الخالي من الفيضان):** `safe_midpoint` لحساب المنتصف بين عددين `u32` دون فيضان، و `clamp_u32` لتقييد قيمة ضمن `[lo, hi]`.
//! 3. **التمرين 3 (درس 12.3 — العقود وثوابت الحلقات):** `binary_search_sorted_with_trace` و `binary_search_sorted` مع فحوص `debug_assert!` للشرط المسبق وثابت الحلقة والشرط اللاحق وتتبّع خطوات التناقص الصارم.
//! 4. **التمرين 4 (درس 12.4):** `BoundedIndex<N>` و `read_slot` لحراسة ثابت الفهرس `idx < N` بالنوع.
//! 5. **التمرين 5 (درس 12.4):** `PositiveBalance::sub` لرفض الصفر والفيضان السالب (`underflow`).
//! 6. **التمرين 6 (درس 12.4):** `ValidRange` لفرض الثابت `start <= end` وحساب `len` دون فيضان سالب.
//! 7. **التمرين 7 (مشروع التخرج — درس 12.5):** الطابور الحلقي `RingQueue<T, N>` بضغط عكسي صريح وترتيب FIFO عبر دورات الالتفاف.
//! 8. **التمرين 8 (مشروع التخرج — درس 12.5):** محلّل ترويسة إطار ثنائي Big-Endian (`parse_frame_header`) بلا `panic!`.
//! 9. **التمرين 9 (درس 12.4 — آلة الحالة المختومة):** آلة الحالة `SealedTx<S>` باستخدام `mod sealed` و `PhantomData<fn() -> S>` لمنع الانتقالات غير الصالحة وتزوير الحالات وقت الترجمة.
//! 10. **تدريبات تشخيص المترجم (`drills/`):** 4 ملفات مستقلة تفشل ترجمتها عمدًا على فخاخ حراسة الثوابت وقت الترجمة.
//! 11. **تحدي الإنجاز المعماري (`milestone`):** دفتر ثوابت مختوم + طابور إغلاق منظّم + حزمة خصائص حتمية في `src/milestone.rs`.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-12-invariants
//! ```

#![forbid(unsafe_code)]

use core::marker::PhantomData;

pub mod milestone;

// ============================================================================
// التمرين 1 (درس 12.1): خصائص `Roundtrip` و `Idempotence` (`rle_encode`/`rle_decode` و `normalize_spaces`)
// ============================================================================

/// رمّز شريحة البايتات `input` بترميز طول التكرار (`Run-Length Encoding`) إلى أزواج `(byte, count)`.
///
/// - يجب أن يحقق كل زوج ناتج الثابت `1 <= count <= u8::MAX`.
/// - ادمج البايتات المتتالية المتماثلة في زوج واحد حتى `u8::MAX` (255)، ثم افتح زوجًا جديدًا عند التجاوز
///   (لا يجوز وجود زوجين متجاورين بنفس البايت إلا إذا بلغ عدّاد الأول `u8::MAX`).
/// - للشريحة الفارغة `&[]` أعد متجهًا فارغًا.
pub fn rle_encode(_input: &[u8]) -> Vec<(u8, u8)> {
    todo!("نفّذ ترميز RLE وفق ثوابت العدّاد والدمج المحدّدة في المواصفة")
}

/// فك ترميز أزواج `(byte, count)` لاستعادة البايتات الأصلية.
///
/// - يجب أن تتحقق خاصية الرحلة الكاملة (`Roundtrip`): `rle_decode(&rle_encode(x)) == x` لأي شريحة `x`.
/// - أي زوج بعدّاد صفري `(byte, 0)` لا يُنتج أي بايتات ولا يسبّب `panic!`.
pub fn rle_decode(_encoded: &[(u8, u8)]) -> Vec<u8> {
    todo!("نفّذ فك ترميز RLE لاستعادة الشريحة الأصلية بدقة")
}

/// طبّع المسافات البيضاء في النص `s` إلى مسافة ASCII مفردة (`' '`) بين الكلمات مع إزالة المسافات الطرفية.
///
/// - يتعامل مع جميع محارف المسافات البيضاء في Unicode (بما فيها `\t` و `\n` و `\r`).
/// - يجب أن تتحقق خاصية عدم التغيّر بالتكرار (`Idempotence`):
///   `normalize_spaces(&normalize_spaces(s)) == normalize_spaces(s)`.
pub fn normalize_spaces(_s: &str) -> String {
    todo!("نفّذ تطبيع المسافات البيضاء وفق خاصية Idempotence")
}

// ============================================================================
// التمرين 2 (درس 12.2): الحساب المحدود الخالي من الفيضان (`safe_midpoint` و `clamp_u32`)
// ============================================================================

/// احسب نقطة المنتصف الصحيحة السفلية `floor((a + b) / 2)` بين `a` و `b` من نوع `u32` دون أي فيضان.
///
/// - يجب أن تتطابق النتيجة مع القسمة الصحيحة على الأعداد الرياضية غير المحدودة لكل `(a, b)` في `0..=u32::MAX`.
/// - يجب أن تكون الدالة تبديلية (`safe_midpoint(a, b) == safe_midpoint(b, a)`) وخالية من أي `panic!`.
pub fn safe_midpoint(_a: u32, _b: u32) -> u32 {
    todo!("احسب نقطة المنتصف الدقيقة بين a و b دون فيضان على كامل مجال u32")
}

/// قيّد القيمة `val` ضمن النطاق المغلق `[lo, hi]` مع فرض الشرط المسبق `lo <= hi`.
///
/// - عند انتهاك الشرط المسبق (`lo > hi`) يجب أن تطلق الدالة `panic!` (المكافئ التشغيلي لـ `#[kani::requires(lo <= hi)]`).
/// - تضمن النتيجة `res` ثلاث خصائص: `res >= lo`، و `res <= hi`، وإذا كان `lo <= val && val <= hi` فإن `res == val`.
/// - يجب أن تعمل على الحدود القصوى (`0` و `u32::MAX`) دون أي فيضان.
pub fn clamp_u32(_val: u32, _lo: u32, _hi: u32) -> u32 {
    todo!("افرض الشرط المسبق lo <= hi ثم قيّد val ضمن [lo, hi]")
}

// ============================================================================
// التمرين 3 (درس 12.3): العقود وثابت الحلقة (`binary_search_sorted_with_trace` و `binary_search_sorted`)
// ============================================================================

/// ابحث ثنائيًا عن `target` داخل شريحة مرتّبة تصاعديًا `slice` مع تتبّع خطوات ثابت الحلقة وفحوص `debug_assert!` للعقود.
///
/// العقود المطلوبة (محاكاة `requires` / `invariant` / `ensures` في Rust القياسي):
/// - **الشرط المسبق (`requires`):** افرض في وضع التطوير (`debug_assert!`) أن الشريحة غير متناقصة.
/// - **ثابت الحلقة (`invariant` والتوقف `decreases`):** ابدأ بالنطاق نصف المفتوح `[lo, hi) = [0, slice.len())`؛
///   في كل دورة احسب `mid` ضمن `[lo, hi)` دون فيضان، واستدعِ `on_step(lo, mid, hi)`،
///   ثم قلّص النطاق بصرامة (`hi - lo` يتناقص في كل دورة) مع حفظ `lo <= mid < hi <= slice.len()`.
/// - **الشرط اللاحق (`ensures`):** عند إرجاع `Some(idx)` تحقّق عبر `debug_assert!` أن `slice[idx] == *target`،
///   وعند غياب `target` أعد `None`.
pub fn binary_search_sorted_with_trace<T: Ord, F: FnMut(usize, usize, usize)>(
    _slice: &[T],
    _target: &T,
    _on_step: F,
) -> Option<usize> {
    todo!("نفّذ البحث الثنائي مع فحوص العقود debug_assert! واستدعاء on_step(lo, mid, hi) في كل دورة")
}

/// ابحث ثنائيًا عن `target` داخل شريحة `u32` مرتّبة تصاعديًا عبر التفويض إلى [`binary_search_sorted_with_trace`].
pub fn binary_search_sorted(slice: &[u32], target: u32) -> Option<usize> {
    binary_search_sorted_with_trace(slice, &target, |_, _, _| {})
}

// ============================================================================
// التمرين 4 (درس 12.4): فهرس محروس بالنوع (`BoundedIndex<N>`) + قراءة آمنة
// ============================================================================

/// فهرس محروس بالنوع يضمن رياضيًا أن القيمة الداخلية تحقق دائمًا `idx < N`.
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_12_invariants::BoundedIndex;
///
/// fn forge() -> BoundedIndex<8> {
///     BoundedIndex { 0: 99 }
/// }
/// ```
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
/// - يضمن النوع `BoundedIndex<N>` عند الإنشاء أن `idx.get() < N` دائمًا.
pub fn read_slot<T: Copy, const N: usize>(_table: &[T; N], _idx: BoundedIndex<N>) -> T {
    todo!("اقرأ العنصر المقابل للفهرس المحروس idx من المصفوفة table")
}

// ============================================================================
// التمرين 5 (درس 12.4): رصيد موجب دائمًا (`PositiveBalance`)
// ============================================================================

/// رصيد مالي محروس بالنوع يضمن أن قيمته الداخلية أكبر من الصفر دائمًا (`value > 0`).
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_12_invariants::PositiveBalance;
///
/// fn forge() -> PositiveBalance {
///     PositiveBalance { 0: 0 }
/// }
/// ```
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
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, _amount: u64) -> Option<Self> {
        todo!("نفّذ الخصم الآمن مع رفض الصفر والفيضان السالب")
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
        todo!("احسب طول النطاق المحروس دون فيضان سالب")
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
    /// - وإلا خزّن العنصر في موقع الذيل، والتفّ بالمؤشر ضمن `[0, N)` دون خطر القسمة على صفر،
    ///   وزِد `len` بمقدار `1` ثم أعد `Ok(())`.
    pub fn try_push(&mut self, _item: T) -> Result<(), T> {
        let _ = (&self.buf, self.head, self.tail);
        todo!("نفّذ try_push وفق ثوابت السعة والالتفاف والضغط العكسي")
    }

    /// أخرج أقدم عنصر من مقدمة الطابور بترتيب FIFO.
    ///
    /// - إذا كان الطابور فارغًا (`self.len == 0`)، أعد `None`.
    /// - وإلا أخرج العنصر من موقع المقدمة مع ترك الخانة فارغة، والتفّ بالمؤشر ضمن `[0, N)`
    ///   دون خطر القسمة على صفر، وأنقص `len` بمقدار `1`.
    pub fn try_pop(&mut self) -> Option<T> {
        todo!("نفّذ try_pop بترتيب FIFO وفق ثوابت الالتفاف")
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
#[non_exhaustive]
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
/// ```compile_fail,E0423
/// use ex_12_invariants::Committed;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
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
/// ```compile_fail,E0277
/// use ex_12_invariants::TxState;
///
/// struct Forged;
/// impl TxState for Forged {} // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail,E0599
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

/// سمة التحقق من توقيع معاملة [`SealedTx`] المرتبطة مباشرةً بـ `(id, amount)` وشريحة التوقيع.
///
/// تمنع العمى المنطقي (`bool` خام) وتفرض التحقق الفعلي من التوقيع قبل إصدار `SealedTx<Signed>`،
/// كما أنها مختومة عبر `mod sealed` لمنع الحزم الخارجية من تزوير مدقّق توقيع متساهل:
///
/// ```compile_fail,E0277
/// use ex_12_invariants::TxSignatureVerifier;
///
/// struct ForgedVerifier;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر mod sealed الخاص لمنع تزوير مدقّق التوقيع
/// impl TxSignatureVerifier for ForgedVerifier {
///     fn verify_tx_signature(&self, _id: u64, _amount: u64, _signature: &[u8]) -> bool {
///         true
///     }
/// }
/// ```
pub trait TxSignatureVerifier: sealed::Sealed {
    /// يتحقق من صحة `signature` للمعاملة ذات المعرّف `id` والقيمة `amount`.
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool;
}

/// مدقّق توقيع حتمي بصفر تبعيات خارجية يربط التوقيع بـ `(id, amount)` ومفتاح سري ثابت الطول،
/// مع حجب المفتاح في `Debug` (`KeyedTxVerifier([REDACTED])`) وحذف `Clone`/`Copy`/`PartialEq`/`Eq`
/// المشتقة لتجنّب نسخ المفتاح أو مقارنته بوقت غير ثابت، ومسح المفتاح عند الإسقاط عبر `Drop`.
///
/// ```
/// use ex_12_invariants::KeyedTxVerifier;
///
/// let key: u64 = 0x1234_5678_9876_5432;
/// let verifier = KeyedTxVerifier::new(key);
/// assert!(core::mem::needs_drop::<KeyedTxVerifier>());
/// let compact = format!("{verifier:?}");
/// let pretty = format!("{verifier:#?}");
/// assert_eq!(compact, "KeyedTxVerifier([REDACTED])");
/// assert_eq!(pretty, "KeyedTxVerifier([REDACTED])");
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
/// use ex_12_invariants::KeyedTxVerifier;
///
/// let a = KeyedTxVerifier::new(1);
/// let b = KeyedTxVerifier::new(1);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
pub struct KeyedTxVerifier {
    key: u64,
}

impl sealed::Sealed for KeyedTxVerifier {}

impl Drop for KeyedTxVerifier {
    fn drop(&mut self) {
        self.key = 0;
        core::hint::black_box(&self.key);
    }
}

impl core::fmt::Debug for KeyedTxVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedTxVerifier([REDACTED])")
    }
}

impl KeyedTxVerifier {
    /// يُنشئ مدقّق توقيع مرتبطًا بمفتاح سري.
    pub const fn new(key: u64) -> Self {
        Self { key }
    }

    /// يحسب وسم التوقيع الحتمي المربوط بـ `(id, amount)` والمفتاح السري.
    pub const fn compute_tag(&self, id: u64, amount: u64) -> [u8; 8] {
        let mixed = self.key.wrapping_add(id.rotate_left(17))
            ^ amount.rotate_right(13)
            ^ id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        mixed.to_be_bytes()
    }
}

impl TxSignatureVerifier for KeyedTxVerifier {
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool {
        if signature.len() != 8 {
            return false;
        }
        let expected = self.compute_tag(id, amount);
        // مقارنة تجميعية للتمرين الخالي من التبعيات؛ في الإنتاج استخدم `subtle::ConstantTimeEq` مع توقيع/HMAC حقيقي.
        let mut diff = 0u8;
        for (e, s) in expected.iter().zip(signature.iter()) {
            diff |= e ^ s;
        }
        core::hint::black_box(diff) == 0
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

    /// وقّع المسودة بالانتقال الخطّي (`Move`) المرتبط بمدقّق التوقيع [`TxSignatureVerifier`]:
    /// - عند اجتياز `verifier.verify_tx_signature(self.id, self.amount, signature)`:
    ///   أعد `Ok(SealedTx<Signed>)` بنفس `id` و `amount`.
    /// - عند فشل التحقق: أعد `Err(self)` لإبقاء المعاملة في حالة `Draft` دون تعديل.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn sign(
        self,
        signature: &[u8],
        verifier: &impl TxSignatureVerifier,
    ) -> Result<SealedTx<Signed>, Self> {
        todo!(
            "تحقّق من التوقيع عبر verifier.verify_tx_signature ثم انقل المعاملة إلى Signed أو أعد Err(self)"
        )
    }
}

impl SealedTx<Signed> {
    /// اعتمد المعاملة الموقّعة بالانتقال الخطّي (`Move`) إلى [`Committed`].
    pub fn commit(self) -> SealedTx<Committed> {
        todo!("نفّذ الانتقال الخطّي من Signed إلى Committed")
    }
}

impl SealedTx<Committed> {
    /// أعد إيصال المعاملة المعتمدة فقط كزوج `(id, amount)`.
    pub fn receipt(&self) -> (u64, u64) {
        todo!("أعد إيصال المعاملة المعتمدة")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn rle_roundtrip_and_nonzero_count_property() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
            .expect("lib.rs must parse cleanly");
        ast.assert_non_exhaustive("src/lib.rs", &["FrameError"])
            .expect("حارس #[non_exhaustive] على FrameError");
        ast.assert_newtype_private("src/lib.rs", "BoundedIndex")
            .expect("حارس خصوصية الحقل الداخلي في BoundedIndex");
        ast.assert_newtype_private("src/lib.rs", "PositiveBalance")
            .expect("حارس خصوصية الحقل الداخلي في PositiveBalance");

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
            assert!(
                encoded
                    .windows(2)
                    .all(|w| w[0].0 != w[1].0 || w[0].1 == u8::MAX),
                "يجب دمج البايتات المتتالية المتماثلة حتى u8::MAX دون تجزئة غير مبرّرة"
            );
            assert_eq!(
                rle_decode(&encoded),
                sample,
                "يجب أن تستعيد rle_decode المدخل الأصلي بدقة"
            );
        }

        assert_eq!(rle_decode(&[(0x42, 0)]), Vec::<u8>::new());
        assert_eq!(
            rle_encode(&[1, 1, 1, 2, 2, 3]),
            vec![(1, 3), (2, 2), (3, 1)]
        );
        assert_eq!(rle_encode(&over_max), vec![(0xAA, 255), (0xAA, 45)]);

        let mut seed = 0x51EE_1201u64;
        for _ in 0..64 {
            let len = (xorshift64(&mut seed) % 96) as usize;
            let mut input = Vec::with_capacity(len);
            for _ in 0..len {
                input.push((xorshift64(&mut seed) % 5) as u8);
            }
            let encoded = rle_encode(&input);
            assert!(encoded.iter().all(|&(_, count)| count >= 1));
            assert!(
                encoded
                    .windows(2)
                    .all(|w| w[0].0 != w[1].0 || w[0].1 == u8::MAX)
            );
            assert_eq!(rle_decode(&encoded), input);
        }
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
        assert_eq!(safe_midpoint(1, 2), 1);
        assert_eq!(safe_midpoint(0, 0), 0);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX), u32::MAX);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX - 1), u32::MAX - 1);
        assert_eq!(safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX - 2), u32::MAX - 1);
        assert_eq!(safe_midpoint(0, u32::MAX), u32::MAX / 2);
        assert_eq!(safe_midpoint(u32::MAX, 0), u32::MAX / 2);

        let mut seed = 0xA11C_1202u64;
        for _ in 0..256 {
            let a = xorshift64(&mut seed) as u32;
            let b = (xorshift64(&mut seed) >> 32) as u32;
            let oracle = ((u64::from(a) + u64::from(b)) / 2) as u32;
            let ab = safe_midpoint(a, b);
            let ba = safe_midpoint(b, a);
            assert_eq!(ab, oracle);
            assert_eq!(ab, ba);
        }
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
            assert_eq!(clamp_u32(res, lo, hi), res);
        }

        let mut seed = 0xB0B_1202u64;
        for _ in 0..128 {
            let a = xorshift64(&mut seed) as u32;
            let b = xorshift64(&mut seed) as u32;
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            let v1 = xorshift64(&mut seed) as u32;
            let v2 = xorshift64(&mut seed) as u32;
            let c1 = clamp_u32(v1, lo, hi);
            let c2 = clamp_u32(v2, lo, hi);
            assert!(c1 >= lo && c1 <= hi);
            assert_eq!(clamp_u32(c1, lo, hi), c1);
            if v1 <= v2 {
                assert!(c1 <= c2);
            }
        }

        // الشرط المسبق lo <= hi يجب أن يطلق panic! عند مخالفته
        assert!(std::panic::catch_unwind(|| clamp_u32(15, 20, 10)).is_err());
    }

    #[test]
    fn binary_search_sorted_handles_empty_boundaries_duplicates_and_missing() {
        fn assert_traced_search<T: Ord + core::fmt::Debug>(
            slice: &[T],
            target: &T,
        ) -> Option<usize> {
            let mut steps: Vec<(usize, usize, usize)> = Vec::new();
            let result = binary_search_sorted_with_trace(slice, target, |lo, mid, hi| {
                steps.push((lo, mid, hi));
            });

            if slice.is_empty() {
                assert!(
                    steps.is_empty(),
                    "الشريحة الفارغة لا يجب أن تُنفّذ أي دورة بحث"
                );
                assert_eq!(result, None);
                return result;
            }

            assert!(
                !steps.is_empty(),
                "يجب استدعاء on_step(lo, mid, hi) في كل دورة بحث ثنائي (لا يجوز التحايل عبر slice.binary_search)"
            );
            let max_steps = (slice.len().ilog2() as usize) + 1;
            assert!(
                steps.len() <= max_steps,
                "عدد دورات البحث الثنائي ({}) يجب ألا يتجاوز floor(log2({})) + 1 = {}",
                steps.len(),
                slice.len(),
                max_steps
            );

            let (first_lo, _, first_hi) = steps[0];
            assert_eq!(first_lo, 0, "يجب أن يبدأ نطاق البحث من lo == 0");
            assert_eq!(
                first_hi,
                slice.len(),
                "يجب أن يبدأ نطاق البحث عند hi == slice.len()"
            );

            for &(lo, mid, hi) in &steps {
                assert!(
                    lo <= mid && mid < hi && hi <= slice.len(),
                    "انتهاك ثابت الحلقة: lo={lo}, mid={mid}, hi={hi}, len={}",
                    slice.len()
                );
            }

            for pair in steps.windows(2) {
                let (prev_lo, _, prev_hi) = pair[0];
                let (lo, _, hi) = pair[1];
                assert!(
                    lo >= prev_lo && hi <= prev_hi,
                    "يجب أن يبقى النطاق متداخلًا: [{lo}, {hi}) ليس ضمن [{prev_lo}, {prev_hi})"
                );
                assert!(
                    (hi - lo) < (prev_hi - prev_lo),
                    "يجب أن يتناقص طول النطاق hi - lo بصرامة: {} لم يصغر عن {}",
                    hi - lo,
                    prev_hi - prev_lo
                );
            }

            let &(last_lo, last_mid, last_hi) = steps.last().expect("توجد خطوة واحدة على الأقل");
            match result {
                Some(idx) => {
                    assert_eq!(slice[idx], *target, "الشرط اللاحق: slice[idx] == target");
                    assert_eq!(
                        last_mid, idx,
                        "يجب أن تنتهي آخر دورة تتبّع عند الفهرس المُعاد"
                    );
                }
                None => {
                    assert!(
                        last_hi - last_lo <= 2,
                        "عند غياب العنصر يجب أن ينكمش النطاق حتى الانتهاء الفعلي للحلقة"
                    );
                }
            }

            result
        }

        assert_eq!(assert_traced_search::<u32>(&[], &0), None);
        assert_eq!(binary_search_sorted(&[], 0), None);
        assert_eq!(assert_traced_search(&[7u32], &7), Some(0));
        assert_eq!(assert_traced_search(&[7u32], &6), None);
        assert_eq!(assert_traced_search(&[7u32], &8), None);

        let xs = [2u32, 5, 9, 14, 21];
        assert_eq!(assert_traced_search(&xs, &2), Some(0));
        assert_eq!(assert_traced_search(&xs, &9), Some(2));
        assert_eq!(assert_traced_search(&xs, &21), Some(4));
        assert_eq!(assert_traced_search(&xs, &0), None);
        assert_eq!(assert_traced_search(&xs, &7), None);
        assert_eq!(assert_traced_search(&xs, &22), None);
        assert_eq!(assert_traced_search(&xs, &u32::MAX), None);
        assert_eq!(binary_search_sorted(&xs, 9), Some(2));
        assert_eq!(binary_search_sorted(&xs, 7), None);

        let large: Vec<u32> = (0..65u32).map(|i| i * 3 + 1).collect();
        for (idx, &val) in large.iter().enumerate() {
            assert_eq!(assert_traced_search(&large, &val), Some(idx));
            assert_eq!(assert_traced_search(&large, &(val - 1)), None);
        }
        assert_eq!(
            assert_traced_search(&large, &(large[large.len() - 1] + 1)),
            None
        );

        let dups = [1u32, 4, 4, 4, 9, 9];
        let idx4 = assert_traced_search(&dups, &4).expect("يجب إيجاد القيمة المكررة 4");
        assert_eq!(dups[idx4], 4);
        let idx9 = assert_traced_search(&dups, &9).expect("يجب إيجاد القيمة المكررة 9");
        assert_eq!(dups[idx9], 9);
        assert_eq!(assert_traced_search(&dups, &5), None);

        // تحقّق من التعميم على T: Ord عبر شريحة نصوص مرتّبة
        let words = ["alpha", "beta", "gamma", "omega"];
        assert_eq!(assert_traced_search(&words, &"gamma"), Some(2));
        assert_eq!(assert_traced_search(&words, &"delta"), None);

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

        // نموذج مرجعي ذو حالة (Stateful VecDeque Oracle) عبر 500 عملية التفاف متتابعة
        let mut sut: RingQueue<u16, 5> = RingQueue::new();
        let mut model: VecDeque<u16> = VecDeque::with_capacity(5);
        let mut seed = 0xD00D_1207u64;
        for step in 0..500u16 {
            if xorshift64(&mut seed).is_multiple_of(2) {
                let sut_res = sut.try_push(step);
                let model_res = if model.len() < 5 {
                    model.push_back(step);
                    Ok(())
                } else {
                    Err(step)
                };
                assert_eq!(sut_res, model_res);
            } else {
                assert_eq!(sut.try_pop(), model.pop_front());
            }
            assert_eq!(sut.len(), model.len());
            assert_eq!(sut.is_empty(), model.is_empty());
            assert_eq!(sut.is_full(), model.len() == 5);
        }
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

        // شريحة أطول من الترويسة (ترويسة + بايتات حمولة) وطول حمولة صفري وأولوية الأخطاء
        let with_trailing = [b'R', b'L', 1, 9, 0, 0, 0, 1, 0, 0, 0xDE, 0xAD];
        assert_eq!(
            parse_frame_header(&with_trailing),
            Ok(FrameHeader {
                version: 1,
                kind: 9,
                seq: 1,
                payload_len: 0,
            })
        );
        assert_eq!(
            parse_frame_header(&[b'X', b'X', 9, 0, 0]),
            Err(FrameError::Truncated)
        );
        assert_eq!(
            parse_frame_header(&[b'X', b'X', 9, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
            Err(FrameError::InvalidMagic)
        );
        assert_eq!(
            parse_frame_header(&[b'R', b'L', 9, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
            Err(FrameError::UnsupportedVersion(9))
        );
    }

    #[test]
    fn sealed_tx_transitions_and_send_sync_zero_size() {
        use rl_test_utils::assert_send_sync;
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

        let verifier_key: u64 = 0x5EED_CAFE_1204_2026;
        let verifier = KeyedTxVerifier::new(verifier_key);
        let compact_debug = format!("{verifier:?}");
        let pretty_debug = format!("{verifier:#?}");
        assert_eq!(compact_debug, "KeyedTxVerifier([REDACTED])");
        assert_eq!(pretty_debug, "KeyedTxVerifier([REDACTED])");
        for output in [&compact_debug, &pretty_debug] {
            assert!(!output.contains(&verifier_key.to_string()));
            assert!(!output.contains(&format!("{verifier_key:x}")));
            assert!(!output.contains(&format!("{verifier_key:X}")));
        }
        let draft = SealedTx::new_draft(7, 500);

        let draft = draft
            .sign(&[], &verifier)
            .expect_err("التوقيع الفارغ يجب أن يُبقي المعاملة في حالة Draft");
        let wrong_amount_sig = verifier.compute_tag(7, 501);
        let draft = draft
            .sign(&wrong_amount_sig, &verifier)
            .expect_err("التوقيع المربوط بمبلغ مختلف يجب أن يُرفض ويُبقي المعاملة في Draft");
        assert_eq!(draft.id(), 7);
        assert_eq!(draft.amount(), 500);

        let valid_sig = verifier.compute_tag(7, 500);
        let signed = draft
            .sign(&valid_sig, &verifier)
            .expect("التوقيع الصالح المربوط بـ (id, amount) يجب أن ينقل المعاملة إلى Signed");
        let committed = signed.commit();
        assert_eq!(committed.id(), 7);
        assert_eq!(committed.amount(), 500);
        assert_eq!(committed.receipt(), (7, 500));
    }

    const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{burst_budget, compute_budget, policy};

fn main() {
    assert_eq!(policy::NonZeroRate::new(0), None);
    assert_eq!(compute_budget(0, 4), None);
    assert_eq!(compute_budget(5, 4), Some(20));
    assert_eq!(compute_budget(u32::MAX, 2), Some(u32::MAX));

    let valid = policy::NonZeroRate::new(7).expect("non-zero rate");
    assert_eq!(burst_budget(valid, 3), 21);
}
"#;

    const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{deploy, run_release_pipeline};

fn main() {
    assert_eq!(
        run_release_pipeline("api-gateway", 14, true),
        Ok(("api-gateway", 14))
    );
    assert!(run_release_pipeline("api-gateway", 14, false).is_err());

    let staged = deploy::ReleasePipeline::stage("auth-svc", 3);
    assert!(staged.approve(false).is_err());
    let released = deploy::ReleasePipeline::stage("auth-svc", 3)
        .approve(true)
        .expect("approved")
        .promote();
    assert_eq!(released.summary(), ("auth-svc", 3));
}
"#;

    const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{frame, update_lane_2};

fn main() {
    let mut lanes = [100u16, 200, 300, 400];
    let prev = update_lane_2(&mut lanes, 999);
    assert_eq!(prev, 300);
    assert_eq!(lanes, [100, 200, 999, 400]);

    assert_eq!(frame::FrameCursor::<4>::at(4), None);
    assert_eq!(frame::FrameCursor::<4>::at(usize::MAX), None);

    let c0 = frame::FrameCursor::<4>::at(0).expect("offset 0 valid");
    assert_eq!(frame::write_lane(&mut lanes, c0, 77), 100);
    assert_eq!(lanes[0], 77);
}
"#;

    const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{audit, record_two_entries};

fn main() {
    assert_eq!(core::mem::size_of::<audit::WritePermit>(), 0);
    assert_eq!(record_two_entries(1, 2), vec![1, 2]);
    assert_eq!(record_two_entries(42, 99), vec![42, 99]);

    let log = audit::AuditLog::new();
    assert!(log.issue_permit(false).is_none());
}
"#;

    fn drill_contract(file_name: &str) -> ex_guard_kit::DrillContract {
        match file_name {
            "01_private_witness_constructor.rs" => {
                ex_guard_kit::DrillContract::new("01_private_witness_constructor.rs")
                    .require_all_fields_private("NonZeroRate", &["0"])
                    .require_encapsulated_in_mod("NonZeroRate")
                    .require_unique_fn("burst_budget")
                    .custom(|parsed, _raw| {
                        let Some(new_body) = parsed.method_body("NonZeroRate", "new") else {
                            return Err(
                                "انتهاك بوابة الإنشاء: يجب الإبقاء على `NonZeroRate::new` في التدريب 01."
                                    .to_string(),
                            );
                        };
                        if !new_body.sig_contains_ident("Option") {
                            return Err(
                                "انتهاك توقيع الباني: يجب أن يعيد `NonZeroRate::new` القيمة `Option<Self>`."
                                    .to_string(),
                            );
                        }
                        let budget_body = parsed.unique_fn_body(
                            "01_private_witness_constructor.rs",
                            "compute_budget",
                        )?;
                        if !budget_body.contains_method_or_path_call("new")
                            || !budget_body.contains_method_or_path_call("burst_budget")
                        {
                            return Err(
                                "انتهاك بوابة الشاهد الخاص في `compute_budget`: يجب استخدام `NonZeroRate::new(...)` واستدعاء `burst_budget`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "02_sealed_typestate_transition.rs" => {
                ex_guard_kit::DrillContract::new("02_sealed_typestate_transition.rs")
                    .sealed_typestate(
                        &["Staged", "Approved", "Released"],
                        Some(("DeployStage", "sealed::Sealed")),
                        "ReleasePipeline",
                        &["service", "version", "_stage"],
                        true,
                    )
                    .require_inner_attr("#![forbid(unsafe_code)]")
                    .require_fn_calls("run_release_pipeline", &["stage", "approve", "promote"])
                    .custom(|parsed, _raw| {
                        let pipe_body = parsed.unique_fn_body(
                            "02_sealed_typestate_transition.rs",
                            "run_release_pipeline",
                        )?;
                        if !pipe_body.contains_method_or_path_call("summary") {
                            return Err(
                                "انتهاك الانتقال الخطّي في `run_release_pipeline`: يجب تنفيذ التسلسل `stage -> approve -> promote` واستدعاء `summary()`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "03_const_generic_bounds_token.rs" => {
                ex_guard_kit::DrillContract::new("03_const_generic_bounds_token.rs")
                    .require_all_fields_private("FrameCursor", &["offset"])
                    .require_encapsulated_in_mod("FrameCursor")
                    .require_inner_attr("#![forbid(unsafe_code)]")
                    .require_fn_calls("update_lane_2", &["write_lane", "at"])
                    .custom(|parsed, _raw| {
                        let write_body = parsed
                            .unique_fn_body("03_const_generic_bounds_token.rs", "write_lane")?;
                        if !write_body.sig_contains_ident("FrameCursor")
                            || !write_body.sig_contains_ident("WIDTH")
                        {
                            return Err(
                                "انتهاك توقيع `write_lane`: يجب الإبقاء على المعامل العام الثابت `WIDTH` والنوع `FrameCursor<WIDTH>`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "04_zero_sized_proof_token_linear.rs" => {
                ex_guard_kit::DrillContract::new("04_zero_sized_proof_token_linear.rs")
                    .require_encapsulated_in_mod("WritePermit")
                    .forbid_trait_on_type("WritePermit", "Copy")
                    .forbid_trait_on_type("WritePermit", "Clone")
                    .custom(|parsed, _raw| {
                        if !parsed.has_pub_sealed_unit_struct("WritePermit") {
                            return Err(
                                "انتهاك رمز القدرة المختوم: يجب الإبقاء على `pub struct WritePermit(());` في التدريب 04."
                                    .to_string(),
                            );
                        }
                        let Some(append_body) = parsed.method_body("AuditLog", "append_entry")
                        else {
                            return Err(
                                "انتهاك بنية السجل: يجب الإبقاء على `AuditLog::append_entry` في التدريب 04."
                                    .to_string(),
                            );
                        };
                        if !append_body.param_is_owned_type("WritePermit")
                            || append_body.has_reference_param_to("WritePermit")
                        {
                            return Err(
                                "انتهاك استهلاك الإذن: يجب أن يستهلك `append_entry` المعامل `WritePermit` بالقيمة لا بالمرجع (`&WritePermit` أو `&mut WritePermit`)."
                                    .to_string(),
                            );
                        }
                        let record_body = parsed.unique_fn_body(
                            "04_zero_sized_proof_token_linear.rs",
                            "record_two_entries",
                        )?;
                        if record_body.count_calls("issue_permit") < 2
                            || record_body.count_calls("append_entry") < 2
                        {
                            return Err(
                                "انتهاك أحادية الاستخدام في `record_two_entries`: يجب استصدار إذن مستقل عبر `issue_permit` لكل استدعاء `append_entry`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            _ => ex_guard_kit::DrillContract::new("unknown_drill.rs"),
        }
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        drill_contract(file_name).verify(raw_src)
    }

    fn assert_drill_guard_self_tests() {
        let empty_stub = "#![crate_type = \"lib\"]";
        for drill in [
            "01_private_witness_constructor.rs",
            "02_sealed_typestate_transition.rs",
            "03_const_generic_bounds_token.rs",
            "04_zero_sized_proof_token_linear.rs",
        ] {
            assert!(
                verify_drill_source_invariants(drill, empty_stub).is_err(),
                "يجب أن يرفض الحارس النموذج الفارغ للتدريب `{drill}`"
            );
        }

        let drill02_pipeline_fragment = concat!(
            "#![forbid(unsafe_code)]\n",
            "pub mod deploy {\n",
            "    use core::marker::PhantomData;\n",
            "    mod sealed { pub trait Sealed {} }\n",
            "    pub trait DeployStage: sealed::Sealed {}\n",
            "    pub struct Staged(());\n",
            "    pub struct Approved(());\n",
            "    pub struct Released(());\n",
            "    impl sealed::Sealed for Staged {}\n",
            "    impl sealed::Sealed for Approved {}\n",
            "    impl sealed::Sealed for Released {}\n",
            "    impl DeployStage for Staged {}\n",
            "    impl DeployStage for Approved {}\n",
            "    impl DeployStage for Released {}\n",
            "    pub struct ReleasePipeline<S: DeployStage> {\n",
            "        service: &'static str,\n",
            "        version: u16,\n",
            "        _stage: PhantomData<fn() -> S>,\n",
            "    }\n",
            "    impl ReleasePipeline<Staged> {\n",
            "        pub const fn stage(service: &'static str, version: u16) -> Self {\n",
            "            stub_stage(service, version)\n",
            "        }\n",
            "        pub fn approve(self, ok: bool) -> Result<ReleasePipeline<Approved>, Self> {\n",
            "            stub_approve(self, ok)\n",
            "        }\n",
            "    }\n",
            "    impl ReleasePipeline<Approved> {\n",
            "        pub fn promote(self) -> ReleasePipeline<Released> {\n",
            "            stub_promote(self)\n",
            "        }\n",
            "    }\n",
            "    impl ReleasePipeline<Released> {\n",
            "        pub const fn summary(&self) -> (&'static str, u16) { stub_summary(self) }\n",
            "    }\n",
            "}\n",
            "pub fn run_release_pipeline(svc: &'static str, ver: u16, ok: bool) -> Result<(&'static str, u16), &'static str> {\n",
            "    let staged = deploy::ReleasePipeline::stage(svc, ver);\n",
            "    let approved = staged.approve(ok).map_err(|_| \"rejected\")?;\n",
            "    let released = approved.promote();\n",
            "    Ok(released.summary())\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "02_sealed_typestate_transition.rs",
                drill02_pipeline_fragment
            )
            .is_ok(),
            "يجب قبول الحل الصحيح المغلّف لـ `ReleasePipeline` في التدريب 02"
        );

        let drill02_unsealed_bypass = concat!(
            "#![forbid(unsafe_code)]\n",
            "pub mod deploy {\n",
            "    pub struct Staged;\n",
            "    pub struct Approved;\n",
            "    pub struct Released;\n",
            "}\n",
        );
        let drill02_pub_field_bypass =
            drill02_pipeline_fragment.replace("version: u16,", "pub version: u16,");
        let drill02_pub_crate_field_bypass = drill02_pipeline_fragment.replace(
            "service: &'static str,",
            "pub(crate) service: &'static str,",
        );
        let drill02_decoy_struct_bypass = format!(
            "{drill02_pipeline_fragment}\n#[allow(dead_code)]\nmod decoy {{\n    pub struct ReleasePipeline {{\n        pub service: &'static str,\n        version: u16,\n        _stage: (),\n    }}\n}}\n"
        );
        let drill02_root_level_bypass = concat!(
            "#![forbid(unsafe_code)]\n",
            "use core::marker::PhantomData;\n",
            "mod sealed { pub trait Sealed {} }\n",
            "pub trait DeployStage: sealed::Sealed {}\n",
            "pub struct Staged(());\n",
            "pub struct Approved(());\n",
            "pub struct Released(());\n",
            "pub struct ReleasePipeline<S: DeployStage> {\n",
            "    service: &'static str,\n",
            "    version: u16,\n",
            "    _stage: PhantomData<fn() -> S>,\n",
            "}\n",
            "pub fn run_release_pipeline(_: &'static str, _: u16, _: bool) -> Result<(&'static str, u16), &'static str> {\n",
            "    let _ = stage();\n",
            "    let _ = approve();\n",
            "    let _ = promote();\n",
            "    Ok(x.summary())\n",
            "}\n",
        );
        let drill02_pub_sealed_bypass =
            drill02_pipeline_fragment.replace("mod sealed {", "pub mod sealed {");
        ex_guard_kit::assert_guard_rejects_bypasses(
            "02_sealed_typestate_transition.rs",
            verify_drill_source_invariants,
            &[
                ("إزالة الختم من هياكل الحالة", drill02_unsealed_bypass),
                (
                    "كشف وحدة `mod sealed` برؤية `pub mod sealed`",
                    &drill02_pub_sealed_bypass,
                ),
                (
                    "جعل حقل `ReleasePipeline::version` عامًا",
                    &drill02_pub_field_bypass,
                ),
                (
                    "جعل حقل `ReleasePipeline::service` برؤية `pub(crate)`",
                    &drill02_pub_crate_field_bypass,
                ),
                (
                    "إضافة بنية `ReleasePipeline` تمويهية بحقل عام",
                    &drill02_decoy_struct_bypass,
                ),
                (
                    "تعريف `ReleasePipeline` في جذر الحزمة",
                    drill02_root_level_bypass,
                ),
            ],
        );

        let drill03_cursor_fragment = concat!(
            "#![forbid(unsafe_code)]\n",
            "pub mod frame {\n",
            "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
            "    pub struct FrameCursor<const WIDTH: usize> {\n",
            "        offset: usize,\n",
            "    }\n",
            "    impl<const WIDTH: usize> FrameCursor<WIDTH> {\n",
            "        pub const fn at(offset: usize) -> Option<Self> { stub_at(offset) }\n",
            "        pub const fn offset(self) -> usize { stub_offset(self) }\n",
            "    }\n",
            "    pub fn write_lane<const WIDTH: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<WIDTH>, value: u16) -> u16 {\n",
            "        stub_write_lane(frame, cursor, value)\n",
            "    }\n",
            "}\n",
            "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
            "    let cursor = frame::FrameCursor::<4>::at(2).expect(\"valid\");\n",
            "    frame::write_lane(lanes, cursor, value)\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "03_const_generic_bounds_token.rs",
                drill03_cursor_fragment
            )
            .is_ok(),
            "يجب قبول الحل الصحيح المغلّف لـ `FrameCursor` في التدريب 03"
        );

        let drill03_pub_offset_bypass =
            drill03_cursor_fragment.replace("offset: usize,", "pub offset: usize,");
        let drill03_pub_crate_offset_bypass =
            drill03_cursor_fragment.replace("offset: usize,", "pub(crate) offset: usize,");
        let drill03_decoy_struct_bypass = format!(
            "{drill03_cursor_fragment}\n#[allow(dead_code)]\nmod decoy {{\n    pub struct FrameCursor<const WIDTH: usize> {{\n        pub offset: usize,\n    }}\n}}\n"
        );
        let drill03_root_level_bypass = concat!(
            "#![forbid(unsafe_code)]\n",
            "pub struct FrameCursor<const WIDTH: usize> {\n",
            "    offset: usize,\n",
            "}\n",
            "pub fn write_lane<const WIDTH: usize>(frame: &mut [u16; WIDTH], cursor: FrameCursor<WIDTH>, value: u16) -> u16 {\n",
            "    let prev = frame[cursor.offset];\n",
            "    frame[cursor.offset] = value;\n",
            "    prev\n",
            "}\n",
            "pub fn update_lane_2(lanes: &mut [u16; 4], value: u16) -> u16 {\n",
            "    let _ = FrameCursor::<4>::at(2);\n",
            "    let forged = FrameCursor::<4> { offset: 2 };\n",
            "    write_lane(lanes, forged, value)\n",
            "}\n",
        );
        ex_guard_kit::assert_guard_rejects_bypasses(
            "03_const_generic_bounds_token.rs",
            verify_drill_source_invariants,
            &[
                (
                    "جعل حقل `FrameCursor::offset` عامًا",
                    &drill03_pub_offset_bypass,
                ),
                (
                    "جعل حقل `FrameCursor::offset` برؤية `pub(crate)`",
                    &drill03_pub_crate_offset_bypass,
                ),
                (
                    "إضافة بنية `FrameCursor` تمويهية بحقل عام",
                    &drill03_decoy_struct_bypass,
                ),
                (
                    "تعريف `FrameCursor` في جذر الحزمة",
                    drill03_root_level_bypass,
                ),
            ],
        );

        let drill04_clone_bypass = concat!(
            "pub mod audit {\n",
            "    #[derive(Clone, Copy)]\n",
            "    pub struct WritePermit(());\n",
            "    pub struct AuditLog;\n",
            "    impl AuditLog {\n",
            "        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { Some(WritePermit(())) }\n",
            "        pub fn append_entry(&mut self, _: WritePermit, _: u64) {}\n",
            "    }\n",
            "}\n",
            "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
            "    let mut log = audit::AuditLog;\n",
            "    let p = log.issue_permit(true).unwrap();\n",
            "    let _ = log.issue_permit(false);\n",
            "    log.append_entry(p, a);\n",
            "    log.append_entry(p, b);\n",
            "    vec![a, b]\n",
            "}\n",
        );
        let drill04_cfg_attr_copy_bypass = drill04_clone_bypass
            .replace("#[derive(Clone, Copy)]", "#[cfg_attr(all(), derive(Copy))]");
        let drill04_cfg_attr_clone_bypass = drill04_clone_bypass.replace(
            "#[derive(Clone, Copy)]",
            "#[cfg_attr(all(), derive(Clone))]",
        );
        let drill04_manual_copy_bypass = concat!(
            "pub mod audit {\n",
            "    pub struct WritePermit(());\n",
            "    impl Clone for WritePermit {\n",
            "        fn clone(&self) -> Self { Self(()) }\n",
            "    }\n",
            "    impl Copy for WritePermit {}\n",
            "    pub struct AuditLog;\n",
            "    impl AuditLog {\n",
            "        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { Some(WritePermit(())) }\n",
            "        pub fn append_entry(&mut self, _: WritePermit, _: u64) {}\n",
            "    }\n",
            "}\n",
            "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
            "    let mut log = audit::AuditLog;\n",
            "    let p = log.issue_permit(true).unwrap();\n",
            "    let _ = log.issue_permit(false);\n",
            "    log.append_entry(p, a);\n",
            "    log.append_entry(p, b);\n",
            "    vec![a, b]\n",
            "}\n",
        );
        let drill04_manual_clone_only_bypass = concat!(
            "pub mod audit {\n",
            "    pub struct WritePermit(());\n",
            "    impl Clone for WritePermit {\n",
            "        fn clone(&self) -> Self { Self(()) }\n",
            "    }\n",
            "    pub struct AuditLog;\n",
            "    impl AuditLog {\n",
            "        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { Some(WritePermit(())) }\n",
            "        pub fn append_entry(&mut self, _: WritePermit, _: u64) {}\n",
            "    }\n",
            "}\n",
            "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
            "    let mut log = audit::AuditLog;\n",
            "    let p = log.issue_permit(true).unwrap();\n",
            "    let _ = log.issue_permit(false);\n",
            "    log.append_entry(p.clone(), a);\n",
            "    log.append_entry(p, b);\n",
            "    vec![a, b]\n",
            "}\n",
        );
        let drill04_root_level_bypass = concat!(
            "pub struct WritePermit(());\n",
            "pub struct AuditLog;\n",
            "impl AuditLog {\n",
            "    pub fn issue_permit(&self, _: bool) -> Option<WritePermit> { Some(WritePermit(())) }\n",
            "    pub fn append_entry(&mut self, _: WritePermit, _: u64) {}\n",
            "}\n",
            "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
            "    let mut log = AuditLog;\n",
            "    let _ = log.issue_permit(true);\n",
            "    let _ = log.issue_permit(false);\n",
            "    log.append_entry(WritePermit(()), a);\n",
            "    log.append_entry(WritePermit(()), b);\n",
            "    vec![a, b]\n",
            "}\n",
        );
        ex_guard_kit::assert_guard_rejects_bypasses(
            "04_zero_sized_proof_token_linear.rs",
            verify_drill_source_invariants,
            &[
                (
                    "إضافة `#[derive(Clone, Copy)]` إلى `WritePermit`",
                    drill04_clone_bypass,
                ),
                (
                    "إخفاء `Copy` داخل `#[cfg_attr(all(), derive(Copy))]` على `WritePermit`",
                    &drill04_cfg_attr_copy_bypass,
                ),
                (
                    "إخفاء `Clone` داخل `#[cfg_attr(all(), derive(Clone))]` على `WritePermit`",
                    &drill04_cfg_attr_clone_bypass,
                ),
                (
                    "تطبيق `impl Copy`/`Clone` يدويًا على `WritePermit`",
                    drill04_manual_copy_bypass,
                ),
                (
                    "تطبيق `impl Clone` يدويًا على `WritePermit`",
                    drill04_manual_clone_only_bypass,
                ),
                (
                    "تعريف `WritePermit` في جذر الحزمة",
                    drill04_root_level_bypass,
                ),
            ],
        );

        let drill04_helper_derive_fragment = concat!(
            "#[derive(Debug)]\n",
            "struct HelperAuditNote {\n",
            "    seq: u64,\n",
            "}\n",
            "pub mod audit {\n",
            "    pub struct WritePermit(());\n",
            "    pub struct AuditLog;\n",
            "    impl AuditLog {\n",
            "        pub fn issue_permit(&self, ok: bool) -> Option<WritePermit> { stub_permit(ok) }\n",
            "        pub fn append_entry(&mut self, p: WritePermit, v: u64) { stub_append(p, v) }\n",
            "    }\n",
            "}\n",
            "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {\n",
            "    let note = HelperAuditNote { seq: a };\n",
            "    let mut log = stub_log();\n",
            "    let p1 = log.issue_permit(true).unwrap();\n",
            "    log.append_entry(p1, note.seq);\n",
            "    let p2 = log.issue_permit(true).unwrap();\n",
            "    log.append_entry(p2, b);\n",
            "    vec![a, b]\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "04_zero_sized_proof_token_linear.rs",
                drill04_helper_derive_fragment
            )
            .is_ok(),
            "يجب قبول بنية مساعدة تحمل `#[derive(Debug)]` في التدريب 04 طالما بقي `WritePermit` بلا `Copy`/`Clone`"
        );

        let drill01_pub_field_bypass = concat!(
            "pub mod policy {\n",
            "    pub struct NonZeroRate(pub u32);\n",
            "    impl NonZeroRate {\n",
            "        pub const fn new(r: u32) -> Option<Self> { if r > 0 { Some(Self(r)) } else { None } }\n",
            "        pub const fn per_sec(self) -> u32 { self.0 }\n",
            "    }\n",
            "}\n",
            "pub fn burst_budget(r: policy::NonZeroRate, s: u32) -> u32 { r.per_sec().saturating_mul(s) }\n",
            "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
            "    let r = policy::NonZeroRate::new(rate)?;\n",
            "    Some(burst_budget(r, secs))\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "01_private_witness_constructor.rs",
                drill01_pub_field_bypass
            )
            .is_err(),
            "يجب رفض جعل حقل `NonZeroRate` عامًا في التدريب 01"
        );

        let drill01_pub_crate_field_bypass =
            drill01_pub_field_bypass.replace("pub u32", "pub(crate) u32");
        assert!(
            verify_drill_source_invariants(
                "01_private_witness_constructor.rs",
                &drill01_pub_crate_field_bypass
            )
            .is_err(),
            "يجب رفض جعل حقل `NonZeroRate` برؤية `pub(crate)` في التدريب 01"
        );

        let drill01_root_level_bypass = concat!(
            "pub struct NonZeroRate(u32);\n",
            "impl NonZeroRate {\n",
            "    pub const fn new(r: u32) -> Option<Self> { if r > 0 { Some(Self(r)) } else { None } }\n",
            "    pub const fn per_sec(self) -> u32 { self.0 }\n",
            "}\n",
            "pub fn burst_budget(r: NonZeroRate, s: u32) -> u32 { r.per_sec().saturating_mul(s) }\n",
            "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
            "    let _ = NonZeroRate::new(rate);\n",
            "    let forged = NonZeroRate(0);\n",
            "    Some(burst_budget(forged, secs))\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "01_private_witness_constructor.rs",
                drill01_root_level_bypass
            )
            .is_err(),
            "يجب رفض تعريف `NonZeroRate` في جذر الحزمة في التدريب 01"
        );

        for (label, sig_line) in [
            (
                "&WritePermit",
                "        pub fn append_entry(&mut self, _: &WritePermit, _: u64) {}\n",
            ),
            (
                "&mut WritePermit",
                "        pub fn append_entry(&mut self, _: &mut WritePermit, _: u64) {}\n",
            ),
            (
                "&'a mut WritePermit",
                "        pub fn append_entry<'a>(&mut self, _: &'a mut WritePermit, _: u64) {}\n",
            ),
        ] {
            let drill04_ref_bypass = format!(
                concat!(
                    "pub mod audit {{\n",
                    "    pub struct WritePermit(());\n",
                    "    pub struct AuditLog;\n",
                    "    impl AuditLog {{\n",
                    "        pub fn issue_permit(&self, _: bool) -> Option<WritePermit> {{ Some(WritePermit(())) }}\n",
                    "{}",
                    "    }}\n",
                    "}}\n",
                    "pub fn record_two_entries(a: u64, b: u64) -> Vec<u64> {{\n",
                    "    let mut log = audit::AuditLog;\n",
                    "    let mut p = log.issue_permit(true).unwrap();\n",
                    "    let _ = log.issue_permit(false);\n",
                    "    log.append_entry(&mut p, a);\n",
                    "    log.append_entry(&mut p, b);\n",
                    "    vec![a, b]\n",
                    "}}\n",
                ),
                sig_line
            );
            assert!(
                verify_drill_source_invariants(
                    "04_zero_sized_proof_token_linear.rs",
                    &drill04_ref_bypass
                )
                .is_err(),
                "يجب رفض تمرير `{label}` بالمرجع إلى `append_entry` في التدريب 04"
            );
        }

        // فحص تجاوز سلوكي: تطبيق مزيف لـ `compute_budget` يمرّر حارس AST لكن يفشل أمام المشغّل الخارجي
        let bypass_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_12_behavioral_bypass");
        let bypass_drills = bypass_tmp.path().join("drills");
        std::fs::create_dir_all(&bypass_drills).expect("create temp drills dir");
        let bypass_drill01_stub = concat!(
            "#![crate_type = \"lib\"]\n",
            "pub mod policy {\n",
            "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
            "    pub struct NonZeroRate(u32);\n",
            "    impl NonZeroRate {\n",
            "        pub const fn new(rate: u32) -> Option<Self> { Some(Self(rate)) }\n",
            "        pub const fn per_sec(self) -> u32 { self.0 }\n",
            "    }\n",
            "}\n",
            "pub fn burst_budget(rate: policy::NonZeroRate, secs: u32) -> u32 {\n",
            "    rate.per_sec().saturating_mul(secs)\n",
            "}\n",
            "pub fn compute_budget(rate: u32, secs: u32) -> Option<u32> {\n",
            "    let valid = policy::NonZeroRate::new(rate)?;\n",
            "    Some(burst_budget(valid, secs))\n",
            "}\n",
        );
        std::fs::write(
            bypass_drills.join("01_private_witness_constructor.rs"),
            bypass_drill01_stub,
        )
        .expect("write spoof drill");
        let errs = ex_guard_kit::DrillSuite::new("ex_12_bypass", bypass_tmp.path())
            .add_lib_with_driver_contract(
                drill_contract("01_private_witness_constructor.rs"),
                "drill",
                true,
                DRILL01_DRIVER,
            )
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .run_collecting_errors();
        assert!(
            !errs.is_empty(),
            "يجب أن يرفض المشغّل الخارجي التطبيق المزيف لـ `NonZeroRate::new` حتى مع اجتياز حارس AST"
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_guard_self_tests();

        ex_guard_kit::DrillSuite::new("ex_12", env!("CARGO_MANIFEST_DIR"))
            .add_lib_with_driver_contract(
                drill_contract("01_private_witness_constructor.rs"),
                "drill",
                true,
                DRILL01_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("02_sealed_typestate_transition.rs"),
                "drill",
                true,
                DRILL02_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("03_const_generic_bounds_token.rs"),
                "drill",
                true,
                DRILL03_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("04_zero_sized_proof_token_linear.rs"),
                "drill",
                true,
                DRILL04_DRIVER,
            )
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .forbid_trait_compile_fail(
                "04_zero_sized_proof_token_linear.rs",
                "audit::WritePermit",
                "Copy",
            )
            .forbid_trait_compile_fail(
                "04_zero_sized_proof_token_linear.rs",
                "audit::WritePermit",
                "Clone",
            )
            .run();
    }
}
