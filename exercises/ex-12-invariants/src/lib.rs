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
use secret_primitives::{CtDigest32, ZeroizeOnDrop, hmac_framing::DomainHmacVerifier};

pub mod handshake;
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

/// أخطاء فك ترميز طول التكرار (`Run-Length Decoding`) المغلقة على الفشل.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RleDecodeError {
    /// تجاوز طول المخرجات المحسوب السقف المسموح به `max_output` قبل أي تخصيص على الكومة.
    OutputTooLarge { max_output: usize },
    /// فاض مجموع أطوال التكرار عن سعة `usize`.
    LengthOverflow,
}

impl core::fmt::Display for RleDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutputTooLarge { max_output } => {
                write!(
                    f,
                    "RLE decoded output exceeds max_output ({max_output} bytes)"
                )
            }
            Self::LengthOverflow => f.write_str("RLE decoded output length overflowed usize"),
        }
    }
}

impl core::error::Error for RleDecodeError {}

/// فك ترميز أزواج `(byte, count)` بسقف مخرجات صريح (`max_output`) لاستعادة البايتات الأصلية دون `panic!`.
///
/// - يجب أن تتحقق خاصية الرحلة الكاملة (`Roundtrip`): `rle_decode(&rle_encode(x), x.len()) == Ok(x.to_vec())`.
/// - اجمع الطول الإجمالي أولًا بـ `checked_add` وأعد `Err(RleDecodeError::LengthOverflow)` عند الفيضان
///   و `Err(RleDecodeError::OutputTooLarge { max_output })` إذا تجاوز المجموع `max_output` **قبل** أي تخصيص.
/// - أي زوج بعدّاد صفري `(byte, 0)` لا يُنتج أي بايتات ولا يسبّب `panic!`.
pub fn rle_decode(_encoded: &[(u8, u8)], _max_output: usize) -> Result<Vec<u8>, RleDecodeError> {
    todo!("نفّذ فك ترميز RLE المغلق على الفشل بحد أقصى max_output قبل أي تخصيص")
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

/// بادئة النطاق القانونية لوسوم معاملات [`KeyedTxVerifier`] لمنع إعادة التشغيل عبر النطاقات.
pub const TX_MAC_DOMAIN: &[u8] = b"tx-v1";

/// مدقّق توقيع مشفَّر (`HMAC-SHA256` مفصول النطاق `tx-v1`) يربط التوقيع بـ `(id, amount)` ومفتاح
/// سري بطول 32 بايت عبر النواة المشتركة [`DomainHmacVerifier`]، مع مقارنة ثابتة الزمن لوسوم
/// [`CtDigest32`]، وحجب المفتاح في `Debug` (`KeyedTxVerifier([REDACTED])`)، وحذف
/// `Clone`/`Copy`/`PartialEq`/`Eq`، والتصفير المتطاير التلقائي عند الإسقاط (`ZeroizeOnDrop`).
///
/// ```
/// use ex_12_invariants::KeyedTxVerifier;
///
/// let key = [0x5Au8; 32];
/// let verifier = KeyedTxVerifier::new(key);
/// assert!(core::mem::needs_drop::<KeyedTxVerifier>());
/// let compact = format!("{verifier:?}");
/// let pretty = format!("{verifier:#?}");
/// assert_eq!(compact, "KeyedTxVerifier([REDACTED])");
/// assert_eq!(pretty, "KeyedTxVerifier([REDACTED])");
/// for output in [&compact, &pretty] {
///     assert!(!output.contains("90"));
///     assert!(!output.contains("5a"));
///     assert!(!output.contains("5A"));
/// }
/// ```
///
/// ```compile_fail,E0369
/// use ex_12_invariants::KeyedTxVerifier;
///
/// let a = KeyedTxVerifier::new([0x11u8; 32]);
/// let b = KeyedTxVerifier::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
pub struct KeyedTxVerifier {
    inner: DomainHmacVerifier,
}

impl sealed::Sealed for KeyedTxVerifier {}

impl ZeroizeOnDrop for KeyedTxVerifier {}

impl core::fmt::Debug for KeyedTxVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedTxVerifier([REDACTED])")
    }
}

impl KeyedTxVerifier {
    /// يُنشئ مدقّق توقيع `HMAC-SHA256` مرتبطًا بمفتاح سري بطول 32 بايت ونطاق `tx-v1`.
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            inner: DomainHmacVerifier::new(TX_MAC_DOMAIN, "KeyedTxVerifier", key),
        }
    }

    /// يحسب وسم `HMAC-SHA256` بطول 32 بايت فوق الحقول القانونية `(id, amount)` بترتيب `Big-Endian`.
    pub fn compute_tag(&self, id: u64, amount: u64) -> CtDigest32 {
        let id_bytes = id.to_be_bytes();
        let amount_bytes = amount.to_be_bytes();
        self.inner.compute_tag(&[&id_bytes, &amount_bytes])
    }
}

impl TxSignatureVerifier for KeyedTxVerifier {
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool {
        let id_bytes = id.to_be_bytes();
        let amount_bytes = amount.to_be_bytes();
        self.inner
            .verify_tag(&[&id_bytes, &amount_bytes], signature)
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
#[path = "lib_tests.rs"]
mod tests;
