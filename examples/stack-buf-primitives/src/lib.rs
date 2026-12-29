#![cfg_attr(not(test), no_std)]

//! بدائيات مخازن المكدّس المدقَّقة لبيئات `#![no_std]` بصفر تبعيات خارجية.
//!
//! تعزل هذه الحزمة المصغّرة حدود `unsafe` الموثَّقة والمفحوصة بـ Miri لأربع وظائف حرجة:
//!
//! 1. [`volatile_zeroize`]: مسح ذاكرة مقاوم لحذف المخازن الميتة (`Dead Store Elimination`) عبر
//!    `core::ptr::write_volatile` لكل بايت متبوعًا بـ `core::sync::atomic::compiler_fence(Ordering::SeqCst)`.
//! 2. [`FixedBuf`] و[`FixedStr`]: مخزنا مكدّس ثابتا السعة يصفّر `clear_zeroize` فيهما كامل المصفوفة
//!    الخلفية `[0..N]` قبل إعادة `len` إلى الصفر، مع قراءة [`FixedStr::as_str`] في `O(1)` بلا `panic!`.
//! 3. [`FixedAscii`]: سلسلة ASCII ثابتة الطول (`Copy`) متحقق منها عند الإنشاء مع ترميز ست عشري صغير
//!    (`from_lower_hex` / `try_encode_lower_hex`) وشرائح فرعية مفحوصة `slice` وقراءة `as_str` في `O(1)`.
//! 4. [`StackScratch`]: مخزن مكدّس غير مهيّأ (`MaybeUninit<u8>`) بسعة ثابتة `N` يهيّئ البادئة
//!    المطلوبة فقط بدل تصفير `[0u8; N]` بالكامل، ويصفّر الجزء المهيّأ فقط بـ [`volatile_zeroize`] عند الإسقاط.
//! 5. [`InlineLabel`]: ملصق نصي `UTF-8` مضغوط على المكدّس (`Copy`، 48 بايتًا) بلا أي شيفرة `unsafe`
//!    بقصّ آمن على حدود `UTF-8` لأخطاء ما قبل المصادقة بصفر تخصيصات كومة.

#[forbid(unsafe_code)]
mod fixed_buf;
#[forbid(unsafe_code)]
mod hex;
#[forbid(unsafe_code)]
mod inline_label;

pub use fixed_buf::FixedBuf;
pub use hex::{hex_digit_value, is_lower_hex_len, is_non_zero_lower_hex};
pub use inline_label::{INLINE_LABEL_CAP, InlineLabel};

use core::error::Error;
use core::fmt::{self, Write};
use core::hash::{Hash, Hasher};
use core::mem::MaybeUninit;
use core::ops::{Deref, Range};
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

/// جدول محارف الترميز الست عشري صغير الأحرف (`0-9a-f`).
pub const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// جدول محارف الترميز الست عشري كبير الأحرف (`0-9A-F`) للاستخدام في ترميز النسبة المئوية (`RFC 3986`).
pub const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// يصفّر كل بايت في الشريحة `buf` بكتابة متطايرة (`write_volatile`) متبوعة بحاجز مترجم `SeqCst`
/// لمنع محسّن LLVM من حذف عملية التصفير (**Dead Store Elimination**).
///
/// ```
/// use stack_buf_primitives::volatile_zeroize;
///
/// let mut secret = *b"top-secret-key!!";
/// volatile_zeroize(&mut secret);
/// assert_eq!(secret, [0u8; 16]);
/// ```
pub fn volatile_zeroize(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` مرجع حصري صالح (`&mut u8`) يشير إلى بايت مهيّأ ومحاذى ضمن `buf`
        // (محاذاة `u8` تساوي 1)، لذا فإن `write_volatile` صالحة وآمنة من تداخل المراجع.
        unsafe {
            ptr::write_volatile(slot, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

impl fmt::Display for BufFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("المخزن الثابت ممتلئ")
    }
}

impl Error for BufFull {}

/// خطأ بناء [`FixedAscii`] عند اختلاف الطول أو وجود بايت خارج نطاق ASCII (`0x00..=0x7F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FixedAsciiError {
    /// طول المدخل لا يطابق السعة الثابتة المطلوبة `N`.
    LengthMismatch { expected: usize, actual: usize },
    /// وُجد بايت غير ASCII (`>= 0x80`) عند الفهرس المحدّد.
    NonAsciiByte { index: usize, byte: u8 },
}

impl fmt::Display for FixedAsciiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "طول سلسلة ASCII غير مطابق: المتوقع {expected} بايت والفعلي {actual}"
                )
            }
            Self::NonAsciiByte { index, byte } => {
                write!(f, "بايت غير ASCII (0x{byte:02x}) عند الفهرس {index}")
            }
        }
    }
}

impl Error for FixedAsciiError {}

/// مخزن نصي ثابت السعة على المكدّس يقبل كتابات UTF-8 صالحة فقط ويوفر [`as_str`](Self::as_str)
/// بزمن `O(1)` وبلا أي مسار `panic!`.
#[derive(Clone)]
pub struct FixedStr<const N: usize> {
    buf: FixedBuf<N>,
}

impl<const N: usize> FixedStr<N> {
    /// ينشئ مخزنًا نصيًا فارغًا بسعة ثابتة `N` بايت.
    pub const fn new() -> Self {
        Self {
            buf: FixedBuf::new(),
        }
    }

    /// السعة الكلية للمخزن بالبايت.
    pub const fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// عدد البايتات المكتوبة حاليًا.
    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    /// يعيد `true` إذا كان المخزن النصي فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// المساحة المتبقية بالبايت.
    pub const fn remaining(&self) -> usize {
        self.buf.remaining()
    }

    /// يفرّغ المخزن لإعادة استخدامه دون إعادة تخصيص.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// يصفّر كامل مصفوفة التخزين الخلفية `[0..N]` عبر [`volatile_zeroize`] (بما في ذلك أي ذيل قديم
    /// متبقٍّ بعد [`clear`](Self::clear)) ثم يعيد ضبط الطول إلى الصفر.
    pub fn clear_zeroize(&mut self) {
        self.buf.clear_zeroize();
    }

    /// يضيف سلسلة UTF-8 بالكامل أو يرفضها بـ `Err(BufFull)` دون كتابة جزئية.
    pub fn push_str(&mut self, s: &str) -> Result<(), BufFull> {
        self.buf.push_slice(s.as_bytes())
    }

    /// يضيف محرف Unicode واحدًا بترميز UTF-8 كاملًا أو يعيد `Err(BufFull)` دون بتر.
    pub fn push_char(&mut self, ch: char) -> Result<(), BufFull> {
        let mut encoded = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut encoded))
    }

    /// يعيد شريحة بايتات UTF-8 المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.as_bytes()
    }

    /// يعيد المحتوى كـ `&str` بزمن `O(1)` وبلا `panic!` اعتمادًا على ثابت UTF-8 المحمي بحقول خاصة.
    #[inline]
    pub fn as_str(&self) -> &str {
        let bytes = self.buf.as_bytes();
        // SAFETY: الحقل `self.buf` خاص تمامًا، ولا تُكتب إليه بيانات إلا عبر `push_str(&str)`
        // و`push_char(char)` (وكلاهما يكتب تسلسلات UTF-8 كاملة وصالحة فقط دون بتر)،
        // كما تحافظ `clear`/`clear_zeroize` على `len == 0`؛ لذا فإن `bytes` UTF-8 صالح دائمًا.
        unsafe { core::str::from_utf8_unchecked(bytes) }
    }
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for FixedStr<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s).map_err(|_| fmt::Error)
    }
}

impl<const N: usize> fmt::Display for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> AsRef<str> for FixedStr<N> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> PartialEq for FixedStr<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> Eq for FixedStr<N> {}

impl<const N: usize> PartialEq<str> for FixedStr<N> {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl<const N: usize> Hash for FixedStr<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl<const N: usize> fmt::Debug for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FixedStr").field(&self.as_str()).finish()
    }
}

/// سلسلة ASCII ثابتة الطول (`N` بايت) محفوظة على المكدّس (`Copy`) ومحقَّقة الصلاحية عند الإنشاء.
///
/// لأن كل بايت في `[u8; N]` مُثبَت أنه ASCII (`<= 0x7F`)، فإن كل قيمة `FixedAscii<N>` تمثّل
/// شريحة UTF-8 صالحة دائمًا، وتعمل [`as_str`](Self::as_str) و[`slice`](Self::slice) بزمن `O(1)`
/// دون أي تخصيص Heap أو مسار `panic!`.
///
/// ```
/// use stack_buf_primitives::FixedAscii;
///
/// let tag = FixedAscii::<4>::from_str_exact("ok01").unwrap();
/// assert_eq!(tag.as_str(), "ok01");
/// assert_eq!(tag.slice(0..2), Some("ok"));
///
/// let hex = FixedAscii::<4>::from_lower_hex(&[0xde, 0xad]);
/// assert_eq!(hex.as_str(), "dead");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FixedAscii<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> FixedAscii<N> {
    /// يتحقّق من أن جميع بايتات المصفوفة ضمن نطاق ASCII (`0x00..=0x7F`).
    pub const fn from_array(bytes: [u8; N]) -> Result<Self, FixedAsciiError> {
        let mut i = 0;
        while i < N {
            if !bytes[i].is_ascii() {
                return Err(FixedAsciiError::NonAsciiByte {
                    index: i,
                    byte: bytes[i],
                });
            }
            i += 1;
        }
        Ok(Self { bytes })
    }

    /// يتحقّق من مطابقة طول الشريحة لـ `N` ومن أن جميع بايتاتها ضمن نطاق ASCII.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FixedAsciiError> {
        if bytes.len() != N {
            return Err(FixedAsciiError::LengthMismatch {
                expected: N,
                actual: bytes.len(),
            });
        }
        let mut out = [0u8; N];
        for (index, (&byte, dst)) in bytes.iter().zip(out.iter_mut()).enumerate() {
            if !byte.is_ascii() {
                return Err(FixedAsciiError::NonAsciiByte { index, byte });
            }
            *dst = byte;
        }
        Ok(Self { bytes: out })
    }

    /// يتحقّق من أن السلسلة بطول `N` بايت وأن جميع بايتاتها ASCII.
    pub fn from_str_exact(s: &str) -> Result<Self, FixedAsciiError> {
        Self::from_bytes(s.as_bytes())
    }

    /// يرمّز مصفوفة بايتات ثابتة `[u8; IN]` إلى ست عشري صغير (`0-9a-f`) داخل `FixedAscii<N>`
    /// حيث يُتحقَّق وقت الترجمة من أن `N == 2 * IN` دون أي فشل أو `panic!` وقت التشغيل.
    pub const fn from_lower_hex<const IN: usize>(input: &[u8; IN]) -> Self {
        const {
            assert!(
                IN.checked_mul(2).is_some() && IN * 2 == N,
                "FixedAscii::from_lower_hex requires N == 2 * IN"
            );
        }
        let mut out = [0u8; N];
        let mut i = 0;
        while i < IN {
            let byte = input[i];
            out[2 * i] = HEX_LOWER[(byte >> 4) as usize];
            out[2 * i + 1] = HEX_LOWER[(byte & 0x0f) as usize];
            i += 1;
        }
        Self { bytes: out }
    }

    /// يرمّز شريحة بايتات إلى ست عشري صغير (`0-9a-f`) داخل `FixedAscii<N>` أو يعيد
    /// [`FixedAsciiError::LengthMismatch`] إذا كان `input.len() * 2 != N`.
    pub fn try_encode_lower_hex(input: &[u8]) -> Result<Self, FixedAsciiError> {
        if input.len().checked_mul(2) != Some(N) {
            return Err(FixedAsciiError::LengthMismatch {
                expected: N,
                actual: input.len().saturating_mul(2),
            });
        }
        let mut out = [0u8; N];
        for (i, &byte) in input.iter().enumerate() {
            out[2 * i] = HEX_LOWER[(byte >> 4) as usize];
            out[2 * i + 1] = HEX_LOWER[(byte & 0x0f) as usize];
        }
        Ok(Self { bytes: out })
    }

    /// الطول الثابت بالبايت (`N`).
    #[inline]
    pub const fn len(&self) -> usize {
        N
    }

    /// يعيد `true` عندما تكون `N == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// يعيد مصفوفة البايتات الثابتة `&[u8; N]`.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// يعيد السلسلة كـ `&str` بزمن `O(1)` وبلا `panic!` اعتمادًا على ثابت ASCII المحمي.
    #[inline]
    pub const fn as_str(&self) -> &str {
        // SAFETY: الحقل `self.bytes` خاص، وجميع دوال الإنشاء (`from_array`, `from_bytes`,
        // `from_str_exact`, `from_lower_hex`, `try_encode_lower_hex`) تضمن أن كل بايت في
        // `self.bytes` هو ASCII (`<= 0x7F`)، وكل تسلسل ASCII هو UTF-8 صالح دائمًا.
        unsafe { core::str::from_utf8_unchecked(&self.bytes) }
    }

    /// يعيد شريحة فرعية `&str` مفحوصة الحدود بزمن `O(1)` وبلا `panic!` (تعيد `None` عند خروج النطاق).
    #[inline]
    pub fn slice(&self, range: Range<usize>) -> Option<&str> {
        self.as_str().get(range)
    }
}

impl<const N: usize> AsRef<str> for FixedAscii<N> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsRef<[u8]> for FixedAscii<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<const N: usize> Deref for FixedAscii<N> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl<const N: usize> fmt::Display for FixedAscii<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> fmt::Debug for FixedAscii<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FixedAscii").field(&self.as_str()).finish()
    }
}

impl<const N: usize> PartialEq<str> for FixedAscii<N> {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl<const N: usize> PartialEq<&str> for FixedAscii<N> {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// مخزن مكدّس غير مهيّأ (`MaybeUninit<u8>`) بسعة ثابتة `N` يهيّئ البادئة المطلوبة `len` فقط
/// بدل تصفير `[0u8; N]` بالكامل عند كل استدعاء، ويصفّر الجزء المهيّأ فقط عبر [`volatile_zeroize`]
/// عند الإسقاط (`Drop`).
///
/// يتيح هذا المخزن لحزم `#![forbid(unsafe_code)]` (مثل `token-primitives`) فك ترميز ترويسات
/// ومطالبات `JWT` دون تصفير 15 KiB من المكدّس على كل طلب قصير.
///
/// ```
/// use stack_buf_primitives::{BufFull, StackScratch};
///
/// let mut scratch = StackScratch::<64>::new();
/// let slice = scratch.init_prefix_zeroed(4).unwrap();
/// slice.copy_from_slice(b"test");
/// assert_eq!(slice, b"test");
/// assert_eq!(scratch.init_prefix_zeroed(65), Err(BufFull));
/// ```
pub struct StackScratch<const N: usize> {
    buf: [MaybeUninit<u8>; N],
    initialized_len: usize,
}

impl<const N: usize> StackScratch<N> {
    /// ينشئ مخزنًا مكدسيًا غير مهيّأ بسعة `N` بايت دون أي تصفير أولي.
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; N],
            initialized_len: 0,
        }
    }

    /// السعة القصوى للمخزن بالبايت.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// عدد البايتات المهيّأة حاليًا منذ إنشاء المخزن.
    #[inline]
    pub const fn initialized_len(&self) -> usize {
        self.initialized_len
    }

    /// يصفّر كامل البادئة المطلوبة `[..len]` بكتابة `0u8` في كل استدعاء (حتى لا تتسرّب بايتات قديمة
    /// من كتابة سابقة عند إعادة الاستخدام) ويعيد شريحة قابلة للكتابة `&mut [u8]` بطول `len`،
    /// أو `Err(BufFull)` إذا تجاوز `len` السعة `N`.
    #[inline]
    pub fn init_prefix_zeroed(&mut self, len: usize) -> Result<&mut [u8], BufFull> {
        if len > N {
            return Err(BufFull);
        }
        for slot in &mut self.buf[..len] {
            slot.write(0u8);
        }
        if len > self.initialized_len {
            self.initialized_len = len;
        }
        // SAFETY: كل عنصر في النطاق `[0..len]` قد تهيّأ بقيمة `0u8` صالحة (`len <= self.initialized_len <= N`).
        Ok(unsafe { self.buf[..len].assume_init_mut() })
    }

    /// يصفّر كامل الجزء المهيّأ حاليًا `[0..initialized_len]` عبر [`volatile_zeroize`]
    /// ويعيد ضبط [`initialized_len`](Self::initialized_len) إلى الصفر فورًا دون انتظار الإسقاط (`Drop`).
    pub fn clear_zeroize(&mut self) {
        if self.initialized_len > 0 {
            let len = self.initialized_len;
            // SAFETY: النطاق `[0..len]` مهيّأ بالكامل (`len == self.initialized_len <= N`).
            let initialized = unsafe { self.buf[..len].assume_init_mut() };
            volatile_zeroize(initialized);
            self.initialized_len = 0;
        }
    }
}

impl<const N: usize> Default for StackScratch<N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for StackScratch<N> {
    fn drop(&mut self) {
        self.clear_zeroize();
    }
}

#[cfg(test)]
mod lib_tests;
