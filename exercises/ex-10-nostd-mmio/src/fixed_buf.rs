//! التمرين 1 (درس 10.1): مخزن بايتات ثابت السعة (`FixedBuf<N>`) ومخزن نصي مضمون UTF-8
//! (`FixedStr<N>`) على المكدس في `#![no_std]` بلا مخصّص Heap.

use core::error::Error;
use core::fmt::{self, Write};
use core::hash::{Hash, Hasher};
use core::str::Utf8Error;

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!` أو تخصيص Heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

impl fmt::Display for BufFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("المخزن الثابت ممتلئ")
    }
}

impl Error for BufFull {}

/// مخزن بايتات ثابت السعة على المكدس بديل عن `String`/`Vec` في بيئات `#![no_std]`.
///
/// الثابت الأساسي: `self.len <= N` دائمًا، وأي عملية كتابة تتجاوز المساحة المتبقية
/// يجب أن تُرفض بالكامل دون كتابة جزئية ودون فيضان حسابي (`N - self.len`).
/// لأن [`FixedBuf`] يقبل بايتات خامًا، يجب أن يعرض القراءة النصية عبر [`try_as_str`](Self::try_as_str)
/// صراحةً (`Result<&str, Utf8Error>`) بدل إخفاء أخطاء UTF-8 كسلسلة فارغة.
#[derive(Clone)]
pub struct FixedBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
    /// ينشئ مخزنًا فارغًا بسعة ثابتة `N` بايت.
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            len: 0,
        }
    }

    /// السعة الكلية للمخزن بالبايت.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// عدد البايتات المكتوبة حاليًا.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// المساحة المتبقية القابلة للكتابة بالبايت.
    pub const fn remaining(&self) -> usize {
        N - self.len
    }

    /// يعيد شريحة البايتات المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.len]
    }

    /// يتحقّق صراحةً من صلاحية المحتوى كـ UTF-8 ويعيد `Err(Utf8Error)` عند وجود بايتات غير صالحة.
    pub fn try_as_str(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(self.as_bytes())
    }

    /// أضف بايتًا واحدًا إلى المخزن أو أعد `Err(BufFull)` عند امتلاء السعة `N`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn push_byte(&mut self, byte: u8) -> Result<(), BufFull> {
        todo!("نفّذ إضافة البايت وفق ثابت السعة في تعليق التوثيق")
    }

    /// انسخ شريحة `bytes` بالكامل أو ارفضها بـ `Err(BufFull)` دون كتابة جزئية ودون فيضان حسابي.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), BufFull> {
        todo!("نفّذ نسخ الشريحة بالكامل مع حماية الفيضان وعدم الكتابة الجزئية")
    }

    /// فرّغ المخزن لإعادة استخدامه دون إعادة تخصيص.
    pub fn clear(&mut self) {
        // ثابت مكسور عمدًا: لا يفرّغ المخزن!
    }

    /// فرّغ المخزن مع تصفير كامل مصفوفة التخزين الخلفية `[u8; N]` (بما في ذلك أي ذيل قديم بعد [`clear`](Self::clear))
    /// قبل إعادة ضبط الطول إلى الصفر.
    ///
    /// **تنبيه أمني (DSE):** لأن وحدة `fixed_buf` تُترجم تحت `#[forbid(unsafe_code)]`، فإن `self.data.fill(0)`
    /// عملية كتابة غير متطايرة (`non-volatile`) ولا تضمن منع **حذف المخازن الميتة (`Dead Store Elimination`)**
    /// من قِبل محسّن LLVM (مثلًا قبل إسقاط القيمة مباشرةً). لمسح الأسرار التشفيرية في الإنتاج استخدم حزمة
    /// `zeroize` أو `core::ptr::write_volatile` مع `core::sync::atomic::compiler_fence`.
    pub fn clear_zeroize(&mut self) {
        todo!("صفّر كامل مصفوفة التخزين الخلفية `self.data` ثم أعد ضبط `self.len` إلى الصفر")
    }
}

impl<const N: usize> Default for FixedBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    /// طبّق التنسيق النصي لـ `core::fmt::Write` مع تحويل خطأ الامتلاء إلى `fmt::Error` دون كتابة جزئية.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        todo!("نفّذ Write::write_str فوق FixedBuf دون تخصيص Heap")
    }
}

impl<const N: usize> PartialEq for FixedBuf<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Eq for FixedBuf<N> {}

impl<const N: usize> PartialEq<[u8]> for FixedBuf<N> {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_bytes() == other
    }
}

impl<const N: usize> Hash for FixedBuf<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl<const N: usize> fmt::Debug for FixedBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FixedBuf").field(&self.as_bytes()).finish()
    }
}

/// مخزن نصي ثابت السعة على المكدس يقبل كتابات UTF-8 صالحة فقط ويوفر [`as_str`](Self::as_str) بلا فشل.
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

    /// فرّغ المخزن مع تصفير كامل مصفوفة التخزين الخلفية `[u8; N]` (بما في ذلك أي ذيل قديم بعد [`clear`](Self::clear))
    /// قبل إعادة ضبط الطول إلى الصفر.
    ///
    /// **تنبيه أمني (DSE):** لأن وحدة `fixed_buf` تُترجم تحت `#[forbid(unsafe_code)]`، فإن التفويض إلى
    /// [`FixedBuf::clear_zeroize`] يستخدم كتابة غير متطايرة (`.fill(0)`) وليست محصّنة ضد **حذف المخازن الميتة
    /// (`Dead Store Elimination`)** من قِبل LLVM دون `zeroize` أو `core::ptr::write_volatile` مع `compiler_fence`.
    pub fn clear_zeroize(&mut self) {
        todo!("فوّض التفريغ والتصفير إلى `self.buf.clear_zeroize()`")
    }

    /// أضف سلسلة UTF-8 بالكامل أو ارفضها بـ `Err(BufFull)` دون كتابة جزئية.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn push_str(&mut self, s: &str) -> Result<(), BufFull> {
        todo!("نفّذ إضافة سلسلة UTF-8 بالكامل عبر self.buf.push_slice دون كتابة جزئية")
    }

    /// أضف محرف Unicode واحدًا بترميز UTF-8 كاملًا أو أعد `Err(BufFull)` دون بتر.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn push_char(&mut self, ch: char) -> Result<(), BufFull> {
        todo!("رمّز المحرف عبر ch.encode_utf8 على المكدس وأضفه ذرّيًا عبر push_str")
    }

    /// يعيد شريحة بايتات UTF-8 المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.as_bytes()
    }

    /// يعيد المحتوى كـ `&str` مضمون الصلاحية دون إمكانية الفشل (لأن جميع الكتابات UTF-8 صالحة).
    #[expect(
        clippy::expect_used,
        reason = "FixedStr invariant guarantees valid UTF-8 under #[forbid(unsafe_code)]"
    )]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.as_bytes())
            .expect("ثابت FixedStr: المخزن يحوي UTF-8 صالحًا دائمًا")
    }
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for FixedStr<N> {
    /// طبّق التنسيق النصي لـ `core::fmt::Write` مع تحويل خطأ الامتلاء إلى `fmt::Error` دون كتابة جزئية.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        todo!("نفّذ Write::write_str فوق FixedStr دون تخصيص Heap")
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

#[cfg(test)]
pub(crate) fn assert_clear_zeroize_parity(buf: &mut FixedBuf<0>) {
    buf.clear_zeroize();
}

#[cfg(test)]
#[path = "fixed_buf_tests.rs"]
mod tests;
