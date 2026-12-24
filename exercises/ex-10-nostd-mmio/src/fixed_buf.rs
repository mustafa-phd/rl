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
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn assert_core_error<E: Error>(err: &E) {
        let _ = err.source();
    }

    #[test]
    fn fixed_buf_formats_without_heap_allocation() {
        let mut buf = FixedBuf::<32>::new();
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        assert_eq!(buf.remaining(), 32);

        write!(&mut buf, "boot: cpu={} ok", 0).unwrap();
        assert_eq!(buf.try_as_str(), Ok("boot: cpu=0 ok"));
        assert_eq!(buf.len(), 14);
        assert_eq!(buf.remaining(), 18);
    }

    #[test]
    fn fixed_buf_rejects_overflow_surfaces_invalid_utf8_and_reuses_on_clear() {
        let mut buf = FixedBuf::<4>::default();
        assert_eq!(buf.push_byte(b'a'), Ok(()));
        assert_eq!(buf.push_byte(b'b'), Ok(()));
        let full_err = buf.push_slice(b"cde").unwrap_err();
        assert_eq!(full_err, BufFull);
        assert_core_error(&full_err);
        assert_eq!(
            buf.try_as_str(),
            Ok("ab"),
            "يجب عدم حدوث كتابة جزئية عند تجاوز السعة"
        );
        assert!(write!(&mut buf, "cde").is_err());
        assert_eq!(buf.try_as_str(), Ok("ab"));

        assert!(write!(&mut buf, "cd").is_ok());
        assert_eq!(buf.try_as_str(), Ok("abcd"));
        assert_eq!(buf.push_byte(b'e'), Err(BufFull));

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.remaining(), 4);
        let fresh_empty = FixedBuf::<4>::new();
        assert_eq!(buf, fresh_empty);
        assert_eq!(buf, b""[..]);
        assert_eq!(hash_of(&buf), hash_of(&fresh_empty));
        let cleared_dbg = format!("{buf:?}");
        assert_eq!(cleared_dbg, format!("{fresh_empty:?}"));
        assert!(!cleared_dbg.contains(&b'a'.to_string()));

        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.try_as_str(), Ok("ok"));
        let mut fresh_ok = FixedBuf::<4>::new();
        assert_eq!(fresh_ok.push_slice(b"ok"), Ok(()));
        assert_eq!(buf, fresh_ok);
        assert_eq!(buf, b"ok"[..]);
        assert_eq!(hash_of(&buf), hash_of(&fresh_ok));
        let ok_dbg = format!("{buf:?}");
        assert_eq!(ok_dbg, format!("{fresh_ok:?}"));
        assert!(!ok_dbg.contains(&b'c'.to_string()));
        assert!(!ok_dbg.contains(&b'd'.to_string()));

        // كشف بايتات UTF-8 غير الصالحة صراحةً عبر try_as_str بدل إخفائها كسلسلة فارغة
        assert_eq!(buf.push_byte(0xFF), Ok(()));
        assert_eq!(buf.push_byte(0xFE), Ok(()));
        let utf8_err = buf.try_as_str().unwrap_err();
        assert_eq!(utf8_err.valid_up_to(), 2);
        assert_eq!(buf.as_bytes(), &[b'o', b'k', 0xFF, 0xFE]);

        let mut zero = FixedBuf::<0>::new();
        assert_eq!(zero.push_byte(1), Err(BufFull));
        assert!(write!(&mut zero, "x").is_err());
        assert!(write!(&mut zero, "").is_ok());
        assert_eq!(zero.try_as_str(), Ok(""));
        zero.clear_zeroize();
        assert!(zero.is_empty());

        // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] بما في ذلك الذيل القديم بعد clear() وكتابة أقصر
        let mut zeroized = FixedBuf::<8>::new();
        assert_eq!(zeroized.push_slice(b"SECRET99"), Ok(()));
        zeroized.clear();
        assert_eq!(zeroized.push_slice(b"ok"), Ok(()));
        zeroized.clear_zeroize();
        assert!(zeroized.is_empty());
        assert_eq!(zeroized, FixedBuf::<8>::new());
        assert_eq!(zeroized.data, [0; 8]);
    }

    #[test]
    fn fixed_str_guarantees_valid_utf8_and_atomic_writes() {
        let mut text = FixedStr::<16>::new();
        assert!(text.is_empty());
        assert_eq!(text.capacity(), 16);
        assert_eq!(text.as_str(), "");

        write!(&mut text, "cpu={} ", 0).unwrap();
        assert_eq!(text.push_char('✓'), Ok(()));
        assert_eq!(text.push_char('🦀'), Ok(())); // '🦀' = 4 بايت UTF-8
        assert_eq!(text.as_str(), "cpu=0 ✓🦀");
        assert_eq!(text.as_ref(), "cpu=0 ✓🦀");

        let mut err_msg = FixedStr::<64>::new();
        write!(&mut err_msg, "{BufFull}").unwrap();
        assert_eq!(err_msg.as_str(), "المخزن الثابت ممتلئ");

        // حرف متعدد البايتات لا يُكتب جزئيًا عند عدم كفاية المساحة (3 بايت و4 بايت UTF-8)
        let mut small = FixedStr::<2>::default();
        assert_eq!(small.push_char('✓'), Err(BufFull));
        assert!(small.is_empty());
        let mut small3 = FixedStr::<3>::new();
        assert_eq!(small3.push_char('🦀'), Err(BufFull)); // '🦀' = 4 بايت
        assert!(small3.is_empty());
        assert_eq!(small3.as_str(), "");
        assert_eq!(small.push_str("ok"), Ok(()));
        assert_eq!(small.as_str(), "ok");
        assert_eq!(small.push_str("!"), Err(BufFull));
        assert_eq!(small.as_str(), "ok");

        small.clear();
        assert!(small.is_empty());
        assert_eq!(small.as_str(), "");
        let fresh_empty = FixedStr::<2>::new();
        assert_eq!(small, fresh_empty);
        assert_eq!(small, *"");
        assert_eq!(hash_of(&small), hash_of(&fresh_empty));
        let cleared_dbg = format!("{small:?}");
        assert_eq!(cleared_dbg, format!("{fresh_empty:?}"));
        assert!(!cleared_dbg.contains("ok"));

        assert_eq!(small.push_str("a"), Ok(()));
        let mut fresh_a = FixedStr::<2>::new();
        assert_eq!(fresh_a.push_str("a"), Ok(()));
        assert_eq!(small, fresh_a);
        assert_eq!(small, *"a");
        assert_eq!(hash_of(&small), hash_of(&fresh_a));
        let a_dbg = format!("{small:?}");
        assert_eq!(a_dbg, format!("{fresh_a:?}"));
        assert!(!a_dbg.contains('k'));

        let mut zero = FixedStr::<0>::new();
        assert_eq!(zero.push_str("x"), Err(BufFull));
        assert_eq!(zero.push_str(""), Ok(()));
        assert!(write!(&mut zero, "x").is_err());
        assert!(write!(&mut zero, "").is_ok());
        assert_eq!(zero.as_str(), "");
        zero.clear_zeroize();
        assert!(zero.is_empty());

        // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] بما في ذلك الذيل القديم بعد clear() وكتابة أقصر
        let mut zeroized = FixedStr::<8>::new();
        assert_eq!(zeroized.push_str("SECRET99"), Ok(()));
        zeroized.clear();
        assert_eq!(zeroized.push_str("ok"), Ok(()));
        zeroized.clear_zeroize();
        assert!(zeroized.is_empty());
        assert_eq!(zeroized, FixedStr::<8>::new());
        assert_eq!(zeroized.buf.data, [0; 8]);
    }
}
