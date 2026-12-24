//! الدرس 10.1: مخزن بايتات ثابت السعة (`FixedBuf<N>`) ومخزن نصي مضمون UTF-8 (`FixedStr<N>`)
//! على المكدس لبيئات `#![no_std]` بلا مخصّص Heap.

use core::error::Error;
use core::fmt::{self, Write};
use core::hash::{Hash, Hasher};
use core::str::Utf8Error;

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

impl fmt::Display for BufFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("المخزن الثابت ممتلئ")
    }
}

impl Error for BufFull {}

/// مخزن بايتات ثابت السعة على المكدس يدعم التنسيق عبر `core::fmt::Write` دون أي تخصيص Heap.
///
/// لأن [`FixedBuf`] يقبل بايتات خامًا عبر [`push_byte`](Self::push_byte) و[`push_slice`](Self::push_slice)،
/// فإنه يعرض القراءة النصية عبر [`try_as_str`](Self::try_as_str) بشكل صريح (`Result<&str, Utf8Error>`)
/// بدل إخفاء أخطاء UTF-8 كسلسلة فارغة. وللنصوص المضمونة UTF-8 استخدم [`FixedStr`].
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

    /// يفرّغ المخزن لإعادة استخدامه دون إعادة تخصيص.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// يفرّغ المخزن مع تصفير كامل مصفوفة التخزين الخلفية `[u8; N]` (بما في ذلك أي ذيل قديم بعد [`clear`](Self::clear))
    /// قبل إعادة ضبط الطول إلى الصفر.
    ///
    /// **تنبيه أمني (DSE):** لأن وحدة `fixed_buf` تُترجم تحت `#[forbid(unsafe_code)]`، فإن `self.data.fill(0)`
    /// عملية كتابة غير متطايرة (`non-volatile`) ولا تضمن منع **حذف المخازن الميتة (`Dead Store Elimination`)**
    /// من قِبل محسّن LLVM (مثلًا قبل إسقاط القيمة مباشرةً). لمسح الأسرار التشفيرية في الإنتاج استخدم حزمة
    /// `zeroize` أو `core::ptr::write_volatile` مع `core::sync::atomic::compiler_fence`.
    pub fn clear_zeroize(&mut self) {
        self.data.fill(0);
        self.len = 0;
    }

    /// يضيف بايتًا واحدًا أو يعيد `Err(BufFull)` عند الامتلاء.
    pub fn push_byte(&mut self, byte: u8) -> Result<(), BufFull> {
        if self.len >= N {
            return Err(BufFull);
        }
        self.data[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    /// ينسخ شريحة بايتات بالكامل أو يرفضها بـ `Err(BufFull)` دون كتابة جزئية.
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), BufFull> {
        if bytes.len() > self.remaining() {
            return Err(BufFull);
        }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }

    /// يعيد شريحة البايتات المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.len]
    }

    /// يتحقّق صراحةً من صلاحية المحتوى كـ UTF-8 ويعيد `Err(Utf8Error)` عند وجود بايتات غير صالحة.
    pub fn try_as_str(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(self.as_bytes())
    }
}

impl<const N: usize> Default for FixedBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_slice(s.as_bytes()).map_err(|_| fmt::Error)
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

    /// يفرّغ المخزن مع تصفير كامل مصفوفة التخزين الخلفية `[u8; N]` (بما في ذلك أي ذيل قديم بعد [`clear`](Self::clear))
    /// قبل إعادة ضبط الطول إلى الصفر.
    ///
    /// **تنبيه أمني (DSE):** لأن وحدة `fixed_buf` تُترجم تحت `#[forbid(unsafe_code)]`، فإن التفويض إلى
    /// [`FixedBuf::clear_zeroize`] يستخدم كتابة غير متطايرة (`.fill(0)`) وليست محصّنة ضد **حذف المخازن الميتة
    /// (`Dead Store Elimination`)** من قِبل LLVM دون `zeroize` أو `core::ptr::write_volatile` مع `compiler_fence`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn formats_without_heap_allocation() {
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
    fn rejects_overflow_without_partial_write() {
        let mut buf = FixedBuf::<4>::new();
        assert!(write!(&mut buf, "ab").is_ok());
        assert!(write!(&mut buf, "cde").is_err());
        assert_eq!(buf.try_as_str(), Ok("ab"));
        assert_eq!(buf.len(), 2);

        assert!(write!(&mut buf, "cd").is_ok());
        assert_eq!(buf.try_as_str(), Ok("abcd"));
        assert_eq!(buf.remaining(), 0);
    }

    #[test]
    fn push_byte_and_clear_reuse_buffer() {
        let mut buf = FixedBuf::<2>::default();
        assert_eq!(buf.push_byte(0x10), Ok(()));
        assert_eq!(buf.push_byte(0x20), Ok(()));
        assert_eq!(buf.push_byte(0x30), Err(BufFull));
        assert_eq!(buf.as_bytes(), &[0x10, 0x20]);

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.remaining(), 2);
        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.try_as_str(), Ok("ok"));
    }

    #[test]
    fn try_as_str_surfaces_invalid_utf8_explicitly() {
        let mut buf = FixedBuf::<8>::new();
        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.push_byte(0xFF), Ok(()));
        assert_eq!(buf.push_byte(0xFE), Ok(()));

        let err = buf.try_as_str().unwrap_err();
        assert_eq!(err.valid_up_to(), 2);
        assert_eq!(buf.as_bytes(), &[b'o', b'k', 0xFF, 0xFE]);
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

        // حرف متعدد البايتات لا يُكتب جزئيًا عند عدم كفاية المساحة (3 بايت و4 بايت UTF-8)
        let mut small = FixedStr::<2>::default();
        assert_eq!(small.push_char('✓'), Err(BufFull)); // '✓' = 3 بايت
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
    }

    #[test]
    fn zero_capacity_buffers_never_panic() {
        let mut buf = FixedBuf::<0>::new();
        assert_eq!(buf.push_byte(1), Err(BufFull));
        assert!(write!(&mut buf, "x").is_err());
        assert!(write!(&mut buf, "").is_ok());
        assert_eq!(buf.try_as_str(), Ok(""));

        let mut text = FixedStr::<0>::new();
        assert_eq!(text.push_str("x"), Err(BufFull));
        assert_eq!(text.push_str(""), Ok(()));
        assert!(write!(&mut text, "x").is_err());
        assert!(write!(&mut text, "").is_ok());
        assert_eq!(text.as_str(), "");

        let fresh_buf = FixedBuf::<0>::new();
        buf.clear();
        buf.clear_zeroize();
        assert_eq!(buf, fresh_buf);
        assert_eq!(buf, b""[..]);
        assert_eq!(hash_of(&buf), hash_of(&fresh_buf));
        assert_eq!(format!("{buf:?}"), "FixedBuf([])");

        let fresh_text = FixedStr::<0>::new();
        text.clear();
        text.clear_zeroize();
        assert_eq!(text, fresh_text);
        assert_eq!(text, *"");
        assert_eq!(hash_of(&text), hash_of(&fresh_text));
        assert_eq!(format!("{text:?}"), "FixedStr(\"\")");
    }

    #[test]
    fn fixed_buf_equality_hash_and_debug_ignore_stale_tail_after_clear() {
        let mut cleared = FixedBuf::<8>::new();
        cleared.push_slice(b"SECRET99").unwrap();
        cleared.clear();

        let fresh = FixedBuf::<8>::new();
        assert_eq!(cleared, fresh);
        assert_eq!(cleared, b""[..]);
        assert_eq!(hash_of(&cleared), hash_of(&fresh));
        let cleared_dbg = format!("{cleared:?}");
        assert_eq!(cleared_dbg, format!("{fresh:?}"));
        assert_eq!(cleared_dbg, "FixedBuf([])");
        assert!(!cleared_dbg.contains(&b'S'.to_string()));

        // كتابة أقصر فوق ذيل قديم لا تغيّر المساواة ولا التجزئة ولا مخرجات Debug
        cleared.push_slice(b"ok").unwrap();
        let mut fresh_ok = FixedBuf::<8>::new();
        fresh_ok.push_slice(b"ok").unwrap();
        assert_eq!(cleared, fresh_ok);
        assert_eq!(cleared, b"ok"[..]);
        assert_eq!(hash_of(&cleared), hash_of(&fresh_ok));
        let ok_dbg = format!("{cleared:?}");
        assert_eq!(ok_dbg, format!("{fresh_ok:?}"));
        assert_eq!(ok_dbg, "FixedBuf([111, 107])");
        assert!(!ok_dbg.contains(&b'C'.to_string()));
        assert!(!ok_dbg.contains(&b'9'.to_string()));

        // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] بما في ذلك الذيل القديم بعد clear() وكتابة أقصر
        let mut zeroized = FixedBuf::<8>::new();
        zeroized.push_slice(b"SECRET99").unwrap();
        zeroized.clear();
        zeroized.push_slice(b"ok").unwrap();
        zeroized.clear_zeroize();
        assert!(zeroized.is_empty());
        assert_eq!(zeroized, fresh);
        assert_eq!(zeroized.data, [0; 8]);
    }

    #[test]
    fn fixed_str_equality_hash_and_debug_ignore_stale_tail_after_clear() {
        let mut cleared = FixedStr::<8>::new();
        cleared.push_str("SECRET99").unwrap();
        cleared.clear();

        let fresh = FixedStr::<8>::new();
        assert_eq!(cleared, fresh);
        assert_eq!(cleared, *"");
        assert_eq!(hash_of(&cleared), hash_of(&fresh));
        let cleared_dbg = format!("{cleared:?}");
        assert_eq!(cleared_dbg, format!("{fresh:?}"));
        assert_eq!(cleared_dbg, "FixedStr(\"\")");
        assert!(!cleared_dbg.contains("SECRET"));

        // كتابة أقصر فوق ذيل قديم لا تغيّر المساواة ولا التجزئة ولا مخرجات Debug
        cleared.push_str("ok").unwrap();
        let mut fresh_ok = FixedStr::<8>::new();
        fresh_ok.push_str("ok").unwrap();
        assert_eq!(cleared, fresh_ok);
        assert_eq!(cleared, *"ok");
        assert_eq!(hash_of(&cleared), hash_of(&fresh_ok));
        let ok_dbg = format!("{cleared:?}");
        assert_eq!(ok_dbg, format!("{fresh_ok:?}"));
        assert_eq!(ok_dbg, "FixedStr(\"ok\")");
        assert!(!ok_dbg.contains("CRET"));

        // clear_zeroize يصفّر كامل مصفوفة التخزين [u8; N] بما في ذلك الذيل القديم بعد clear() وكتابة أقصر
        let mut zeroized = FixedStr::<8>::new();
        zeroized.push_str("SECRET99").unwrap();
        zeroized.clear();
        zeroized.push_str("ok").unwrap();
        zeroized.clear_zeroize();
        assert!(zeroized.is_empty());
        assert_eq!(zeroized, fresh);
        assert_eq!(zeroized.buf.data, [0; 8]);
    }

    #[test]
    fn fixed_buf_debug_formats_invalid_utf8_safely() {
        let mut buf = FixedBuf::<8>::new();
        buf.push_slice(&[b'o', b'k', 0xFF, 0xFE]).unwrap();
        assert!(buf.try_as_str().is_err());
        assert_eq!(format!("{buf:?}"), "FixedBuf([111, 107, 255, 254])");
    }
}
