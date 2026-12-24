//! الدرس 10.1: مخزن بايتات ثابت السعة (`FixedBuf<N>`) ومخزن نصي مضمون UTF-8 (`FixedStr<N>`)
//! على المكدس لبيئات `#![no_std]` بلا مخصّص Heap.

use core::error::Error;
use core::fmt::{self, Write};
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// مخزن نصي ثابت السعة على المكدس يقبل كتابات UTF-8 صالحة فقط ويوفر [`as_str`](Self::as_str) بلا فشل.
#[derive(Debug, Clone, PartialEq, Eq)]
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(text.as_str(), "cpu=0 ✓");
        assert_eq!(text.as_ref(), "cpu=0 ✓");

        // حرف متعدد البايتات لا يُكتب جزئيًا عند عدم كفاية المساحة
        let mut small = FixedStr::<2>::default();
        assert_eq!(small.push_char('✓'), Err(BufFull)); // '✓' = 3 بايت
        assert!(small.is_empty());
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
    }
}
