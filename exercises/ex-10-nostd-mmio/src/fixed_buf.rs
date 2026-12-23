//! التمرين 1 (درس 10.1): مخزن ثابت السعة على المكدس (`FixedBuf<N>`) في `#![no_std]`.

use core::fmt::{self, Write};

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!` أو تخصيص Heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

/// مخزن بايتات ثابت السعة على المكدس بديل عن `String`/`Vec` في بيئات `#![no_std]`.
///
/// الثابت الأساسي: `self.len <= N` دائمًا، وأي عملية كتابة تتجاوز المساحة المتبقية
/// يجب أن تُرفض بالكامل دون كتابة جزئية ودون فيضان حسابي (`N - self.len`).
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

    /// يعيد شريحة البايتات المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.len]
    }

    /// يعيد المحتوى كـ `&str` صالح لـ UTF-8 (أو سلسلة فارغة عند وجود بايتات غير نصية).
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// أضف بايتًا واحدًا إلى المخزن أو أعد `Err(BufFull)` عند الامتلاء (`self.len >= N`).
    #[allow(unused_variables)]
    pub fn push_byte(&mut self, byte: u8) -> Result<(), BufFull> {
        todo!("تحقق من self.len >= N ثم اكتب البايت وزد self.len بمقدار 1")
    }

    /// انسخ شريحة `bytes` بالكامل أو ارفضها بـ `Err(BufFull)` دون كتابة جزئية.
    ///
    /// تلميح: تحقّق من `bytes.len() > self.remaining()` (وليس `self.len + bytes.len() > N`)
    /// لتفادي فيضان `usize`، ثم استخدم `copy_from_slice` وزد `self.len`.
    #[allow(unused_variables)]
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), BufFull> {
        todo!("تحقق من السعة المتبقية دون فيضان ثم انسخ الشريحة بالكامل")
    }

    /// فرّغ المخزن لإعادة استخدامه (`self.len = 0`) دون إعادة تخصيص.
    pub fn clear(&mut self) {
        // ثابت مكسور عمدًا: لا يعيد self.len إلى الصفر!
        // أصلحه بتصفير self.len.
    }
}

impl<const N: usize> Default for FixedBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    /// طبّق التنسيق النصي لـ `write!` عبر تفويض `self.push_slice(s.as_bytes())`
    /// وتحويل خطأ `BufFull` إلى `fmt::Error`.
    #[allow(unused_variables)]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        todo!("استدعِ self.push_slice(s.as_bytes()).map_err(|_| fmt::Error)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_buf_formats_without_heap_allocation() {
        let mut buf = FixedBuf::<32>::new();
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        assert_eq!(buf.remaining(), 32);

        write!(&mut buf, "boot: cpu={} ok", 0).unwrap();
        assert_eq!(buf.as_str(), "boot: cpu=0 ok");
        assert_eq!(buf.len(), 14);
        assert_eq!(buf.remaining(), 18);
    }

    #[test]
    fn fixed_buf_rejects_overflow_without_partial_write_and_reuses_on_clear() {
        let mut buf = FixedBuf::<4>::default();
        assert_eq!(buf.push_byte(b'a'), Ok(()));
        assert_eq!(buf.push_byte(b'b'), Ok(()));
        assert_eq!(buf.push_slice(b"cde"), Err(BufFull));
        assert_eq!(
            buf.as_str(),
            "ab",
            "يجب عدم حدوث كتابة جزئية عند تجاوز السعة"
        );
        assert!(write!(&mut buf, "cde").is_err());
        assert_eq!(buf.as_str(), "ab");

        assert!(write!(&mut buf, "cd").is_ok());
        assert_eq!(buf.as_str(), "abcd");
        assert_eq!(buf.push_byte(b'e'), Err(BufFull));

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.remaining(), 4);
        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.as_str(), "ok");

        let mut zero = FixedBuf::<0>::new();
        assert_eq!(zero.push_byte(1), Err(BufFull));
        assert!(write!(&mut zero, "x").is_err());
        assert!(write!(&mut zero, "").is_ok());
    }
}
