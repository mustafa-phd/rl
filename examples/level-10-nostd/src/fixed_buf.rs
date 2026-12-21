//! الدرس 10.1: مخزن ثابت السعة على المكدس (`FixedBuf<N>`) لبيئات `#![no_std]` بلا مخصّص Heap.

use core::fmt::{self, Write};

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

/// مخزن بايتات ثابت السعة على المكدس يدعم التنسيق عبر `core::fmt::Write` دون أي تخصيص Heap.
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

    /// يعيد المحتوى كـ `&str` صالح لـ UTF-8 (أو سلسلة فارغة إذا كُتبت بايتات خام غير نصية).
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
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
        assert_eq!(buf.as_str(), "boot: cpu=0 ok");
        assert_eq!(buf.len(), 14);
        assert_eq!(buf.remaining(), 18);
    }

    #[test]
    fn rejects_overflow_without_partial_write() {
        let mut buf = FixedBuf::<4>::new();
        assert!(write!(&mut buf, "ab").is_ok());
        assert!(write!(&mut buf, "cde").is_err());
        assert_eq!(buf.as_str(), "ab");
        assert_eq!(buf.len(), 2);

        assert!(write!(&mut buf, "cd").is_ok());
        assert_eq!(buf.as_str(), "abcd");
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
        assert_eq!(buf.as_str(), "ok");
    }

    #[test]
    fn zero_capacity_buffer_never_panics() {
        let mut buf = FixedBuf::<0>::new();
        assert_eq!(buf.push_byte(1), Err(BufFull));
        assert!(write!(&mut buf, "x").is_err());
        assert!(write!(&mut buf, "").is_ok());
        assert_eq!(buf.as_str(), "");
    }
}
