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
