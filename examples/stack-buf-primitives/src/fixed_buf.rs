use core::fmt::{self, Write};
use core::hash::{Hash, Hasher};
use core::str::Utf8Error;

use crate::{BufFull, volatile_zeroize};

/// مخزن بايتات ثابت السعة على المكدّس يدعم التنسيق عبر `core::fmt::Write` دون أي تخصيص Heap.
///
/// لأن [`FixedBuf`] يقبل بايتات خامًا عبر [`push_byte`](Self::push_byte) و[`push_slice`](Self::push_slice)،
/// فإنه يعرض القراءة النصية عبر [`try_as_str`](Self::try_as_str) بشكل صريح (`Result<&str, Utf8Error>`)
/// بدل إخفاء أخطاء UTF-8 كسلسلة فارغة. وللنصوص المضمونة UTF-8 استخدم [`FixedStr`](crate::FixedStr).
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

    /// يصفّر كامل مصفوفة التخزين الخلفية `[0..N]` عبر [`volatile_zeroize`] (بما في ذلك أي ذيل قديم
    /// متبقٍّ بعد [`clear`](Self::clear)) ثم يعيد ضبط الطول إلى الصفر.
    pub fn clear_zeroize(&mut self) {
        volatile_zeroize(&mut self.data);
        self.len = 0;
    }

    /// يقصّر المخزن إلى الطول `len` (إن كان أصغر من الطول الحالي) مع تصفير الذيل المقطوع
    /// عبر [`volatile_zeroize`].
    pub fn truncate_zeroize(&mut self, len: usize) {
        if let Some(tail) = self.data.get_mut(len..self.len) {
            volatile_zeroize(tail);
            self.len = len;
        }
    }

    /// يضيف بايتًا واحدًا أو يعيد `Err(BufFull)` عند الامتلاء.
    pub fn push_byte(&mut self, byte: u8) -> Result<(), BufFull> {
        let Some(slot) = self.data.get_mut(self.len) else {
            return Err(BufFull);
        };
        *slot = byte;
        self.len += 1;
        Ok(())
    }

    /// ينسخ شريحة بايتات بالكامل أو يرفضها بـ `Err(BufFull)` دون كتابة جزئية.
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), BufFull> {
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return Err(BufFull);
        };
        let Some(dst) = self.data.get_mut(self.len..end) else {
            return Err(BufFull);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    /// يعيد شريحة البايتات المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&self.data)
    }

    /// يعيد شريحة قابلة للتعديل للبايتات المكتوبة حاليًا.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.data.split_at_mut(self.len.min(N)).0
    }

    /// يتحقّق صراحةً من صلاحية المحتوى كـ UTF-8 ويعيد `Err(Utf8Error)` عند وجود بايتات غير صالحة.
    pub fn try_as_str(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(self.as_bytes())
    }

    #[cfg(test)]
    pub(crate) fn backing_data(&self) -> &[u8; N] {
        &self.data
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
