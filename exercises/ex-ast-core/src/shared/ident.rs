//! مقارنات المعرّفات صفرية التخصيص على المكدس (`ident_eq_raw` و`ident_in_raw`).

use std::fmt::{self, Write as _};

use super::{strip_raw_ident, strip_raw_ident_str};

const STACK_IDENT_CAP: usize = 128;

/// مخزن مؤقت ثابت على المكدس لتنسيق `syn::Ident` ومقارنته دون أي تخصيص على الكومة.
#[derive(Clone, Copy)]
pub struct StackIdentBuf {
    buf: [u8; STACK_IDENT_CAP],
    len: usize,
    overflow: bool,
}

impl StackIdentBuf {
    /// ينشئ مخزنًا مؤقتًا فارغًا على المكدس.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; STACK_IDENT_CAP],
            len: 0,
            overflow: false,
        }
    }

    /// ينسّق `syn::Ident` داخل مخزن المكدس دون تخصيص على الكومة.
    #[must_use]
    pub fn format_ident(ident: &syn::Ident) -> Self {
        let mut this = Self::empty();
        let _ = write!(this, "{ident}");
        this
    }

    /// يعيد النص الخام المنسَّق إن لم يتجاوز السعة (128 بايت).
    #[must_use]
    pub fn as_raw_str(&self) -> Option<&str> {
        if self.overflow {
            return None;
        }
        std::str::from_utf8(&self.buf[..self.len]).ok()
    }

    /// يعيد النص المنسَّق بعد تجريد بادئة `r#` إن لم يتجاوز السعة (128 بايت).
    #[must_use]
    pub fn as_stripped_str(&self) -> Option<&str> {
        self.as_raw_str().map(strip_raw_ident_str)
    }
}

impl fmt::Write for StackIdentBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.overflow {
            return Ok(());
        }
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            self.overflow = true;
            return Ok(());
        };
        if end > STACK_IDENT_CAP {
            self.overflow = true;
            return Ok(());
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// يمرّر اسم `syn::Ident` (بعد تجريد بادئة `r#`) إلى الدالة `f` دون تخصيص على الكومة
/// للمعرّفات التي لا تتجاوز 128 بايت، مع تراجع آمن إلى سلسلة مملوكة عند التجاوز.
pub fn with_stripped_ident<R>(ident: &syn::Ident, f: impl FnOnce(&str) -> R) -> R {
    let buf = StackIdentBuf::format_ident(ident);
    if let Some(stripped) = buf.as_stripped_str() {
        f(stripped)
    } else {
        let owned = strip_raw_ident(ident);
        f(&owned)
    }
}

/// يقارن `syn::Ident` بنص هدف بعد تجريد بادئة `r#` باستخدام مخزن مكدسي سعة 128 بايت دون تخصيص.
#[must_use]
pub fn ident_eq_raw(ident: &syn::Ident, target: &str) -> bool {
    let target = strip_raw_ident_str(target);
    with_stripped_ident(ident, |stripped| stripped == target)
}

/// يتحقق مما إذا كان `syn::Ident` (بعد تجريد بادئة `r#`) يطابق أحد النصوص في `targets` دون تخصيص.
#[must_use]
pub fn ident_in_raw(ident: &syn::Ident, targets: &[&str]) -> bool {
    with_stripped_ident(ident, |stripped| {
        targets.iter().any(|&t| stripped == strip_raw_ident_str(t))
    })
}
