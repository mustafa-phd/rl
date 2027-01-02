//! أدوات فحص وتنسيق المعرّفات صفرية التخصيص على المكدس (`StackIdentBuf`).
//!
//! متى تستخدم كل دالة مساعدة؟
//! - `with_raw_ident`: لتمرير النص الخام للمعرّف (مع الحفاظ على `r#`) إلى دالة فحص مؤقتة دون تخصيص.
//! - `with_stripped_ident`: لتمرير اسم المعرّف بعد تجريد بادئة `r#` إلى دالة فحص مؤقتة دون تخصيص.
//! - `ident_eq_raw` / `ident_in_raw`: لمقارنة المعرّف (بعد تجريد `r#`) بنص أو قائمة نصوص دون تخصيص.
//! - `ident_in_string_set`: للتحقق من وجود المعرّف الخام داخل `&HashSet<String>` دون تخصيص.
//! - `push_ident` / `push_stripped_ident`: لإلحاق المعرّف مباشرةً داخل `&mut String` عبر `fmt::Write` دون سلسلة وسيطة.
//! - `ident_to_owned` / `ident_to_owned_stripped`: فقط عند الحاجة الحقيقية لامتلاك `String` طويلة الأمد (حقل بنية أو مفتاح خريطة/مجموعة).

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::hash::BuildHasher;

use super::strip_raw_ident_str;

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
        std::str::from_utf8(self.buf.get(..self.len)?).ok()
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
        let Some(dest) = self.buf.get_mut(self.len..end) else {
            self.overflow = true;
            return Ok(());
        };
        dest.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// يمرّر النص الخام لـ `syn::Ident` (مع الحفاظ على بادئة `r#` إن وُجدت) إلى الدالة `f`
/// دون تخصيص على الكومة للمعرّفات التي لا تتجاوز 128 بايت، مع تراجع آمن إلى سلسلة مملوكة عند التجاوز.
pub fn with_raw_ident<R>(ident: &syn::Ident, f: impl FnOnce(&str) -> R) -> R {
    let buf = StackIdentBuf::format_ident(ident);
    if let Some(raw) = buf.as_raw_str() {
        f(raw)
    } else {
        let owned = ident_to_owned(ident);
        f(&owned)
    }
}

/// يمرّر اسم `syn::Ident` (بعد تجريد بادئة `r#`) إلى الدالة `f` دون تخصيص على الكومة
/// للمعرّفات التي لا تتجاوز 128 بايت، مع تراجع آمن إلى سلسلة مملوكة عند التجاوز.
pub fn with_stripped_ident<R>(ident: &syn::Ident, f: impl FnOnce(&str) -> R) -> R {
    let buf = StackIdentBuf::format_ident(ident);
    if let Some(stripped) = buf.as_stripped_str() {
        f(stripped)
    } else {
        let owned = ident_to_owned_stripped(ident);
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

/// يتحقق مما إذا كان النص الخام لـ `syn::Ident` موجودًا في `set` عبر فحص على المكدس دون تخصيص.
#[must_use]
pub fn ident_in_string_set<S: BuildHasher>(ident: &syn::Ident, set: &HashSet<String, S>) -> bool {
    with_raw_ident(ident, |raw| set.contains(raw))
}

/// يتحقق مما إذا كان اسم `syn::Ident` (بعد تجريد بادئة `r#`) موجودًا في `set` عبر فحص على المكدس دون تخصيص.
#[must_use]
pub fn ident_in_stripped_string_set<S: BuildHasher>(
    ident: &syn::Ident,
    set: &HashSet<String, S>,
) -> bool {
    with_stripped_ident(ident, |stripped| set.contains(stripped))
}

/// يُلحق النص الخام لـ `syn::Ident` مباشرةً داخل `out` عبر `fmt::Write` دون تخصيص سلسلة وسيطة.
pub fn push_ident(ident: &syn::Ident, out: &mut String) {
    let _ = write!(out, "{ident}");
}

/// يُلحق اسم `syn::Ident` بعد تجريد بادئة `r#` مباشرةً داخل `out` عبر `StackIdentBuf`
/// دون تخصيص سلسلة وسيطة للمعرّفات التي لا تتجاوز 128 بايت.
pub fn push_stripped_ident(ident: &syn::Ident, out: &mut String) {
    with_stripped_ident(ident, |stripped| out.push_str(stripped));
}

/// يحوّل `syn::Ident` إلى `String` مملوكة (بالنص الخام مع الحفاظ على `r#`).
///
/// استخدم هذه الدالة الصريحة فقط عندما يلزم تخزين سلسلة مملوكة طويلة الأمد في بنية أو مفتاح خريطة.
#[must_use]
pub fn ident_to_owned(ident: &syn::Ident) -> String {
    ident.to_string()
}

/// يحوّل `syn::Ident` إلى `String` مملوكة بعد تجريد بادئة `r#`.
///
/// استخدم هذه الدالة الصريحة فقط عندما يلزم تخزين سلسلة مملوكة طويلة الأمد بعد تجريد `r#`.
#[must_use]
pub fn ident_to_owned_stripped(ident: &syn::Ident) -> String {
    let mut raw = ident.to_string();
    if raw.starts_with("r#") {
        raw.drain(..2);
    }
    raw
}
