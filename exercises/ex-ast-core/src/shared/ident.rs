//! مقارنات المعرّفات صفرية التخصيص على المكدس (`ident_eq_raw` و`ident_in_raw`).

use std::fmt::{self, Write as _};

use super::strip_raw_ident;

const STACK_IDENT_CAP: usize = 128;

/// مخزن مؤقت ثابت على المكدس لتنسيق `syn::Ident` ومقارنته دون أي تخصيص على الكومة.
#[derive(Clone, Copy)]
pub(crate) struct StackIdentBuf {
    buf: [u8; STACK_IDENT_CAP],
    len: usize,
    overflow: bool,
}

impl StackIdentBuf {
    #[cfg(feature = "safety")]
    pub(crate) const fn empty() -> Self {
        Self {
            buf: [0u8; STACK_IDENT_CAP],
            len: 0,
            overflow: false,
        }
    }

    pub(crate) fn format_ident(ident: &syn::Ident) -> Self {
        let mut this = Self {
            buf: [0u8; STACK_IDENT_CAP],
            len: 0,
            overflow: false,
        };
        let _ = write!(this, "{ident}");
        this
    }

    pub(crate) fn as_stripped_str(&self) -> Option<&str> {
        if self.overflow {
            return None;
        }
        let s = std::str::from_utf8(&self.buf[..self.len]).ok()?;
        Some(s.strip_prefix("r#").unwrap_or(s))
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

/// يقارن `syn::Ident` بنص هدف بعد تجريد بادئة `r#` باستخدام مخزن مكدسي سعة 128 بايت دون تخصيص.
#[must_use]
pub fn ident_eq_raw(ident: &syn::Ident, target: &str) -> bool {
    let target = target.strip_prefix("r#").unwrap_or(target);
    let buf = StackIdentBuf::format_ident(ident);
    match buf.as_stripped_str() {
        Some(stripped) => stripped == target,
        None => strip_raw_ident(ident) == target,
    }
}

/// يتحقق مما إذا كان `syn::Ident` (بعد تجريد بادئة `r#`) يطابق أحد النصوص في `targets` دون تخصيص.
#[must_use]
pub fn ident_in_raw(ident: &syn::Ident, targets: &[&str]) -> bool {
    let buf = StackIdentBuf::format_ident(ident);
    match buf.as_stripped_str() {
        Some(stripped) => targets
            .iter()
            .any(|&t| stripped == t.strip_prefix("r#").unwrap_or(t)),
        None => {
            let owned = strip_raw_ident(ident);
            targets
                .iter()
                .any(|&t| owned == t.strip_prefix("r#").unwrap_or(t))
        }
    }
}
