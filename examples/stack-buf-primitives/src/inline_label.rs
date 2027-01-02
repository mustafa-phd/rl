//! ملصق نصي `UTF-8` مضغوط وثابت السعة على المكدّس (`InlineLabel`, `Copy`)
//! بصفر تخصيصات كومة وبلا أي شيفرة `unsafe` لتضمين الحقول غير الموثوقة في أخطاء ما قبل المصادقة.

use core::fmt;

/// السعة المضمَّنة بالبايت لملصق تشخيصي مضغوط على المكدّس داخل [`InlineLabel`].
pub const INLINE_LABEL_CAP: usize = 48;

/// ملصق نصي `UTF-8` مضغوط وثابت السعة على المكدّس (`Copy`) لتضمين أسماء الحقول أو الترويسات
/// أو المعرّفات غير الموثوقة داخل أنواع الأخطاء بصفر تخصيصات كومة
/// (مقاوم لهجمات استنزاف الكومة عبر مسارات الرفض قبل المصادقة).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InlineLabel {
    buf: [u8; INLINE_LABEL_CAP],
    len: u8,
    truncated: bool,
}

impl InlineLabel {
    /// ينشئ ملصقًا فارغًا بصفر تخصيصات.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; INLINE_LABEL_CAP],
            len: 0,
            truncated: false,
        }
    }

    /// ينسخ شريحة `UTF-8` إلى المخزن المضمَّن على المكدّس مع قصّ آمن على حدود المحارف
    /// (`floor_char_boundary`) إذا تجاوز الطول 48 بايت دون أي تخصيص كومة.
    #[inline]
    pub fn from_str_trunc(s: &str) -> Self {
        let mut buf = [0u8; INLINE_LABEL_CAP];
        let (copy_len, truncated) = if s.len() <= INLINE_LABEL_CAP {
            (s.len(), false)
        } else {
            (s.floor_char_boundary(INLINE_LABEL_CAP), true)
        };
        if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), s.as_bytes().get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        Self {
            buf,
            len: copy_len as u8,
            truncated,
        }
    }

    /// ينسخ شريحة `UTF-8` مع تحويل أحرف ASCII الكبيرة إلى صغيرة على المكدّس بصفر تخصيصات كومة
    /// مع قصّ آمن على حدود `UTF-8` إذا تجاوز الطول 48 بايت.
    #[inline]
    pub fn from_ascii_lowercase_trunc(s: &str) -> Self {
        let mut label = Self::from_str_trunc(s);
        if let Some(active) = label.buf.get_mut(..label.len as usize) {
            active.make_ascii_lowercase();
        }
        label
    }

    /// يبني ملصقًا مؤهَّلًا بصيغة `"{prefix}{sep}{suffix}"` على المكدّس بصفر تخصيصات كومة
    /// (بديل مباشر لـ `format!("{type_name}.{field_name}")` في مسارات الرفض).
    #[inline]
    pub fn from_qualified(prefix: &str, sep: char, suffix: &str) -> Self {
        let mut buf = [0u8; INLINE_LABEL_CAP];
        let mut pos = 0usize;
        let mut truncated = false;

        let prefix_fit = if prefix.len() <= INLINE_LABEL_CAP {
            prefix.len()
        } else {
            truncated = true;
            prefix.floor_char_boundary(INLINE_LABEL_CAP)
        };
        if let (Some(dst), Some(src)) = (
            buf.get_mut(..prefix_fit),
            prefix.as_bytes().get(..prefix_fit),
        ) {
            dst.copy_from_slice(src);
        }
        pos += prefix_fit;

        if !truncated {
            let mut sep_bytes = [0u8; 4];
            let sep_str = sep.encode_utf8(&mut sep_bytes);
            if pos + sep_str.len() <= INLINE_LABEL_CAP {
                if let Some(dst) = buf.get_mut(pos..pos + sep_str.len()) {
                    dst.copy_from_slice(sep_str.as_bytes());
                }
                pos += sep_str.len();

                let rem = INLINE_LABEL_CAP - pos;
                let suffix_fit = if suffix.len() <= rem {
                    suffix.len()
                } else {
                    truncated = true;
                    suffix.floor_char_boundary(rem)
                };
                if let (Some(dst), Some(src)) = (
                    buf.get_mut(pos..pos + suffix_fit),
                    suffix.as_bytes().get(..suffix_fit),
                ) {
                    dst.copy_from_slice(src);
                }
                pos += suffix_fit;
            } else {
                truncated = true;
            }
        }

        Self {
            buf,
            len: pos as u8,
            truncated,
        }
    }

    /// يجمع شرائح نصية متتالية بفاصل `sep` داخل المخزن المضمَّن على المكدّس بصفر تخصيصات كومة
    /// مع قصّ آمن على حدود `UTF-8` إذا تجاوز الناتج 48 بايت.
    #[inline]
    pub fn from_joined<S: AsRef<str>>(parts: &[S], sep: &str) -> Self {
        let mut buf = [0u8; INLINE_LABEL_CAP];
        let mut pos = 0usize;
        let mut truncated = false;

        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 && !sep.is_empty() {
                let rem = INLINE_LABEL_CAP - pos;
                if sep.len() <= rem {
                    if let Some(dst) = buf.get_mut(pos..pos + sep.len()) {
                        dst.copy_from_slice(sep.as_bytes());
                    }
                    pos += sep.len();
                } else {
                    truncated = true;
                    break;
                }
            }
            let s = part.as_ref();
            let rem = INLINE_LABEL_CAP - pos;
            if s.len() <= rem {
                if let Some(dst) = buf.get_mut(pos..pos + s.len()) {
                    dst.copy_from_slice(s.as_bytes());
                }
                pos += s.len();
            } else {
                let fit = s.floor_char_boundary(rem);
                if let (Some(dst), Some(src)) =
                    (buf.get_mut(pos..pos + fit), s.as_bytes().get(..fit))
                {
                    dst.copy_from_slice(src);
                }
                pos += fit;
                truncated = true;
                break;
            }
        }

        Self {
            buf,
            len: pos as u8,
            truncated,
        }
    }

    /// يعيد الشريحة النصية المخزَّنة داخل المخزن المضمَّن.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..self.len as usize)
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }

    /// يعيد `true` إذا تم قصّ النص الأصلي ليتناسب مع السعة المضمَّنة (48 بايت).
    #[inline]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl Default for InlineLabel {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl From<&str> for InlineLabel {
    #[inline]
    fn from(value: &str) -> Self {
        Self::from_str_trunc(value)
    }
}

impl AsRef<str> for InlineLabel {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for InlineLabel {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        !self.truncated && self.as_str() == *other
    }
}

impl PartialEq<str> for InlineLabel {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        !self.truncated && self.as_str() == other
    }
}

impl fmt::Display for InlineLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())?;
        if self.truncated {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl fmt::Debug for InlineLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.truncated {
            f.write_str("\"")?;
            for ch in self.as_str().chars() {
                if ch == '\'' {
                    f.write_str("'")?;
                } else {
                    fmt::Display::fmt(&ch.escape_debug(), f)?;
                }
            }
            f.write_str("...\"")
        } else {
            fmt::Debug::fmt(self.as_str(), f)
        }
    }
}

#[cfg(test)]
#[path = "inline_label_tests.rs"]
mod tests;
