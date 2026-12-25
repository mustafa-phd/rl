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
        buf[..copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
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
        label.buf[..label.len as usize].make_ascii_lowercase();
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
        buf[..prefix_fit].copy_from_slice(&prefix.as_bytes()[..prefix_fit]);
        pos += prefix_fit;

        if !truncated {
            let mut sep_bytes = [0u8; 4];
            let sep_str = sep.encode_utf8(&mut sep_bytes);
            if pos + sep_str.len() <= INLINE_LABEL_CAP {
                buf[pos..pos + sep_str.len()].copy_from_slice(sep_str.as_bytes());
                pos += sep_str.len();

                let rem = INLINE_LABEL_CAP - pos;
                let suffix_fit = if suffix.len() <= rem {
                    suffix.len()
                } else {
                    truncated = true;
                    suffix.floor_char_boundary(rem)
                };
                buf[pos..pos + suffix_fit].copy_from_slice(&suffix.as_bytes()[..suffix_fit]);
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
                    buf[pos..pos + sep.len()].copy_from_slice(sep.as_bytes());
                    pos += sep.len();
                } else {
                    truncated = true;
                    break;
                }
            }
            let s = part.as_ref();
            let rem = INLINE_LABEL_CAP - pos;
            if s.len() <= rem {
                buf[pos..pos + s.len()].copy_from_slice(s.as_bytes());
                pos += s.len();
            } else {
                let fit = s.floor_char_boundary(rem);
                buf[pos..pos + fit].copy_from_slice(&s.as_bytes()[..fit]);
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
        core::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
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
mod tests {
    use super::*;

    #[test]
    fn inline_label_handles_exact_qualified_joined_lowercase_and_utf8_truncation() {
        let exact = InlineLabel::from("FragA");
        assert_eq!(exact.as_str(), "FragA");
        assert!(!exact.is_truncated());
        assert_eq!(exact, "FragA");
        assert_eq!(exact.to_string(), "FragA");

        let lower = InlineLabel::from_ascii_lowercase_trunc("Grpc-Message");
        assert_eq!(lower, "grpc-message");
        assert!(!lower.is_truncated());

        let qualified = InlineLabel::from_qualified("User", '.', "ssn");
        assert_eq!(qualified, InlineLabel::from("User.ssn"));
        assert!(!qualified.is_truncated());
        assert_eq!(qualified.to_string(), "User.ssn");

        let joined = InlineLabel::from_joined(&["api-a", "api-b"], ",");
        assert_eq!(joined, "api-a,api-b");
        assert!(!joined.is_truncated());

        let empty_joined = InlineLabel::from_joined(&[] as &[&str], ", ");
        assert_eq!(empty_joined, "");
        assert!(!empty_joined.is_truncated());

        let long_utf8 = "مقطع_".repeat(20);
        let trunc = InlineLabel::from_str_trunc(&long_utf8);
        assert!(trunc.is_truncated());
        assert!(trunc.as_str().len() <= INLINE_LABEL_CAP);
        assert!(trunc.to_string().ends_with("..."));

        let long_qualified = InlineLabel::from_qualified(&"A".repeat(36), '.', &"B".repeat(20));
        assert!(long_qualified.is_truncated());
        assert_eq!(long_qualified.as_str().len(), INLINE_LABEL_CAP);
        assert!(long_qualified.as_str().starts_with(&"A".repeat(36)));
        assert!(long_qualified.as_str().contains('.'));
    }

    #[test]
    fn inline_label_debug_escapes_special_control_and_bidi_chars_when_truncated() {
        let prefix = "a\"b\\c\nd\re\tf\0g\x1bh'i\u{202E}j\u{200E}k\u{200F}l\u{061C}m\u{2066}n";
        assert!(prefix.len() <= INLINE_LABEL_CAP);

        let untrunc = InlineLabel::from_str_trunc(prefix);
        assert!(!untrunc.is_truncated());
        let untrunc_dbg = format!("{untrunc:?}");
        assert_eq!(untrunc_dbg, format!("{prefix:?}"));

        let long = format!("{prefix}{}", "Z".repeat(INLINE_LABEL_CAP));
        let trunc = InlineLabel::from_str_trunc(&long);
        assert!(trunc.is_truncated());
        let trunc_dbg = format!("{trunc:?}");

        // يجب أن يتطابق التهريب تمامًا مع fmt::Debug لـ &str مع إضافة `...` قبل علامة الاقتباس الختامية
        let expected_inner = format!("{:?}", trunc.as_str());
        let expected_trunc_dbg = format!("{}...\"", &expected_inner[..expected_inner.len() - 1]);
        assert_eq!(trunc_dbg, expected_trunc_dbg);

        // التحقق الصريح من بقاء المخرجات على سطر واحد وخلوها من محارف التحكّم وBidi الخام
        assert!(trunc_dbg.starts_with('"') && trunc_dbg.ends_with("...\""));
        assert!(!trunc_dbg.contains('\n'));
        assert!(!trunc_dbg.contains('\r'));
        assert!(!trunc_dbg.contains('\0'));
        assert!(!trunc_dbg.contains('\x1b'));
        assert!(!trunc_dbg.contains('\u{202E}'));
        assert!(!trunc_dbg.contains('\u{200E}'));
        assert!(!trunc_dbg.contains('\u{200F}'));
        assert!(!trunc_dbg.contains('\u{061C}'));
        assert!(!trunc_dbg.contains('\u{2066}'));
        assert!(trunc_dbg.contains(r#"\""#));
        assert!(trunc_dbg.contains(r#"\\"#));
        assert!(trunc_dbg.contains(r#"\n"#));
        assert!(trunc_dbg.contains(r#"\r"#));
        assert!(trunc_dbg.contains(r#"\u{202e}"#));
        assert!(trunc_dbg.contains(r#"\u{200e}"#));
        assert!(trunc_dbg.contains(r#"\u{200f}"#));
        assert!(trunc_dbg.contains(r#"\u{61c}"#));
        assert!(trunc_dbg.contains(r#"\u{2066}"#));
    }
}
