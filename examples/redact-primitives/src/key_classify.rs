//! تصنيف مستويات السجل وتحديد المفاتيح الحساسة واقتطاع بادئات UTF-8 بأمان.

/// مستوى السجل القياسي المدعوم عبر مشاريع المستوى 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Audit,
}

impl LogLevel {
    /// يحلّل نص المستوى دون تخصيص على الكومة عند النجاح.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "INFO" => Some(Self::Info),
            "WARN" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            "AUDIT" => Some(Self::Audit),
            _ => None,
        }
    }

    /// التسمية المعيارية الثابتة للمستوى.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Audit => "AUDIT",
        }
    }
}

/// يقتطع أطول بادئة `UTF-8` صالحة لا يتجاوز طولها بالبايتات `max_bytes` دون أي `panic!`.
pub fn safe_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    if max_bytes >= text.len() {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// يتحقق إن كان البايت ASCII صالحًا كجزء من اسم مفتاح غير مقتبس.
#[inline]
pub(crate) const fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// يتحقق إن كان اسم المفتاح يحوي مقطعًا حساسًا (غير حسّاس لحالة الأحرف) مع تفكيك الفواصل
/// (`_`, `-`, `.`) وحدود `camelCase` دون إيجابيات كاذبة على كلمات ملتصقة مثل `notasecret` أو `notatoken`.
pub fn is_sensitive_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return false;
    }

    let mut has_key_word = false;
    let mut has_key_qualifier = false;

    let mut seg_start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let cur = bytes.get(i).copied();
        let is_sep = cur.is_some_and(|b| !b.is_ascii_alphanumeric());
        let is_camel_split = cur.is_some_and(|b| {
            i > seg_start
                && b.is_ascii_uppercase()
                && bytes.get(i - 1).is_some_and(|prev| {
                    prev.is_ascii_lowercase()
                        || (prev.is_ascii_uppercase()
                            && bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase))
                })
        });

        if at_end || is_sep || is_camel_split {
            if i > seg_start
                && let Some(seg) = key.get(seg_start..i)
            {
                if is_direct_sensitive_segment(seg) {
                    return true;
                }
                if seg.eq_ignore_ascii_case("key") || seg.eq_ignore_ascii_case("keys") {
                    has_key_word = true;
                } else if is_key_qualifier_segment(seg) {
                    has_key_qualifier = true;
                }
            }
            seg_start = if is_sep { i + 1 } else { i };
        }
        i += 1;
    }

    has_key_word && has_key_qualifier
}

#[inline]
fn is_direct_sensitive_segment(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("secret")
        || seg.eq_ignore_ascii_case("secrets")
        || seg.eq_ignore_ascii_case("token")
        || seg.eq_ignore_ascii_case("tokens")
        || seg.eq_ignore_ascii_case("password")
        || seg.eq_ignore_ascii_case("passwords")
        || seg.eq_ignore_ascii_case("passwd")
        || seg.eq_ignore_ascii_case("pwd")
        || seg.eq_ignore_ascii_case("apikey")
        || seg.eq_ignore_ascii_case("authorization")
        || seg.eq_ignore_ascii_case("credential")
        || seg.eq_ignore_ascii_case("credentials")
        || seg.eq_ignore_ascii_case("bearer")
        || seg.eq_ignore_ascii_case("cookie")
}

#[inline]
fn is_key_qualifier_segment(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("api")
        || seg.eq_ignore_ascii_case("access")
        || seg.eq_ignore_ascii_case("private")
        || seg.eq_ignore_ascii_case("signing")
        || seg.eq_ignore_ascii_case("encryption")
        || seg.eq_ignore_ascii_case("master")
        || seg.eq_ignore_ascii_case("session")
        || seg.eq_ignore_ascii_case("auth")
}
