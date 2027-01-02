//! أخطاء التحليل المهيكَلة للتعافي من السطور التالفة دون أي `panic!`.

use std::error::Error;
use std::fmt;

use redact_primitives::{redact_secrets_into, safe_utf8_prefix};

/// الحد الأقصى لطول رمز المستوى غير المعروف بالبايتات في رسائل الخطأ.
pub const MAX_UNKNOWN_LEVEL_BYTES: usize = 32;

const _: () = assert!(MAX_UNKNOWN_LEVEL_BYTES <= u8::MAX as usize);

/// نافذة المسح القصوى قبل الحجب لمنع استنزاف الذاكرة أو المعالج على المدخلات الضخمة.
const MAX_UNKNOWN_LEVEL_SCAN_BYTES: usize = 256;

/// سعة مخزن المكدّس الوسيط لاحتواء تمدد الحجب (`[REDACTED]`) قبل إزالة أحرف التحكم والاقتطاع النهائي.
const SANITIZE_SCRATCH_BYTES: usize = MAX_UNKNOWN_LEVEL_SCAN_BYTES * 3;

/// رمز مستوى غير معروف مُعقَّم ومحصور الطول ومُخزَّن مضمَّنًا على المكدّس (`Copy`) بصفر تخصيصات كومة
/// للاستخدام الآمن داخل [`ParseErrorKind::UnknownLevel`].
///
/// يمرّ البناء عبر [`SanitizedLevelToken::from_raw`] (المحصور داخل الحزمة) الذي يحجب الأسرار
/// عبر `redact_primitives::redact_secrets_into` ويزيل أحرف التحكم ويقتطع الناتج على حدّ `UTF-8` آمن
/// لا يتجاوز [`MAX_UNKNOWN_LEVEL_BYTES`].
#[derive(Clone, Copy)]
pub struct SanitizedLevelToken {
    buf: [u8; MAX_UNKNOWN_LEVEL_BYTES],
    len: u8,
}

impl fmt::Debug for SanitizedLevelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SanitizedLevelToken")
            .field(&self.as_str())
            .finish()
    }
}

impl PartialEq for SanitizedLevelToken {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for SanitizedLevelToken {}

impl SanitizedLevelToken {
    /// ينشئ رمز مستوى مُعقَّمًا ومحصور الطول من نص خام غير موثوق بصفر تخصيصات كومة.
    pub(crate) fn from_raw(raw: &str) -> Self {
        let bounded = safe_utf8_prefix(raw, MAX_UNKNOWN_LEVEL_SCAN_BYTES);

        let mut first_buf = [0u8; SANITIZE_SCRATCH_BYTES];
        let first_pass = redact_secrets_into(bounded, &mut first_buf);

        let mut stripped_buf = [0u8; SANITIZE_SCRATCH_BYTES];
        let mut stripped_len = 0usize;
        let mut had_control = false;
        for ch in first_pass.chars() {
            if ch.is_control() {
                had_control = true;
            } else {
                let mut enc = [0u8; 4];
                let encoded = ch.encode_utf8(&mut enc).as_bytes();
                if let Some(dst) = stripped_buf.get_mut(stripped_len..stripped_len + encoded.len())
                {
                    dst.copy_from_slice(encoded);
                    stripped_len += encoded.len();
                }
            }
        }
        let stripped = stripped_buf
            .get(..stripped_len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("");

        let mut token_buf = [0u8; MAX_UNKNOWN_LEVEL_BYTES];
        let final_len = if had_control {
            redact_secrets_into(stripped, &mut token_buf).len()
        } else {
            let prefix = safe_utf8_prefix(stripped, MAX_UNKNOWN_LEVEL_BYTES);
            if let Some(dst) = token_buf.get_mut(..prefix.len()) {
                dst.copy_from_slice(prefix.as_bytes());
                prefix.len()
            } else {
                0
            }
        };

        Self {
            buf: token_buf,
            len: final_len as u8,
        }
    }

    /// يعيد شريحة النص المُعقَّم والمحصور.
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..usize::from(self.len))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }
}

impl fmt::Display for SanitizedLevelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// تصنيف دقيق لسبب رفض سطر سجل أثناء التحليل الصفري النسخ.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// السطر فارغ أو يحتوي مسافات فقط.
    EmptyLine,
    /// ينقصه فاصل الحقول `|` المطلوب (`timestamp|LEVEL|service|message`).
    MissingDelimiter { expected_field: &'static str },
    /// حقل إجباري فارغ بعد إزالة المسافات.
    EmptyField(&'static str),
    /// مستوى السجل غير معروف (المسموح: `INFO`, `WARN`, `ERROR`, `AUDIT`) بعد التعقيم وتحديد الطول.
    UnknownLevel(SanitizedLevelToken),
}

/// خطأ تحليل مرتبط برقم السطر (يبدأ من 1) لإتاحة التعافي المهيكَل للدفعة كاملة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineError {
    pub line_no: usize,
    pub kind: ParseErrorKind,
}

impl LineError {
    /// ينشئ خطأ سطر جديدًا.
    pub fn new(line_no: usize, kind: ParseErrorKind) -> Self {
        Self { line_no, kind }
    }
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ParseErrorKind::EmptyLine => write!(f, "السطر {}: سطر فارغ", self.line_no),
            ParseErrorKind::MissingDelimiter { expected_field } => write!(
                f,
                "السطر {}: فاصل مفقود قبل الحقل '{expected_field}'",
                self.line_no
            ),
            ParseErrorKind::EmptyField(field) => {
                write!(f, "السطر {}: الحقل '{field}' فارغ", self.line_no)
            }
            ParseErrorKind::UnknownLevel(token) => {
                write!(f, "السطر {}: مستوى سجل غير معروف '{token}'", self.line_no)
            }
        }
    }
}

impl Error for LineError {}
