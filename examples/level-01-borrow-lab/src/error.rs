//! أخطاء التحليل المهيكَلة للتعافي من السطور التالفة دون أي `panic!`.

use std::error::Error;
use std::fmt;

use redact_primitives::{redact_secrets, safe_utf8_prefix};

/// الحد الأقصى لطول رمز المستوى غير المعروف بالبايتات في رسائل الخطأ.
pub const MAX_UNKNOWN_LEVEL_BYTES: usize = 32;

/// نافذة المسح القصوى قبل الحجب لمنع استنزاف الذاكرة أو المعالج على المدخلات الضخمة.
const MAX_UNKNOWN_LEVEL_SCAN_BYTES: usize = 256;

/// رمز مستوى غير معروف مُعقَّم ومحصور الطول للاستخدام الآمن داخل [`ParseErrorKind::UnknownLevel`].
///
/// يمرّ البناء عبر [`SanitizedLevelToken::from_raw`] (المحصور داخل الحزمة) الذي يحجب الأسرار
/// عبر `redact_primitives::redact_secrets` ويزيل أحرف التحكم ويقتطع الناتج على حدّ `UTF-8` آمن
/// لا يتجاوز [`MAX_UNKNOWN_LEVEL_BYTES`].
pub struct SanitizedLevelToken(String);

impl fmt::Debug for SanitizedLevelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SanitizedLevelToken")
            .field(&self.as_str())
            .finish()
    }
}

impl Clone for SanitizedLevelToken {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl PartialEq for SanitizedLevelToken {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SanitizedLevelToken {}

impl SanitizedLevelToken {
    /// ينشئ رمز مستوى مُعقَّمًا ومحصور الطول من نص خام غير موثوق.
    pub(crate) fn from_raw(raw: &str) -> Self {
        let bounded = safe_utf8_prefix(raw, MAX_UNKNOWN_LEVEL_SCAN_BYTES);
        let first_pass = redact_secrets(bounded);

        let mut stripped =
            String::with_capacity(first_pass.len().min(MAX_UNKNOWN_LEVEL_SCAN_BYTES));
        let mut had_control = false;
        for ch in first_pass.chars() {
            if ch.is_control() {
                had_control = true;
            } else {
                stripped.push(ch);
            }
        }

        let sanitized = if had_control {
            let second_pass = redact_secrets(&stripped);
            safe_utf8_prefix(second_pass.as_ref(), MAX_UNKNOWN_LEVEL_BYTES).to_owned()
        } else {
            safe_utf8_prefix(&stripped, MAX_UNKNOWN_LEVEL_BYTES).to_owned()
        };

        Self(sanitized)
    }

    /// يعيد شريحة النص المُعقَّم والمحصور.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SanitizedLevelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// تصنيف دقيق لسبب رفض سطر سجل أثناء التحليل الصفري النسخ.
#[derive(Debug, Clone, PartialEq, Eq)]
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
