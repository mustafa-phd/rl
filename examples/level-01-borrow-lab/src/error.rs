//! أخطاء التحليل المهيكَلة للتعافي من السطور التالفة دون أي `panic!`.

use std::error::Error;
use std::fmt;

/// تصنيف دقيق لسبب رفض سطر سجل أثناء التحليل الصفري النسخ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// السطر فارغ أو يحتوي مسافات فقط.
    EmptyLine,
    /// ينقصه فاصل الحقول `|` المطلوب (`timestamp|LEVEL|service|message`).
    MissingDelimiter { expected_field: &'static str },
    /// حقل إجباري فارغ بعد إزالة المسافات.
    EmptyField(&'static str),
    /// مستوى السجل غير معروف (المسموح: `INFO`, `WARN`, `ERROR`, `AUDIT`).
    UnknownLevel(String),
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
            ParseErrorKind::UnknownLevel(raw) => {
                write!(f, "السطر {}: مستوى سجل غير معروف '{raw}'", self.line_no)
            }
        }
    }
}

impl Error for LineError {}
