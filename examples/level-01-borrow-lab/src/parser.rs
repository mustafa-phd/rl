//! وحدة التحليل الصفري النسخ: تقسيم الشرائح، مدد الصلاحية الصريحة، وحدود `UTF-8` الآمنة.

use crate::error::{LineError, ParseErrorKind};

/// مستوى الحدث الأمني.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    Info,
    Warn,
    Error,
    Audit,
}

impl Level {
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

/// عرض مستعار صفري النسخ لسطر سجل واحد؛ كل شرائحه تشير مباشرةً إلى ذاكرة المدخل `'a`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventView<'a> {
    pub line_no: usize,
    pub timestamp: &'a str,
    pub level: Level,
    pub service: &'a str,
    pub message: &'a str,
    pub raw: &'a str,
}

/// مؤشر قراءة يفصل مدة الاستعارة المتغيرة `&mut self` عن مدة البيانات `'a`.
///
/// بفضل إرجاع `&'a str` بدل `&str` المرتبط بـ `&mut self`، يمكن استدعاء `take_until`
/// عدة مرات متتالية والاحتفاظ بجميع الشرائح المستخرجة حيّة في الوقت نفسه.
#[derive(Debug, Clone, Copy)]
pub struct ParserCursor<'a> {
    remaining: &'a str,
}

impl<'a> ParserCursor<'a> {
    /// ينشئ مؤشرًا فوق شريحة النص المدخلة.
    pub fn new(input: &'a str) -> Self {
        Self { remaining: input }
    }

    /// يستخرج الحقل التالي حتى الفاصل `delim` ويعيده بعمر `'a` الأصلي.
    pub fn take_until(&mut self, delim: char) -> Option<&'a str> {
        let (head, tail) = self.remaining.split_once(delim)?;
        self.remaining = tail;
        Some(head)
    }

    /// يستهلك بقية النص ويعيدها بعمر `'a` الأصلي.
    pub fn take_rest(&mut self) -> &'a str {
        let rest = self.remaining;
        self.remaining = "";
        rest
    }

    /// يعيد الجزء المتبقي حاليًا دون تعديل المؤشر.
    pub fn remaining(&self) -> &'a str {
        self.remaining
    }
}

/// يقتطع أطول بادئة `UTF-8` صالحة لا يتجاوز طولها بالبايتات `max_bytes` دون أي `panic!`.
pub fn safe_utf8_preview(text: &str, max_bytes: usize) -> &str {
    if max_bytes >= text.len() {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// يحلّل سطرًا بصيغة `timestamp|LEVEL|service|message` إلى `EventView<'a>` صفري النسخ.
pub fn parse_event_line<'a>(line_no: usize, raw: &'a str) -> Result<EventView<'a>, LineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LineError::new(line_no, ParseErrorKind::EmptyLine));
    }

    let mut cursor = ParserCursor::new(trimmed);

    let ts = cursor
        .take_until('|')
        .ok_or_else(|| {
            LineError::new(
                line_no,
                ParseErrorKind::MissingDelimiter {
                    expected_field: "level",
                },
            )
        })?
        .trim();
    if ts.is_empty() {
        return Err(LineError::new(
            line_no,
            ParseErrorKind::EmptyField("timestamp"),
        ));
    }

    let raw_level = cursor
        .take_until('|')
        .ok_or_else(|| {
            LineError::new(
                line_no,
                ParseErrorKind::MissingDelimiter {
                    expected_field: "service",
                },
            )
        })?
        .trim();
    let level = Level::parse(raw_level).ok_or_else(|| {
        LineError::new(line_no, ParseErrorKind::UnknownLevel(raw_level.to_owned()))
    })?;

    let service = cursor
        .take_until('|')
        .ok_or_else(|| {
            LineError::new(
                line_no,
                ParseErrorKind::MissingDelimiter {
                    expected_field: "message",
                },
            )
        })?
        .trim();
    if service.is_empty() {
        return Err(LineError::new(
            line_no,
            ParseErrorKind::EmptyField("service"),
        ));
    }

    let message = cursor.take_rest().trim();
    if message.is_empty() {
        return Err(LineError::new(
            line_no,
            ParseErrorKind::EmptyField("message"),
        ));
    }

    Ok(EventView {
        line_no,
        timestamp: ts,
        level,
        service,
        message,
        raw: trimmed,
    })
}
