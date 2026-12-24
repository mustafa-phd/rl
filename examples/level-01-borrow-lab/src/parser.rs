//! وحدة التحليل الصفري النسخ: تقسيم الشرائح، مدد الصلاحية الصريحة، وحدود `UTF-8` الآمنة.

use crate::error::{LineError, ParseErrorKind, SanitizedLevelToken};

/// مستوى الحدث الأمني (مُعاد تصديره من `redact-primitives` لضمان مصدر حقيقة واحد).
pub use redact_primitives::LogLevel as Level;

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
pub use redact_primitives::safe_utf8_prefix as safe_utf8_preview;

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
        LineError::new(
            line_no,
            ParseErrorKind::UnknownLevel(SanitizedLevelToken::from_raw(raw_level)),
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MAX_UNKNOWN_LEVEL_BYTES;

    #[test]
    fn unknown_level_bounds_oversized_and_multibyte_tokens() {
        let huge = "X".repeat(4096);
        let line = format!("2026-12-21T10:00Z|{huge}|auth|msg");
        let err = parse_event_line(7, &line).expect_err("oversized level must fail");
        let ParseErrorKind::UnknownLevel(token) = &err.kind else {
            panic!("expected UnknownLevel, got {:?}", err.kind);
        };
        assert_eq!(token.as_str().len(), MAX_UNKNOWN_LEVEL_BYTES);
        assert!(err.to_string().contains(token.as_str()));

        let arabic_emoji = "مستوى_طويل_جدًا_🦀🦀🦀🦀🦀🦀🦀🦀";
        let utf8_line = format!("2026-12-21T10:00Z|{arabic_emoji}|auth|msg");
        let utf8_err = parse_event_line(8, &utf8_line).expect_err("unknown utf8 level must fail");
        let ParseErrorKind::UnknownLevel(utf8_token) = &utf8_err.kind else {
            panic!("expected UnknownLevel, got {:?}", utf8_err.kind);
        };
        assert!(utf8_token.as_str().len() <= MAX_UNKNOWN_LEVEL_BYTES);
        assert!(!utf8_token.as_str().is_empty());
    }

    #[test]
    fn unknown_level_redacts_secrets_and_strips_control_characters() {
        let secret_line = "2026-12-21T10:00Z|token=super_secret_999|auth|msg";
        let secret_err = parse_event_line(9, secret_line).expect_err("secret level must fail");
        let rendered = secret_err.to_string();
        assert!(!rendered.contains("super_secret_999"));
        assert!(rendered.contains("token=[REDACTED]"));

        let ctrl_line = "2026-12-21T10:00Z|BAD\x1b[31m\r\n\0\x07LVL|auth|msg";
        let ctrl_err = parse_event_line(10, ctrl_line).expect_err("control level must fail");
        let ParseErrorKind::UnknownLevel(ctrl_token) = &ctrl_err.kind else {
            panic!("expected UnknownLevel, got {:?}", ctrl_err.kind);
        };
        assert!(!ctrl_token.as_str().chars().any(char::is_control));
        assert_eq!(ctrl_token.as_str(), "BAD[31mLVL");
        assert!(!ctrl_err.to_string().chars().any(char::is_control));

        // منع تهريب الأسرار عبر حشر حرف تحكم داخل اسم المفتاح
        let smuggled_line = "2026-12-21T10:00Z|tok\0en=smuggled_secret_42|auth|msg";
        let smuggled_err =
            parse_event_line(11, smuggled_line).expect_err("smuggled secret level must fail");
        let smuggled_rendered = smuggled_err.to_string();
        assert!(!smuggled_rendered.contains("smuggled_secret_42"));
        assert!(smuggled_rendered.contains("token=[REDACTED]"));
        assert!(!smuggled_rendered.chars().any(char::is_control));
    }
}
