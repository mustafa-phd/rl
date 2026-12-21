//! وحدة التطبيع وحجب الأسرار بالنسخ عند الكتابة (`Cow<'a, str>`).

use std::borrow::Cow;

use crate::parser::{EventView, Level};

/// حدث مُطبَّع يجمع شرائح مستعارة صفرية النسخ مع رسالة `Cow<'a, str>` لا تُخصَّص إلا عند الحجب.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEvent<'a> {
    pub line_no: usize,
    pub timestamp: &'a str,
    pub level: Level,
    pub service: &'a str,
    pub message: Cow<'a, str>,
}

impl<'a> NormalizedEvent<'a> {
    /// يحوّل `EventView<'a>` إلى `NormalizedEvent<'a>` مع حجب أي قيمة `token=...` عند الحاجة فقط.
    pub fn from_view(view: EventView<'a>) -> Self {
        Self {
            line_no: view.line_no,
            timestamp: view.timestamp,
            level: view.level,
            service: view.service,
            message: redact_token(view.message),
        }
    }

    /// يعيد `true` إذا بقيت الرسالة مستعارة صفرية النسخ دون تخصيص على الكومة.
    pub fn is_zero_copy(&self) -> bool {
        matches!(self.message, Cow::Borrowed(_))
    }
}

/// يحجب قيم `token=<secret>` في النص.
///
/// - المسار السريع (Fast Path): إذا لم يحتوي النص على `"token="` يعيد `Cow::Borrowed(input)` بصفر تخصيص.
/// - المسار المحجوب: يخصّص `String` واحدًا يستبدل فيه قيمة كل رمز بـ `"[REDACTED]"`.
pub fn redact_token<'a>(input: &'a str) -> Cow<'a, str> {
    if !input.contains("token=") {
        return Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some((before, after_prefix)) = rest.split_once("token=") {
        out.push_str(before);
        out.push_str("token=[REDACTED]");
        match after_prefix.find(|ch: char| ch.is_whitespace() || ch == ';' || ch == ',') {
            Some(end_idx) => {
                rest = &after_prefix[end_idx..];
            }
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}
