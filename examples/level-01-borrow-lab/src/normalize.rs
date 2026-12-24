//! وحدة التطبيع وحجب الأسرار بالنسخ عند الكتابة (`Cow<'a, str>`).
//!
//! تفوّض هذه الوحدة منطق كشف المفاتيح الحساسة وحجبها إلى الحزمة المشتركة `redact-primitives`
//! مع الحفاظ على التوافق الكامل للواجهة العامة (`NormalizedEvent` و `redact_token` و `is_sensitive_key`).

use std::borrow::Cow;

use crate::parser::{EventView, Level};

pub use redact_primitives::is_sensitive_key;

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
    /// يحوّل `EventView<'a>` إلى `NormalizedEvent<'a>` مع حجب أي أسرار عبر الماسح المعجمي.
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

/// يحجب قيم الأسرار والرموز (`token`, `secret`, `secrets`, `secret_key`, `aws_secret_access_key`,
/// `password`, `api_key`, `Authorization: Bearer ...`) عبر `redact_primitives::redact_secrets`.
///
/// - يحافظ على `Cow::Borrowed(input)` دون أي تخصيص عند غياب الأسرار.
/// - يحافظ على صلاحية JSON (بما فيها المصفوفات والكائنات المتداخلة والـ JSON متعدد الأسطر).
/// - يدعم مخططات المصادقة المقتبسة وغير المقتبسة (`Bearer`/`Basic`/`Token`/`Digest`) ويحفظ المسافات بعد `:`.
pub fn redact_token<'a>(input: &'a str) -> Cow<'a, str> {
    redact_primitives::redact_secrets(input)
}
