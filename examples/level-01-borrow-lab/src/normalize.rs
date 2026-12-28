//! وحدة التطبيع وحجب الأسرار بالنسخ عند الكتابة (`Cow<'a, str>`).
//!
//! تفوّض هذه الوحدة منطق كشف المفاتيح الحساسة وحجبها إلى الحزمة المشتركة `redact-primitives`
//! مع الحفاظ على التوافق الكامل للواجهة العامة (`NormalizedEvent` و `redact_token` و `is_sensitive_key`).

use std::borrow::Cow;

use crate::parser::{EventView, Level};

pub use redact_primitives::is_sensitive_key;

/// حدث مُطبَّع يجمع شرائح مستعارة صفرية النسخ مع حجب الأسرار في اسم الخدمة والرسالة عبر `Cow<'a, str>`.
///
/// الحقول خاصة لحماية ثابت الحجب وقت الترجمة؛ لا يمكن إنشاء `NormalizedEvent` من خارج الحزمة إلا عبر
/// [`NormalizedEvent::from_view`]:
///
/// <!-- verify: uncoded-compile-fail -->
/// ```compile_fail
/// // Expected compiler error: E0451
/// use std::borrow::Cow;
/// use level_01_borrow_lab::normalize::NormalizedEvent;
/// use level_01_borrow_lab::parser::Level;
///
/// let _forged = NormalizedEvent {
///     line_no: 1,
///     timestamp: "2026-12-21T12:00:00Z",
///     level: Level::Info,
///     service: Cow::Borrowed("auth"),
///     message: Cow::Borrowed("token=raw_secret"),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEvent<'a> {
    line_no: usize,
    timestamp: &'a str,
    level: Level,
    service: Cow<'a, str>,
    message: Cow<'a, str>,
}

impl<'a> NormalizedEvent<'a> {
    /// يحوّل `EventView<'a>` إلى `NormalizedEvent<'a>` مع حجب أي أسرار في اسم الخدمة والرسالة عبر الماسح المعجمي.
    pub fn from_view(view: EventView<'a>) -> Self {
        Self {
            line_no: view.line_no,
            timestamp: view.timestamp,
            level: view.level,
            service: redact_token(view.service),
            message: redact_token(view.message),
        }
    }

    /// يعيد رقم السطر في الدفعة الأصلية (ابتداءً من 1).
    pub const fn line_no(&self) -> usize {
        self.line_no
    }

    /// يعيد الطابع الزمني المستعار مباشرةً من المدخل.
    pub const fn timestamp(&self) -> &'a str {
        self.timestamp
    }

    /// يعيد مستوى الحدث المحلَّل.
    pub const fn level(&self) -> Level {
        self.level
    }

    /// يعيد اسم الخدمة بعد الحجب.
    pub fn service(&self) -> &str {
        self.service.as_ref()
    }

    /// يعيد رسالة الحدث بعد الحجب.
    pub fn message(&self) -> &str {
        self.message.as_ref()
    }

    /// يعيد `true` إذا بقي كلٌّ من اسم الخدمة والرسالة مستعارَين صفريَّي النسخ دون تخصيص على الكومة.
    pub fn is_zero_copy(&self) -> bool {
        matches!(self.service, Cow::Borrowed(_)) && matches!(self.message, Cow::Borrowed(_))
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
