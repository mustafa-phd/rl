//! مقارنة ثابتة الزمن لشرائح البايتات فوق `subtle::ConstantTimeEq`.

use subtle::{Choice, ConstantTimeEq};

/// مقارنة ثابتة الزمن لشريحتَي بايت عبر `subtle::ConstantTimeEq` تُعيد [`Choice`] دون تفريع مبكر.
///
/// تتيح تركيب عدة شروط سرية بعمليات البت (`&` / `|`) قبل التحويل النهائي إلى `bool`
/// لمنع تسريب نتائج المقارنة الوسيطة عبر الدائرة القصيرة (`&&` / `||`).
pub fn constant_time_eq_choice(a: &[u8], b: &[u8]) -> Choice {
    a.ct_eq(b)
}

/// مقارنة ثابتة الزمن لشريحتَي بايت عبر `subtle::ConstantTimeEq`.
///
/// تمنع تسريب البايتات عبر قياس زمن الاستجابة (Timing Side-Channel).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}
