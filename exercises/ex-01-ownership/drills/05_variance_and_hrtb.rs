//! تدريب 05 — التباين (`Variance`) ومؤشرات الدوال عالية الرتبة (`HRTB` / `E0597`).
//!
//! المهمة:
//! 1. أصلح توقيع `measure_local` بحيث يقبل مؤشّر الدالة `transform` استعارة المخزن المحلي لأي مدة صلاحية محلية (تكميم كلي عالي الرتبة على مؤشّر الدالة).
//! 2. أصلح خطأ الثبات (`Invariance`) في `resolve_version` بحيث تعيد `"v2"`.
#![crate_type = "lib"]

pub fn measure_local<'a>(prefix: &str, body: &str, transform: fn(&'a str) -> &'a str) -> usize {
    let local = format!("{prefix}:{body}");
    transform(&local).len()
}

pub fn replace_if_nonempty<'a>(slot: &mut &'a str, candidate: &'a str) {
    if !candidate.is_empty() {
        *slot = candidate;
    }
}

pub fn resolve_version() -> &'static str {
    let mut current: &'static str = "v1";
    {
        let local_tag = String::from("v2");
        replace_if_nonempty(&mut current, &local_tag);
    }
    current
}
