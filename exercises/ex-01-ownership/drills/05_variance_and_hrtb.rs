//! تدريب 05 — التباين (`Variance`) والقيود عالية الرتبة (`HRTB` / `E0597`).
//!
//! المهمة:
//! 1. أصلح توقيع `measure_local` بحيث يقبل `transform` استعارة المخزن المحلي لأي مدة صلاحية محلية (`E0597`).
//! 2. أصلح خطأ الثبات (`Invariance`) في `resolve_version` بحيث تعيد `"v2"`.
#![crate_type = "lib"]

pub fn measure_local<'a, F>(prefix: &str, body: &str, transform: F) -> usize
where
    F: Fn(&'a str) -> &'a str,
{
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
