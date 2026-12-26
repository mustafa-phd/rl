//! تدريب 05 — التباين (`Variance`) ومؤشرات الدوال عالية الرتبة (`HRTB` / `E0597`).
//!
//! المهمة:
//! 1. أصلح توقيع `measure_local` بحيث يقبل مؤشّر الدالة `transform` استعارة المخزن المحلي لأي مدة صلاحية محلية (تكميم كلي عالي الرتبة على مؤشّر الدالة).
//! 2. أصلح خطأ الثبات (`Invariance`) في `replace_if_nonempty` بفصل عمر الاستعارة المتغيرة الخارجية عن عمر الشريحة الداخلية `'a` حتى تعمل `resolve_version` لأي مدتي صلاحية متوافقتين.
#![crate_type = "lib"]

pub fn measure_local<'a>(prefix: &str, body: &str, transform: fn(&'a str) -> &'a str) -> usize {
    let local = format!("{prefix}:{body}");
    transform(&local).len()
}

pub fn replace_if_nonempty<'a>(slot: &'a mut &'a str, candidate: &'a str) {
    if !candidate.is_empty() {
        *slot = candidate;
    }
}

pub fn resolve_version<'a>(base: &'a str, candidate: &'a str) -> &'a str {
    let mut current: &'a str = base;
    replace_if_nonempty(&mut current, candidate);
    current
}
