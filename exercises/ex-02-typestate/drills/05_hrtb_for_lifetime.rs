//! تدريب 05 — القيود عالية الرتبة على الأعمار (`for<'a>` HRTB / `E0597`).
//!
//! المهمة: رفع العمر `'a` إلى رأس الدالة `transform_local<'a, F>` يجعل المستدعي يختار `'a`
//! بحيث يمتد لما بعد جسم الدالة، فيفشل استعارة `owned` المحلي (`E0597`).
//! أصلح توقيع `transform_local` باستخدام قيد `for<'a>` دون تعديل `main`.

fn transform_local<'a, F>(raw: &str, f: F) -> String
where
    F: Fn(&'a str) -> &'a str,
{
    let owned = raw.trim().to_owned();
    f(&owned).to_owned()
}

fn main() {
    let out = transform_local("  rust-2024  ", |s| s.strip_prefix("rust-").unwrap_or(s));
    assert_eq!(out, "2024");
}
