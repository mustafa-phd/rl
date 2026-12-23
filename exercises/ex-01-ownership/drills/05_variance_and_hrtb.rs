//! تدريب 05 — التباين (`Variance`) والقيود عالية الرتبة (`HRTB: for<'a>`).
//!
//! المهمة:
//! 1. أصلح توقيع `measure_local` لإزالة خطأ `E0597` عبر قيد عالي الرتبة `for<'a>`.
//! 2. أصلح خطأ الثبات (`Invariance`) في `main` حيث يرفض المترجم تمرير `&mut &'static str`
//!    مع مرجع محلي قصير العمر `local_tag` إلى `replace_if_nonempty`، مع الإبقاء على `assert_eq!(current, "v2")`.

// خطأ مقصود (E0597): ربط `'a` بالدالة الخارجية يجبر المستدعي على اختيار عمر أطول من `local`.
fn measure_local<'a, F>(prefix: &str, body: &str, transform: F) -> usize
where
    F: Fn(&'a str) -> &'a str,
{
    let local = format!("{prefix}:{body}");
    transform(&local).len()
}

fn replace_if_nonempty<'a>(slot: &mut &'a str, candidate: &'a str) {
    if !candidate.is_empty() {
        *slot = candidate;
    }
}

fn main() {
    let len = measure_local("  srv", "ready  ", |s| s.trim());
    assert_eq!(len, "srv:ready".len());

    let mut current: &'static str = "v1";
    {
        let local_tag = String::from("v2");
        // خطأ مقصود (Invariance / E0597): `&mut &'static str` ثابت في المعامل الداخلي
        // ولا يقبل تقصير عمره ليتطابق مع `local_tag` الذي يُحرَّر بنهاية الكتلة.
        replace_if_nonempty(&mut current, &local_tag);
    }
    assert_eq!(current, "v2");
}
