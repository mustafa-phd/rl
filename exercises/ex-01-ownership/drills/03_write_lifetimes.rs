//! تدريب 03 — كتابة مدد الصلاحية من الصفر (إصلاح خطأ المترجم `E0106`: معاملات عمر مفقودة).
//!
//! المهمة: أضف معاملات مدة الصلاحية الصريحة إلى البنية `HeaderView` والدالة `pick_longer`
//! حتى يترجم الملف بنظافة وتنجح التأكيدات دون أي تخصيص (`String`).

struct HeaderView {
    key: &str,
    value: &str,
}

fn pick_longer(a: &str, b: &str) -> &str {
    if b.len() > a.len() { b } else { a }
}

fn main() {
    let raw = String::from("authorization=bearer_xyz");
    let (k, v) = raw.split_once('=').expect("valid header");
    let view = HeaderView { key: k, value: v };

    assert_eq!(view.key, "authorization");
    assert_eq!(view.value, "bearer_xyz");
    assert_eq!(pick_longer(view.key, view.value), "authorization");
}
