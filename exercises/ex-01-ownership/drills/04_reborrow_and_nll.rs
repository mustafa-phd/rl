//! تدريب 04 — إعادة الاستعارة الصريحة و NLL (إصلاح `E0382` و `E0502`).
//!
//! المهمة:
//! 1. مرّر `r` إلى `apply_generic` دون استهلاكه (عبر إعادة استعارة صريحة) حتى يظل قابلًا للاستخدام بعدها.
//! 2. أصلح تداخل الاستعارة المشتركة `prefix` مع التعديل المتغير على `r` دون تغيير نتيجة التأكيدات.

fn apply_generic<T, F: FnOnce(T)>(val: T, f: F) {
    f(val);
}

fn main() {
    let mut log = String::from("auth");
    let r: &mut String = &mut log;

    apply_generic(r, |s| s.push_str(":ok"));

    let prefix = &r[..4];
    r.push_str(":done");
    assert_eq!(prefix, "auth");

    assert_eq!(log, "auth:ok:done");
}
