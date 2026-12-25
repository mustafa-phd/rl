//! تدريب 04 — إعادة الاستعارة الصريحة و NLL (إصلاح `E0382` و `E0502`).
//!
//! المهمة:
//! 1. أصلح نقل المرجع الحصري في `let moved = r;` عبر إعادة استعارة صريحة (`&mut *r`) حتى يظل `r` صالحًا بعدها.
//! 2. أصلح تداخل الاستعارة المشتركة `prefix` مع التعديل المتغير على `r` داخل `append_audit_log` بالاستفادة من NLL.
#![crate_type = "lib"]

pub fn append_audit_log(mut log: String) -> (String, String) {
    let r: &mut String = &mut log;

    let moved = r;
    moved.push_str(":ok");

    let prefix = &r[..4];
    r.push_str(":done");
    let saved_prefix = prefix.to_owned();

    (saved_prefix, log)
}
