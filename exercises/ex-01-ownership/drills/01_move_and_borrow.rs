//! تدريب 01 — الملكية والاستعارة (إصلاح خطأ المترجم `E0382`: استخدام قيمة بعد نقلها).
//!
//! المهمة: أصلح الدالة `count_bytes` وطريقة استدعائها في `inspect_payload` بحيث نتمكّن من
//! حساب طول `payload` ثم إرجاعه مع محتواه بعدها **دون استخدام `.clone()` أو `.to_owned()`**.
#![crate_type = "lib"]

pub fn count_bytes(msg: String) -> usize {
    msg.len()
}

pub fn inspect_payload(payload: String) -> (usize, String) {
    let len = count_bytes(payload);
    (len, payload)
}
