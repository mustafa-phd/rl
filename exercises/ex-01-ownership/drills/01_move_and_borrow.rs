//! تدريب 01 — الملكية والاستعارة (إصلاح خطأ المترجم `E0382`: استخدام قيمة بعد نقلها).
//!
//! المهمة: أصلح الدالة `count_bytes` وطريقة استدعائها في `main` بحيث نتمكّن من حساب طول
//! `payload` ثم التحقق من محتواه بعدها **دون استخدام `.clone()`**.

fn count_bytes(msg: String) -> usize {
    msg.len()
}

fn main() {
    let payload = String::from("AUDIT|auth|ok");
    let len = count_bytes(payload);

    assert_eq!(len, 13);
    // خطأ مقصود (E0382): تم نقل `payload` إلى `count_bytes` ولم تعد صالحة هنا.
    assert_eq!(payload, "AUDIT|auth|ok");
}
