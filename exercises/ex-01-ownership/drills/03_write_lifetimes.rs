//! تدريب 03 — كتابة مدد الصلاحية من الصفر (إصلاح خطأ المترجم `E0106`: معاملات عمر مفقودة).
//!
//! المهمة: أضف معاملات مدة الصلاحية الصريحة إلى البنية `HeaderView` والدالة `pick_longer`
//! حتى يترجم الملف كمكتبة بنظافة دون أي تخصيص (`String`).
#![crate_type = "lib"]

pub struct HeaderView {
    pub key: &str,
    pub value: &str,
}

pub fn pick_longer(a: &str, b: &str) -> &str {
    if b.len() > a.len() { b } else { a }
}
