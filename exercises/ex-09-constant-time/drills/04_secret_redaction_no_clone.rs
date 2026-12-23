//! تدريب 04 — منع تسريب الأسرار في `Debug` مع حظر `Clone` (`E0277`).
//!
//! المهمة: `SessionSecret` لا يشتق `Debug` ولا `Clone` عمدًا حتى لا تُطبع بايتاته الخام
//! في السجلات ولا تُنسخ مادة المفتاح صمتًا في الذاكرة.
//! أصلح الملف بتطبيق `std::fmt::Debug` يدويًا على `SessionSecret` لطباعة
//! `"SessionSecret([REDACTED])"` دون استخدام `#[derive(Debug)]` أو `#[derive(Clone)]`.

use std::fmt;

struct SessionSecret([u8; 32]);

impl SessionSecret {
    fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn byte_len(&self) -> usize {
        self.0.len()
    }
}

fn main() {
    let secret = SessionSecret::new([0xAB; 32]);
    assert_eq!(secret.byte_len(), 32);

    // خطأ مقصود (E0277): `SessionSecret` لا يطبّق `Debug` بعد؛ طبّقه يدويًا بحجب المحتوى.
    let rendered = format!("{secret:?}");
    assert_eq!(rendered, "SessionSecret([REDACTED])");
    assert!(!rendered.contains("171")); // 0xAB == 171 لا يجوز ظهوره أبدًا
    let _ = fmt::Error;
}
