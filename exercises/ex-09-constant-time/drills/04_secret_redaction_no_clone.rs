//! تدريب 04 — منع تسريب الأسرار في `Debug` مع حظر `Clone` (`E0277`).
//!
//! المهمة: `SessionSecret` لا يشتق `Debug` ولا `Clone` عمدًا حتى لا تُطبع بايتاته الخام
//! في السجلات ولا تُنسخ مادة المفتاح صمتًا في الذاكرة.
//! أصلح الملف لطباعة `"SessionSecret([REDACTED])"` عند التنسيق التنقيحي
//! دون استخدام `#[derive(Debug)]` أو `#[derive(Clone)]`.

#![crate_type = "lib"]

use std::fmt;

pub fn scrub_secret_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` مرجع متغيّر صالح ومُحاذٍ لبايت واحد داخل شريحة `buf` طوال التكرار.
        unsafe {
            core::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub struct SessionSecret([u8; 32]);

impl SessionSecret {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn byte_len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for SessionSecret {
    fn drop(&mut self) {
        scrub_secret_bytes(&mut self.0);
    }
}

pub fn redact_debug(secret: &SessionSecret) -> String {
    let _ = fmt::Error;
    format!("{secret:?}")
}
