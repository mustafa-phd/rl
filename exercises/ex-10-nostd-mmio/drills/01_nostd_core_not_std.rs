//! تدريب 01 — نقاء `#![no_std]` والاعتماد على `core` بدل `std` (`E0433`).
//!
//! المهمة: هذه المكتبة موسومة بـ `#![no_std]` لتعمل على متحكم دقيق أو نواة Linux بلا `std`.
//! أصلح الاستيراد أدناه لتعتمد الدالة على `core` فقط وتُترجم بنظافة عبر `rustc --edition 2024 --crate-type lib -D warnings`
//! دون إزالة `#![no_std]` أو إضعاف توقيع `format_boot_tag`.

#![no_std]

// خطأ مقصود (E0433): استيراد `std::fmt` داخل مكتبة `#![no_std]`!
use std::fmt::{self, Write};

pub struct TinyLog {
    buf: [u8; 32],
    len: usize,
}

impl TinyLog {
    pub const fn new() -> Self {
        Self {
            buf: [0; 32],
            len: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Default for TinyLog {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for TinyLog {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() > self.buf.len() - self.len {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result {
    write!(out, "cpu={cpu_id}:ok")
}
