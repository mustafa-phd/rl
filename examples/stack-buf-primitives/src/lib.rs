#![cfg_attr(not(test), no_std)]

//! بدائيات مخازن المكدّس المدقَّقة لبيئات `#![no_std]` بصفر تبعيات خارجية.
//!
//! تعزل هذه الحزمة المصغّرة حدود `unsafe` الموثَّقة والمفحوصة بـ Miri داخل الوحدة الفرعية
//! الخاصة `raw_buf` لأربع وظائف حرجة:
//!
//! 1. [`volatile_zeroize`]: مسح ذاكرة مقاوم لحذف المخازن الميتة (`Dead Store Elimination`) عبر
//!    `core::ptr::write_volatile` لكل بايت متبوعًا بـ `core::sync::atomic::compiler_fence(Ordering::SeqCst)`.
//! 2. [`FixedBuf`] و[`FixedStr`]: مخزنا مكدّس ثابتا السعة يصفّر `clear_zeroize` فيهما كامل المصفوفة
//!    الخلفية `[0..N]` قبل إعادة `len` إلى الصفر، مع قراءة [`FixedStr::as_str`] في `O(1)` بلا `panic!`.
//! 3. [`FixedAscii`]: سلسلة ASCII ثابتة الطول (`Copy`) متحقق منها عند الإنشاء مع ترميز ست عشري صغير
//!    (`from_lower_hex` / `try_encode_lower_hex`) وشرائح فرعية مفحوصة `slice` وقراءة `as_str` في `O(1)`.
//! 4. [`StackScratch`]: مخزن مكدّس غير مهيّأ (`MaybeUninit<u8>`) بسعة ثابتة `N` يهيّئ البادئة
//!    المطلوبة فقط بدل تصفير `[0u8; N]` بالكامل، ويصفّر الجزء المهيّأ فقط بـ [`volatile_zeroize`] عند الإسقاط.
//! 5. [`InlineLabel`]: ملصق نصي `UTF-8` مضغوط على المكدّس (`Copy`، 48 بايتًا) بلا أي شيفرة `unsafe`
//!    بقصّ آمن على حدود `UTF-8` لأخطاء ما قبل المصادقة بصفر تخصيصات كومة.

#[forbid(unsafe_code)]
mod fixed_buf;
#[forbid(unsafe_code)]
mod hex;
#[forbid(unsafe_code)]
mod inline_label;
mod raw_buf;

pub use fixed_buf::FixedBuf;
pub use hex::{hex_digit_value, is_lower_hex_len, is_non_zero_lower_hex};
pub use inline_label::{INLINE_LABEL_CAP, InlineLabel};
pub use raw_buf::{FixedAscii, FixedStr, StackScratch, volatile_zeroize};

use core::error::Error;
use core::fmt;

/// جدول محارف الترميز الست عشري صغير الأحرف (`0-9a-f`).
pub const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// جدول محارف الترميز الست عشري كبير الأحرف (`0-9A-F`) للاستخدام في ترميز النسبة المئوية (`RFC 3986`).
pub const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

impl fmt::Display for BufFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("المخزن الثابت ممتلئ")
    }
}

impl Error for BufFull {}

/// خطأ بناء [`FixedAscii`] عند اختلاف الطول أو وجود بايت خارج نطاق ASCII (`0x00..=0x7F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FixedAsciiError {
    /// طول المدخل لا يطابق السعة الثابتة المطلوبة `N`.
    LengthMismatch { expected: usize, actual: usize },
    /// وُجد بايت غير ASCII (`>= 0x80`) عند الفهرس المحدّد.
    NonAsciiByte { index: usize, byte: u8 },
}

impl fmt::Display for FixedAsciiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "طول سلسلة ASCII غير مطابق: المتوقع {expected} بايت والفعلي {actual}"
                )
            }
            Self::NonAsciiByte { index, byte } => {
                write!(f, "بايت غير ASCII (0x{byte:02x}) عند الفهرس {index}")
            }
        }
    }
}

impl Error for FixedAsciiError {}

#[cfg(test)]
mod lib_tests;
