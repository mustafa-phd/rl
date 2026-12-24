//! الدرس 10.1: مخزن بايتات ثابت السعة (`FixedBuf<N>`) ومخزن نصي مضمون UTF-8 (`FixedStr<N>`)
//! على المكدّس لبيئات `#![no_std]` بلا مخصّص Heap.
//!
//! تُعاد هنا تصدير البدائيات المدقَّقة من حزمة [`stack_buf_primitives`] (بصفر تبعيات خارجية)
//! حتى تبقى وحدة `fixed_buf` تحت `#[forbid(unsafe_code)]` مع الاستفادة من:
//! - [`volatile_zeroize`] المقاوم لـ LLVM Dead Store Elimination في `clear_zeroize` عبر كامل `[0..N]`.
//! - [`FixedStr::as_str`] بزمن `O(1)` وبلا أي مسار `panic!` خلف حدود `unsafe` مفحوصة بـ Miri.

pub use stack_buf_primitives::{
    BufFull, FixedAscii, FixedAsciiError, FixedBuf, FixedStr, volatile_zeroize,
};
