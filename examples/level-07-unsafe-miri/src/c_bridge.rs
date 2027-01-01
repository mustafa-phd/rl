//! جسر حقيقي إلى ملف C مُترجَم ومربوط عبر `build.rs` و`cc::Build` (`csrc/ffi_demo.c`).
//!
//! يوضّح هذا الملف:
//! - إعلان دوال C الحقيقية داخل `unsafe extern "C"` بصيغة Rust 2024.
//! - مطابقة `#[repr(C)]` مع `sizeof` و`offsetof` القادمين من مترجم C مباشرةً،
//!   مقابل إعادة ترتيب الحقول في `#[repr(Rust)]`.
//!
//! > ملاحظة: دوال C المربوطة هنا لا تُنفَّذ داخل Miri (لأن Miri لا يفسّر شيفرة C مترجَمة)،
//! > لذا تُختبَر تلقائيًا عند `#[cfg(not(miri))]` وفي المثال `c_ffi_boundary`.

/// هيكل متوافق ثنائيًا مع `CFrameHeader` في `csrc/ffi_demo.h` عبر `#[repr(C)]`.
///
/// التخطيط على `x86_64` Linux (محاذاة 4 بايت، حجم 12 بايت):
/// - `tag` عند الإزاحة `0` (1 بايت + 3 بايتات حشو)
/// - `length` عند الإزاحة `4` (4 بايتات)
/// - `flags` عند الإزاحة `8` (2 بايت + 2 بايت حشو نهائي)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CFrameHeader {
    pub tag: u8,
    pub length: u32,
    pub flags: u16,
}

/// هيكل مماثل بالحقول نفسها لكن بتخطيط Rust الافتراضي (`#[repr(Rust)]`)،
/// حيث يعيد المترجم ترتيب الحقول لتقليص الحشو إلى 8 بايتات بدل 12 بايتًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustFrameHeader {
    pub tag: u8,
    pub length: u32,
    pub flags: u16,
}

// SAFETY: التوقيعات تطابق تمامًا `csrc/ffi_demo.h` وتُربَط عبر `build.rs` (`libffi_demo.a`):
// `size_t` يطابق `usize`، و`int32_t` ثابت العرض من `<stdint.h>` يطابق `i32` على جميع المنصات
// دون افتراض تساوي `c_int` مع `int32_t`، و`CFrameHeader` مضبوط عبر `#[repr(C)]`.
unsafe extern "C" {
    /// يعيد `sizeof(CFrameHeader)` كما حسبه مترجم C.
    pub safe fn c_frame_header_size() -> usize;
    /// يعيد `offsetof(CFrameHeader, length)` كما حسبه مترجم C.
    pub safe fn c_frame_header_offset_length() -> usize;
    /// يعيد `offsetof(CFrameHeader, flags)` كما حسبه مترجم C.
    pub safe fn c_frame_header_offset_flags() -> usize;
    /// يحسب مجموع تحقق الحقول داخل C (يعيد `-1` إذا كان `hdr == NULL`).
    ///
    /// # Safety
    /// - يجب أن يكون `hdr` إما مؤشرًا فارغًا (`NULL`) أو مؤشرًا صالحًا للقراءة ومُحاذيًا
    ///   لقيمة [`CFrameHeader`] مهيّأة بالكامل طوال مدة الاستدعاء.
    pub unsafe fn c_frame_header_checksum(hdr: *const CFrameHeader) -> i32;
    /// يجمع بايتات شريحة قادمة من Rust داخل حلقة C (يعيد `-1` عند `ptr == NULL && len > 0`).
    ///
    /// # Safety
    /// - عند `len > 0` وكون `ptr` غير فارغ، يجب أن يشير `ptr` إلى `len` بايتًا متصلًا
    ///   ومهيّأً وصالحًا للقراءة ضمن كائن ذاكرة واحد طوال مدة الاستدعاء، وألا يتجاوز `len`
    ///   حدود الكائن المُخصَّص.
    pub unsafe fn c_sum_bytes(ptr: *const u8, len: usize) -> i32;
}

/// غلاف Rust آمن يستدعي `c_frame_header_checksum` الحقيقية في `csrc/ffi_demo.c`.
#[must_use]
pub fn frame_header_checksum_via_c(hdr: &CFrameHeader) -> i32 {
    // SAFETY: `hdr` مرجع حيّ ومحاذٍ لهيكل `#[repr(C)]` يطابق `CFrameHeader` في `ffi_demo.h`.
    unsafe { c_frame_header_checksum(std::ptr::from_ref(hdr)) }
}

/// غلاف Rust آمن يستدعي `c_sum_bytes` الحقيقية في `csrc/ffi_demo.c`.
#[must_use]
pub fn sum_bytes_via_c(bytes: &[u8]) -> i32 {
    // SAFETY: `bytes.as_ptr()` صالح لقراءة `bytes.len()` بايتًا متصلًا طوال الاستدعاء.
    unsafe { c_sum_bytes(bytes.as_ptr(), bytes.len()) }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn repr_c_layout_matches_real_c_compiler_sizeof_and_offsetof() {
        assert_eq!(size_of::<CFrameHeader>(), c_frame_header_size());
        assert_eq!(
            offset_of!(CFrameHeader, length),
            c_frame_header_offset_length()
        );
        assert_eq!(
            offset_of!(CFrameHeader, flags),
            c_frame_header_offset_flags()
        );

        // مقارنة ملموسة: #[repr(C)] يحفظ ترتيب الحقول (12 بايتًا)، بينما يعيد Rust الترتيب (8 بايتات).
        assert_eq!(size_of::<CFrameHeader>(), 12);
        assert_eq!(size_of::<RustFrameHeader>(), 8);
    }

    #[test]
    fn real_c_functions_read_rust_repr_c_struct_and_bytes() {
        let hdr = CFrameHeader {
            tag: 7,
            length: 1024,
            flags: 0x0010,
        };
        assert_eq!(frame_header_checksum_via_c(&hdr), 7 + 1024 + 16);

        // SAFETY: تمرير NULL إلى `c_frame_header_checksum` مدعوم ويعيد `-1`.
        assert_eq!(unsafe { c_frame_header_checksum(std::ptr::null()) }, -1);

        assert_eq!(sum_bytes_via_c(&[10, 20, 30, 40]), 100);
        assert_eq!(sum_bytes_via_c(&[]), 0);
        // SAFETY: تمرير `(NULL, 4)` مدعوم في `c_sum_bytes` ويعيد `-1`.
        assert_eq!(unsafe { c_sum_bytes(std::ptr::null(), 4) }, -1);
    }
}
