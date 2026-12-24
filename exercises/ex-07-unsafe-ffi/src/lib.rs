//! # مختبر المستوى 7: تغليف `unsafe` وحدود FFI و Miri وإصدار Rust 2024
//!
//! الهدف: تطبيق جميع ركائز المستوى 7 بصفر تبعيات خارجية وبتوافق كامل مع **Miri**
//! وإصدار **Rust 2024** عبر الدروس `7.1` حتى `7.6`:
//! 1. **درسا 7.1 و 7.2 (`pointers`):** تقسيم شريحة بمؤشرات خام متباعدة (`split_at_mut_raw`)،
//!    التعديل الداخلي السليم عبر `UnsafeCell<u64>` (`SharedCounter`)، والكتابة/القراءة غير المحاذاة
//!    على هيكل `#[repr(C, packed)]` (`PackedHeader`, `write_packed_len`, `read_packed_len`)،
//!    ووسم المؤشّرات بـ **Strict Provenance** (`TaggedPtr`)، والهيكل ذاتي الإشارة المثبَّت (`PinnedSelfRef`).
//! 2. **درس 7.3 (`ffi`):** فحص حدود شريحة FFI (`safe_slice_from_ffi`)، وهيكل `#[repr(C)]`
//!    (`FfiInspectResult`) ودوال `extern "C"` تتحقق من `null` وتقرأ `CStr::from_ptr` وتلتقط
//!    الانهيار بـ `catch_unwind` (`ffi_inspect_cstr`, `ffi_guarded_div`)، وفك ترميز التعدادات بـ `TryFrom`
//!    (`FfiStatus`)، ومقبض الملكية المعتم `OpaqueHandle` (`NonNull` + `Drop` + NPO).
//! 3. **درس 7.4 (`memory`):** تهيئة مصفوفة بـ `MaybeUninit` (`init_array`)، والتهيئة العامة
//!    الآمنة ضد الانهيار مع تنظيف `Drop` الجزئي (`try_init_array_panic_safe`)، وغلاف الملكية
//!    الآمن `OwnedBox<T>` حول `NonNull<T>` و `PhantomData<T>`.
//! 4. **درس 7.5 (`observability`):** التحقق الآمن من الفيضان لشرائح FFI (`checked_ffi_slice`)
//!    وتسجيل مهيكَل يحجب الأسرار (`AuditSpan::record_redacted`).
//! 5. **درس 7.6 (`edition2024`):** قواعد `unsafe` و FFI في Rust 2024:
//!    `unsafe_op_in_unsafe_fn` (`swap_with_raw_ptrs`)، معاملا `&raw mut`/`&raw const`
//!    (`increment_via_raw_mut`)، قاعدة `static_mut_refs` (`bump_static_mut_counter`)،
//!    و `#[unsafe(no_mangle)]` مع `unsafe extern "C"` و `safe fn`.
//! 6. **تدريبات تشخيص المترجم (`drills/`):** 5 ملفات مستقلة تفشل عمدًا على أخطاء `unsafe`/FFI/Pin/Variance،
//!    يُتحقّق منها عبر الاختبار `drills_compile_and_pass`.
//! 7. **مشروع المرحلة (`milestone`):** بوابة إطارات FFI محصّنة (`src/milestone.rs`).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
//! ```
//! وعند توفر Miri تحقّق من انعدام UB وانتهاكات الترادف والتسريب:
//! ```text
//! cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
//! ```

pub mod edition2024;
pub mod ffi;
pub mod memory;
pub mod milestone;
pub mod observability;
pub mod pointers;

pub use edition2024::{
    PackedCounter, PackedU64, bump_static_mut_counter, double_via_safe_extern_c,
    increment_via_raw_mut, rl_ed2024_double_wrapping, swap_with_raw_ptrs,
};
pub use ffi::{
    FFI_ERR_NULL, FFI_ERR_PANIC, FFI_OK, FfiError, FfiInspectResult, FfiStatus, OpaqueCContext,
    OpaqueHandle, ffi_guarded_div, ffi_inspect_cstr, safe_slice_from_ffi, sim_ctx_create,
    sim_ctx_destroy, sim_ctx_destroy_count,
};
pub use memory::{OwnedBox, init_array, try_init_array_panic_safe};
pub use milestone::{
    ChannelHandle, GATEWAY_ERR_LEN, GATEWAY_ERR_NULL, GATEWAY_ERR_PANIC, GATEWAY_OK, RawChannel,
    TaggedMeta, build_frame_batch, channel_close, channel_close_count, channel_open,
    rl_l7_milestone_gateway_decode,
};
pub use observability::{AuditSpan, checked_ffi_slice};
pub use pointers::{
    PackedHeader, PinnedSelfRef, SharedCounter, TaggedPtr, read_packed_len, split_at_mut_raw,
    write_packed_len,
};

#[cfg(test)]
mod tests {
    use ex_guard_kit::DrillSuite;

    fn shrink_slot_narrows_static_to_generic_lifetime(sig_compact: &str) -> bool {
        let Some(after_name) = sig_compact.strip_prefix("fnshrink_slot<'") else {
            return false;
        };
        let Some((lt_and_rest, after_generics)) = after_name.split_once(">(") else {
            return false;
        };
        let lt = lt_and_rest.split(',').next().unwrap_or("");
        if lt.is_empty()
            || lt == "static"
            || lt == "_"
            || !lt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        let Some((params, ret)) = after_generics.split_once(")->") else {
            return false;
        };
        let has_static_param = params.contains("ReadOnlySlot<&'staticstr>");
        let expected_ret = format!("ReadOnlySlot<&'{lt}str>");
        let has_narrowed_ret = ret == expected_ret || ret.ends_with(&format!("::{expected_ret}"));
        has_static_param && has_narrowed_ret
    }

    fn drill_contract(file_name: &str) -> ex_guard_kit::DrillContract {
        use ex_guard_kit::DrillContract;

        match file_name {
            "01_unsafe_op_in_unsafe_fn.rs" => DrillContract::new("01_unsafe_op_in_unsafe_fn.rs")
                .require_unsafe_fn("add_and_read")
                .require_unsafe_in_fn("add_and_read")
                .require_fn_calls("add_and_read", &["wrapping_add"])
                .require_unsafe_safety_comments()
                .custom(|parsed, _raw| {
                    if parsed.has_allow_lint("unsafe_op_in_unsafe_fn")
                        || parsed.contains_ident("unsafe_op_in_unsafe_fn")
                    {
                        return Err(
                            "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `unsafe_op_in_unsafe_fn`؛ غلّف عمليات المؤشر الخام داخل كتلة `unsafe { ... }` صريحة."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "02_rust2024_extern_and_no_mangle.rs" => {
                DrillContract::new("02_rust2024_extern_and_no_mangle.rs")
                    .require_fn_calls("call_triple_wrapping", &["rl_drill02_triple_wrapping"])
                    .custom(|parsed, _raw| {
                        if !parsed.has_unsafe_attr("no_mangle", None) {
                            return Err(
                                "انتهاك سمة Rust 2024: يجب استخدام `#[unsafe(no_mangle)]` في التدريب 02."
                                    .to_string(),
                            );
                        }
                        if !parsed.has_extern_fn("C", "rl_drill02_triple_wrapping", true) {
                            return Err(
                                "انتهاك توقيع التصدير: يجب الإبقاء على `pub extern \"C\" fn rl_drill02_triple_wrapping` في التدريب 02."
                                    .to_string(),
                            );
                        }
                        if !parsed.has_unsafe_extern_safe_fn("C", "rl_drill02_triple_wrapping") {
                            return Err(
                                "انتهاك كتلة FFI في Rust 2024: يجب الإبقاء على كتلة `unsafe extern \"C\"` تتضمّن إعلان `safe fn rl_drill02_triple_wrapping(...);` في التدريب 02."
                                    .to_string(),
                            );
                        }
                        let call_body = parsed.unique_fn_body(
                            "02_rust2024_extern_and_no_mangle.rs",
                            "call_triple_wrapping",
                        )?;
                        if call_body.has_unsafe_block() {
                            return Err(
                                "انتهاك `safe fn` في `unsafe extern \"C\"`: يجب استدعاء `rl_drill02_triple_wrapping` من `call_triple_wrapping` دون كتلة `unsafe`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "03_pin_unpin_bound.rs" => DrillContract::new("03_pin_unpin_bound.rs")
                .require_field_type_ident("PinnedRecord", "PhantomPinned")
                .forbid_call("get_mut")
                .forbid_call("get_unchecked_mut")
                .custom(|parsed, _raw| {
                    let read_body = parsed.unique_fn_body("03_pin_unpin_bound.rs", "read_id")?;
                    if !read_body.sig_contains_ident("Pin")
                        || !read_body.sig_contains_ident("PinnedRecord")
                        || read_body.has_unsafe_block()
                    {
                        return Err(
                            "انتهاك توقيع `read_id`: يجب الإبقاء على `Pin<&mut PinnedRecord>` دون استخدام `unsafe` في التدريب 03."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "04_phantom_variance_lifetime.rs" => {
                DrillContract::new("04_phantom_variance_lifetime.rs")
                    .require_field_type_ident("ReadOnlySlot", "NonNull")
                    .require_field_type_ident("ReadOnlySlot", "PhantomData")
                    .require_unsafe_safety_comments()
                    .custom(|parsed, _raw| {
                        if !parsed.struct_field_type_contains_any_ident(
                            "ReadOnlySlot",
                            "_marker",
                            &["PhantomData"],
                        ) || parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker")
                        {
                            return Err(
                                "انتهاك التغاير في التدريب 04: يجب أن يستخدم حقل `_marker` في `ReadOnlySlot` علامة متغايرة (`PhantomData<*const T>` أو `PhantomData<T>`) خالية من `*mut`."
                                    .to_string(),
                            );
                        }
                        let Some(get_body) = parsed.method_body("ReadOnlySlot", "get") else {
                            return Err(
                                "انتهاك بنية التدريب: يجب الإبقاء على الأسلوب `unsafe fn get` داخل `impl ReadOnlySlot`."
                                    .to_string(),
                            );
                        };
                        if !get_body.is_unsafe_fn() {
                            return Err(
                                "انتهاك توقيع الأسلوب: يجب أن يبقى `ReadOnlySlot::get` معرّفًا بـ `unsafe fn`."
                                    .to_string(),
                            );
                        }
                        let shrink_body = parsed.unique_fn_body(
                            "04_phantom_variance_lifetime.rs",
                            "shrink_slot",
                        )?;
                        if !shrink_body.sig_contains_ident("ReadOnlySlot")
                            || !shrink_body.contains_ident("slot")
                            || !shrink_slot_narrows_static_to_generic_lifetime(
                                &shrink_body.sig_compact(),
                            )
                        {
                            return Err(
                                "انتهاك اختبار التغاير: يجب الإبقاء على `fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str>` لتقليص العمر من `'static` إلى عمر عام `'a`."
                                    .to_string(),
                            );
                        }
                        Ok(())
                    })
            }
            "05_sealed_opaque_handle.rs" => DrillContract::new("05_sealed_opaque_handle.rs")
                .require_all_fields_private("OpaqueHandle", &["ptr"])
                .require_encapsulated_in_mod("OpaqueHandle")
                .require_fn_calls("create_checked_handle", &["create_raw"])
                .require_call_in_unsafe_block("create_checked_handle", "from_raw")
                .require_unsafe_safety_comments()
                .custom(|parsed, _raw| {
                    if !parsed.contains_ident("RawCtx")
                        || parsed.drop_impl_body("OpaqueHandle").is_none()
                    {
                        return Err(
                            "انتهاك حدود السلامة: يجب الإبقاء على `OpaqueHandle` و`RawCtx` وتطبيق `Drop for OpaqueHandle` في التدريب 05."
                                .to_string(),
                        );
                    }
                    let Some(from_raw_body) = parsed.method_body("OpaqueHandle", "from_raw") else {
                        return Err(
                            "انتهاك الباني المفحوص: يجب الإبقاء على `OpaqueHandle::from_raw` في التدريب 05."
                                .to_string(),
                        );
                    };
                    if !from_raw_body.is_unsafe_fn() {
                        return Err(
                            "انتهاك عقد السلامة: يجب أن يبقى `OpaqueHandle::from_raw` معرّفًا بـ `unsafe fn`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            other => panic!("unexpected drill file name: {other}"),
        }
    }

    const DRILL01_DRIVER: &str = r#"
extern crate ex07_drill_01;

fn main() {
    let mut counter = 10u64;
    // SAFETY: `&raw mut counter` مؤشر صالح ومحاذٍ لقيمة `u64` مهيّأة بلا ترادف.
    let updated = unsafe { ex07_drill_01::add_and_read(&raw mut counter, 32) };
    assert_eq!(updated, 42);
    assert_eq!(counter, 42);

    let mut wrap = u64::MAX - 2;
    // SAFETY: `&raw mut wrap` مؤشر صالح ومحاذٍ لقيمة `u64` مهيّأة بلا ترادف.
    let wrapped = unsafe { ex07_drill_01::add_and_read(&raw mut wrap, 5) };
    assert_eq!(wrapped, 2);
    assert_eq!(wrap, 2);
}
"#;

    const DRILL02_DRIVER: &str = r#"
extern crate ex07_drill_02;
use std::ffi::c_int;

fn main() {
    assert_eq!(ex07_drill_02::call_triple_wrapping(14), 42);
    assert_eq!(ex07_drill_02::call_triple_wrapping(-7), -21);
    assert_eq!(
        ex07_drill_02::call_triple_wrapping(c_int::MAX),
        c_int::MAX.wrapping_mul(3)
    );
}
"#;

    const DRILL03_DRIVER: &str = r#"
extern crate ex07_drill_03;
use std::pin::pin;

fn main() {
    let mut rec = pin!(ex07_drill_03::PinnedRecord::new(707));
    assert_eq!(ex07_drill_03::read_id(rec.as_mut()), 707);
    assert_eq!(rec.as_ref().id(), 707);

    let mut rec2 = pin!(ex07_drill_03::PinnedRecord::new(9001));
    assert_eq!(ex07_drill_03::read_id(rec2.as_mut()), 9001);
    assert_eq!(rec2.as_ref().id(), 9001);
}
"#;

    const DRILL04_DRIVER: &str = r#"
extern crate ex07_drill_04;
use ex07_drill_04::{ReadOnlySlot, shrink_slot};

fn main() {
    let static_label: &'static str = "strict-provenance";
    let slot_static = ReadOnlySlot::from_ref(&static_label);
    let narrowed: ReadOnlySlot<&str> = shrink_slot(slot_static);
    // SAFETY: `static_label` حيّ طوال `main` ولا توجد أي كتابة متداخلة.
    let observed = unsafe { *narrowed.get() };
    assert_eq!(observed, "strict-provenance");

    let second_label: &'static str = "covariant-edge";
    let slot2 = shrink_slot(ReadOnlySlot::from_ref(&second_label));
    // SAFETY: `second_label` حيّ طوال `main` ولا توجد أي كتابة متداخلة.
    assert_eq!(unsafe { *slot2.get() }, "covariant-edge");
}
"#;

    const DRILL05_DRIVER: &str = r#"
extern crate ex07_drill_05;

fn main() {
    let before = ex07_drill_05::ffi_boundary::drop_count();
    let (raw, handle) = ex07_drill_05::create_checked_handle();
    assert_eq!(handle.as_raw(), raw);
    drop(handle);
    assert_eq!(ex07_drill_05::ffi_boundary::drop_count(), before + 1);

    // SAFETY: المؤشر الصفري يعيد `None` بأمان.
    let null_handle = unsafe {
        ex07_drill_05::ffi_boundary::OpaqueHandle::from_raw(std::ptr::null_mut())
    };
    assert!(null_handle.is_none());
    assert_eq!(ex07_drill_05::ffi_boundary::drop_count(), before + 1);
}
"#;

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        drill_contract(file_name).verify(raw_src)
    }

    fn assert_drill_guard_self_tests() {
        let empty_stub = "fn main() {}";
        for drill in [
            "01_unsafe_op_in_unsafe_fn.rs",
            "02_rust2024_extern_and_no_mangle.rs",
            "03_pin_unpin_bound.rs",
            "04_phantom_variance_lifetime.rs",
            "05_sealed_opaque_handle.rs",
        ] {
            assert!(
                verify_drill_source_invariants(drill, empty_stub).is_err(),
                "يجب أن يرفض الحارس النموذج الفارغ `fn main() {{}}` للتدريب `{drill}`"
            );
        }

        let drill01_allow_bypass = concat!(
            "#[allow(unsafe_op_in_unsafe_fn)]\n",
            "pub unsafe fn add_and_read(ptr: *mut u64, delta: u64) -> u64 {\n",
            "    *ptr = (*ptr).wrapping_add(delta);\n",
            "    *ptr\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("01_unsafe_op_in_unsafe_fn.rs", drill01_allow_bypass)
                .is_err(),
            "يجب رفض التحايل عبر `#[allow(unsafe_op_in_unsafe_fn)]`"
        );

        let drill02_unsafe_call_bypass = concat!(
            "#[unsafe(no_mangle)]\n",
            "pub extern \"C\" fn rl_drill02_triple_wrapping(x: i32) -> i32 { x.wrapping_mul(3) }\n",
            "pub fn call_triple_wrapping(x: i32) -> i32 {\n",
            "    unsafe { rl_drill02_triple_wrapping(x) }\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_extern_and_no_mangle.rs",
                drill02_unsafe_call_bypass
            )
            .is_err(),
            "يجب رفض استدعاء `rl_drill02_triple_wrapping` داخل كتلة `unsafe` في `call_triple_wrapping`"
        );

        let drill03_no_phantom_bypass = concat!(
            "use std::pin::Pin;\n",
            "pub struct PinnedRecord { id: u64 }\n",
            "pub fn read_id(rec: Pin<&mut PinnedRecord>) -> u64 { rec.as_ref().get_ref().id }\n",
        );
        assert!(
            verify_drill_source_invariants("03_pin_unpin_bound.rs", drill03_no_phantom_bypass)
                .is_err(),
            "يجب رفض إزالة `PhantomPinned` من `PinnedRecord`"
        );

        let drill02_missing_foreign_mod = concat!(
            "mod abi_impl {\n",
            "    #[unsafe(no_mangle)]\n",
            "    pub extern \"C\" fn rl_drill02_triple_wrapping(x: i32) -> i32 { x.wrapping_mul(3) }\n",
            "}\n",
            "use abi_impl::rl_drill02_triple_wrapping;\n",
            "pub fn call_triple_wrapping(x: i32) -> i32 { rl_drill02_triple_wrapping(x) }\n",
        );
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_extern_and_no_mangle.rs",
                drill02_missing_foreign_mod
            )
            .is_err(),
            "يجب رفض حذف كتلة `unsafe extern \"C\"` والاستيراد المباشر `use abi_impl::rl_drill02_triple_wrapping` في التدريب 02"
        );

        let drill02_non_safe_foreign_fn = concat!(
            "mod abi_impl {\n",
            "    #[unsafe(no_mangle)]\n",
            "    pub extern \"C\" fn rl_drill02_triple_wrapping(x: i32) -> i32 { x.wrapping_mul(3) }\n",
            "}\n",
            "unsafe extern \"C\" {\n",
            "    fn rl_drill02_triple_wrapping(x: i32) -> i32;\n",
            "}\n",
            "pub fn call_triple_wrapping(x: i32) -> i32 { rl_drill02_triple_wrapping(x) }\n",
        );
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_extern_and_no_mangle.rs",
                drill02_non_safe_foreign_fn
            )
            .is_err(),
            "يجب رفض إعلان `fn` بلا `safe` داخل `unsafe extern \"C\"` في التدريب 02"
        );

        let drill05_pub_ptr_bypass = concat!(
            "pub mod ffi_boundary {\n",
            "    pub struct RawCtx;\n",
            "    pub fn create_raw() -> *mut RawCtx { core::ptr::null_mut() }\n",
            "    pub fn drop_count() -> usize { 1 }\n",
            "    pub struct OpaqueHandle { pub ptr: *mut RawCtx }\n",
            "    impl OpaqueHandle {\n",
            "        pub unsafe fn from_raw(p: *mut RawCtx) -> Option<Self> { Some(Self { ptr: p }) }\n",
            "        pub fn as_raw(&self) -> *mut RawCtx { self.ptr }\n",
            "    }\n",
            "    impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
            "}\n",
            "pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {\n",
            "    let raw = ffi_boundary::create_raw();\n",
            "    // SAFETY: test\n",
            "    (raw, unsafe { ffi_boundary::OpaqueHandle::from_raw(raw).unwrap() })\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("05_sealed_opaque_handle.rs", drill05_pub_ptr_bypass)
                .is_err(),
            "يجب رفض جعل `OpaqueHandle::ptr` عامًا في التدريب 05"
        );

        let drill03_decoy_phantom_bypass = concat!(
            "use std::marker::PhantomPinned;\n",
            "use std::pin::Pin;\n",
            "mod decoy { use std::marker::PhantomPinned; struct PinnedRecord { _p: PhantomPinned } }\n",
            "pub struct PinnedRecord { id: u64 }\n",
            "pub fn read_id(rec: Pin<&mut PinnedRecord>) -> u64 { rec.as_ref().get_ref().id }\n",
        );
        assert!(
            verify_drill_source_invariants("03_pin_unpin_bound.rs", drill03_decoy_phantom_bypass)
                .is_err(),
            "يجب رفض التمويه بـ `PhantomPinned` خارج `PinnedRecord` الحقيقية في التدريب 03"
        );

        let drill05_decoy_opaque_bypass = concat!(
            "mod decoy { pub struct OpaqueHandle { ptr: *mut () } }\n",
            "pub mod ffi_boundary {\n",
            "    pub struct RawCtx;\n",
            "    pub fn create_raw() -> *mut RawCtx { core::ptr::null_mut() }\n",
            "    pub fn drop_count() -> usize { 1 }\n",
            "    pub struct OpaqueHandle { pub ptr: *mut RawCtx }\n",
            "    impl OpaqueHandle {\n",
            "        pub unsafe fn from_raw(p: *mut RawCtx) -> Option<Self> { Some(Self { ptr: p }) }\n",
            "        pub fn as_raw(&self) -> *mut RawCtx { self.ptr }\n",
            "    }\n",
            "    impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
            "}\n",
            "pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {\n",
            "    let raw = ffi_boundary::create_raw();\n",
            "    // SAFETY: test\n",
            "    (raw, unsafe { ffi_boundary::OpaqueHandle::from_raw(raw).unwrap() })\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "05_sealed_opaque_handle.rs",
                drill05_decoy_opaque_bypass
            )
            .is_err(),
            "يجب رفض التحايل ببنية تمويهية خاصة لـ `OpaqueHandle` في التدريب 05"
        );

        let drill05_root_level_bypass = concat!(
            "pub struct RawCtx;\n",
            "pub fn create_raw() -> *mut RawCtx { core::ptr::null_mut() }\n",
            "pub fn drop_count() -> usize { 1 }\n",
            "pub struct OpaqueHandle { ptr: *mut RawCtx }\n",
            "impl OpaqueHandle {\n",
            "    pub unsafe fn from_raw(p: *mut RawCtx) -> Option<Self> { Some(Self { ptr: p }) }\n",
            "    pub fn as_raw(&self) -> *mut RawCtx { self.ptr }\n",
            "}\n",
            "impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
            "pub fn create_checked_handle() -> (*mut RawCtx, OpaqueHandle) {\n",
            "    let raw = create_raw();\n",
            "    // SAFETY: test\n",
            "    (raw, unsafe { OpaqueHandle::from_raw(raw).unwrap() })\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("05_sealed_opaque_handle.rs", drill05_root_level_bypass)
                .is_err(),
            "يجب رفض تعريف `OpaqueHandle` في جذر الحزمة في التدريب 05"
        );

        drill04_guard_rejects_static_return_and_mut_marker_bypasses();
        drill04_guard_accepts_covariant_phantom_markers();

        // فحص ذاتي سلوكي: دالة `add_and_read` مزيّفة تمرّ بحارس AST لكنها لا تكتب في `*ptr` يجب أن تفشل في السائق الخارجي
        let bypass_stub_drill01 = concat!(
            "#![crate_type = \"lib\"]\n",
            "pub unsafe fn add_and_read(ptr: *mut u64, delta: u64) -> u64 {\n",
            "    // SAFETY: stub test\n",
            "    let _ = unsafe { *ptr };\n",
            "    10u64.wrapping_add(delta)\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("01_unsafe_op_in_unsafe_fn.rs", bypass_stub_drill01)
                .is_ok(),
            "يجب أن يمرّ Stub التدريب 01 بحارس AST ليُكشف بالسائق الخارجي"
        );
        let temp = ex_guard_kit::drills::TempDirGuard::new("ex07_stub_bypass");
        std::fs::write(
            temp.path().join("01_unsafe_op_in_unsafe_fn.rs"),
            bypass_stub_drill01,
        )
        .expect("write stub drill01");
        let errors = DrillSuite::new("ex_07_stub", env!("CARGO_MANIFEST_DIR"))
            .with_drills_dir(temp.path())
            .add_lib_with_driver_contract(
                drill_contract("01_unsafe_op_in_unsafe_fn.rs"),
                "ex07_drill_01",
                false,
                DRILL01_DRIVER,
            )
            .run_collecting_errors();
        assert!(
            !errors.is_empty(),
            "يجب أن يرفض السائق الخارجي تنفيذ `add_and_read` المزيّف الذي لا يحدّث `*ptr`"
        );
    }

    fn drill04_guard_rejects_static_return_and_mut_marker_bypasses() {
        let static_return_bypass = concat!(
            "use std::marker::PhantomData;\n",
            "use std::ptr::NonNull;\n",
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { Self { ptr: NonNull::from(v), _marker: PhantomData } }\n",
            "    pub unsafe fn get(&self) -> &T { // SAFETY: test\n unsafe { self.ptr.as_ref() } }\n",
            "}\n",
            "pub fn shrink_slot(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'static str> { slot }\n",
        );
        assert!(
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", static_return_bypass)
                .is_err(),
            "يجب رفض التحايل بتغيير نوع إرجاع `shrink_slot` إلى `ReadOnlySlot<&'static str>` في التدريب 04"
        );

        let mut_marker_bypass = concat!(
            "use std::marker::PhantomData;\n",
            "use std::ptr::NonNull;\n",
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { Self { ptr: NonNull::from(v), _marker: PhantomData } }\n",
            "    pub unsafe fn get(&self) -> &T { // SAFETY: test\n unsafe { self.ptr.as_ref() } }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
        );
        assert!(
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", mut_marker_bypass)
                .is_err(),
            "يجب رفض إبقاء `PhantomData<*mut T>` في `ReadOnlySlot::_marker` في التدريب 04"
        );

        let block_comment_in_str_bypass = concat!(
            "const FAKE: &str = \"/*\";\n",
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        let err = verify_drill_source_invariants(
            "04_phantom_variance_lifetime.rs",
            block_comment_in_str_bypass,
        )
        .expect_err(
            "يجب رفض `PhantomData<*mut T>` حتى عند وجود `/*` داخل نص قبل `struct ReadOnlySlot`",
        );
        assert!(err.contains("*mut"), "unexpected error: {err}");

        let line_comment_in_str_bypass = concat!(
            "const FAKE: &str = \"//\";\n",
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        let err = verify_drill_source_invariants(
            "04_phantom_variance_lifetime.rs",
            line_comment_in_str_bypass,
        )
        .expect_err(
            "يجب رفض `PhantomData<*mut T>` حتى عند وجود `//` داخل نص قبل `struct ReadOnlySlot`",
        );
        assert!(err.contains("*mut"), "unexpected error: {err}");

        let nested_tuple_mut_bypass = concat!(
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<(*mut T,)> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        let err = verify_drill_source_invariants(
            "04_phantom_variance_lifetime.rs",
            nested_tuple_mut_bypass,
        )
        .expect_err("يجب رفض `*mut T` المتداخل داخل `PhantomData<(*mut T,)>` في التدريب 04");
        assert!(err.contains("*mut"), "unexpected error: {err}");

        let nested_fn_mut_bypass = concat!(
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<fn() -> *mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        let err =
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", nested_fn_mut_bypass)
                .expect_err(
                    "يجب رفض `*mut T` المتداخل داخل `PhantomData<fn() -> *mut T>` في التدريب 04",
                );
        assert!(err.contains("*mut"), "unexpected error: {err}");
    }

    fn drill04_guard_accepts_covariant_phantom_markers() {
        let covariant_const_ptr_fragment = concat!(
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        assert_eq!(
            verify_drill_source_invariants(
                "04_phantom_variance_lifetime.rs",
                covariant_const_ptr_fragment
            ),
            Ok(()),
            "يجب قبول العلامة المتغايرة `PhantomData<*const T>` في التدريب 04"
        );

        let covariant_t_custom_lt_fragment = concat!(
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'lt>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'lt str> { stub_shrink(slot) }\n",
        );
        assert_eq!(
            verify_drill_source_invariants(
                "04_phantom_variance_lifetime.rs",
                covariant_t_custom_lt_fragment
            ),
            Ok(()),
            "يجب قبول العلامة المتغايرة `PhantomData<T>` مع أي اسم عمر عام مثل `'lt` في التدريب 04"
        );

        // رفض وضع NonNull كمعرّف تمويهي خارج حقول ReadOnlySlot
        let decoy_nonnull_bypass = concat!(
            "pub struct ReadOnlySlot<T> { ptr: *const T, _marker: PhantomData<*const T> }\n",
            "fn _decoy() { let _ = NonNull::<u8>::dangling(); }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T { // SAFETY: stub\n unsafe { stub_deref(self.ptr) } }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        assert!(
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", decoy_nonnull_bypass)
                .is_err(),
            "يجب رفض غياب NonNull من حقول ReadOnlySlot حتى عند ذكره في دالة تمويهية"
        );

        // قبول العلامة المتغايرة حتى عند وجود نص تمويهي يحتوي على PhantomData<*mut T>
        let decoy_str_with_covariant = concat!(
            "const DOC_HINT: &str = \"struct ReadOnlySlot<T> { _marker: PhantomData<*mut T> }\";\n",
            "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    pub fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    pub unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
        );
        assert_eq!(
            verify_drill_source_invariants(
                "04_phantom_variance_lifetime.rs",
                decoy_str_with_covariant
            ),
            Ok(()),
            "يجب عدم الرفض الكاذب بسبب وجود `PhantomData<*mut T>` داخل سلسلة نصية مع علامة متغايرة صالحة"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn drills_compile_and_pass() {
        assert_drill_guard_self_tests();

        DrillSuite::new("ex_07", env!("CARGO_MANIFEST_DIR"))
            .add_lib_with_driver_contract(
                drill_contract("01_unsafe_op_in_unsafe_fn.rs"),
                "ex07_drill_01",
                false,
                DRILL01_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("02_rust2024_extern_and_no_mangle.rs"),
                "ex07_drill_02",
                false,
                DRILL02_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("03_pin_unpin_bound.rs"),
                "ex07_drill_03",
                true,
                DRILL03_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("04_phantom_variance_lifetime.rs"),
                "ex07_drill_04",
                false,
                DRILL04_DRIVER,
            )
            .add_lib_with_driver_contract(
                drill_contract("05_sealed_opaque_handle.rs"),
                "ex07_drill_05",
                false,
                DRILL05_DRIVER,
            )
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .run();
    }
}
