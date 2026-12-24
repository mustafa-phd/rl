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

    fn strip_comments_for_field_scan(raw_src: &str) -> String {
        let bytes = raw_src.as_bytes();
        let mut out = String::with_capacity(raw_src.len());
        let mut i = 0usize;
        let mut block_depth = 0usize;
        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
            } else {
                let ch = raw_src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn read_only_slot_marker_has_mut_ptr(raw_src: &str) -> bool {
        let stripped = strip_comments_for_field_scan(raw_src);
        let mut rest = stripped.as_str();
        while let Some(pos) = rest.find("struct ReadOnlySlot") {
            rest = &rest[pos + "struct ReadOnlySlot".len()..];
            let Some(open) = rest.find('{') else {
                continue;
            };
            let body_start = &rest[open + 1..];
            let Some(close) = body_start.find('}') else {
                continue;
            };
            let fields = &body_start[..close];
            if let Some(mpos) = fields.find("_marker") {
                let after_name = &fields[mpos + "_marker".len()..];
                if let Some(colon) = after_name.find(':') {
                    let field_ty = after_name[colon + 1..]
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect::<String>();
                    if field_ty.contains("*mut") {
                        return true;
                    }
                }
            }
            rest = &body_start[close + 1..];
        }
        false
    }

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
                .require_call_in_unsafe_block("main", "add_and_read")
                .require_fn_macro_calls("main", &["assert_eq"])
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
                    let main_body =
                        parsed.unique_fn_body("01_unsafe_op_in_unsafe_fn.rs", "main")?;
                    if !main_body.has_raw_ref_mut() {
                        return Err(
                            "انتهاك بنية الاختبار: يجب أن يستدعي `main` الدالة `add_and_read(&raw mut ...)` مع تأكيدات `assert_eq!`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "02_rust2024_extern_and_no_mangle.rs" => {
                DrillContract::new("02_rust2024_extern_and_no_mangle.rs")
                    .require_fn_calls("main", &["rl_drill02_triple_wrapping"])
                    .require_fn_macro_calls("main", &["assert_eq"])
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
                        let main_body = parsed.unique_fn_body(
                            "02_rust2024_extern_and_no_mangle.rs",
                            "main",
                        )?;
                        if main_body.has_unsafe_block() {
                            return Err(
                                "انتهاك `safe fn` في `unsafe extern \"C\"`: يجب استدعاء `rl_drill02_triple_wrapping` من `main` دون كتلة `unsafe`."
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
                .require_fn_macro_calls("main", &["pin", "assert_eq"])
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
                    let main_body = parsed.unique_fn_body("03_pin_unpin_bound.rs", "main")?;
                    if !main_body.contains_method_or_path_call("read_id") {
                        return Err(
                            "انتهاك بنية الاختبار: يجب أن يستخدم `main` الماكرو `pin!` ويستدعي `read_id` مع تأكيدات `assert_eq!`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            "04_phantom_variance_lifetime.rs" => {
                DrillContract::new("04_phantom_variance_lifetime.rs")
                    .require_field_type_ident("ReadOnlySlot", "NonNull")
                    .require_field_type_ident("ReadOnlySlot", "PhantomData")
                    .require_fn_calls("main", &["from_ref", "shrink_slot", "get"])
                    .require_fn_macro_calls("main", &["assert_eq"])
                    .require_unsafe_safety_comments()
                    .custom(|parsed, raw_src| {
                        if !parsed.struct_field_type_contains_any_ident(
                            "ReadOnlySlot",
                            "_marker",
                            &["PhantomData"],
                        ) || read_only_slot_marker_has_mut_ptr(raw_src)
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
                .require_fn_calls("main", &["create_raw"])
                .require_call_in_unsafe_block("main", "from_raw")
                .require_fn_macro_calls("main", &["assert_eq"])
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
                    let main_body =
                        parsed.unique_fn_body("05_sealed_opaque_handle.rs", "main")?;
                    if !main_body.contains_method_or_path_call("as_raw")
                        || !main_body.contains_method_or_path_call("drop_count")
                    {
                        return Err(
                            "انتهاك حدود السلامة في `main`: يجب بناء المقبض عبر `unsafe { OpaqueHandle::from_raw(...) }` والتحقق من `as_raw()` و`drop_count()`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            other => panic!("unexpected drill file name: {other}"),
        }
    }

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
            "unsafe fn add_and_read(ptr: *mut u64, delta: u64) -> u64 {\n",
            "    *ptr = (*ptr).wrapping_add(delta);\n",
            "    *ptr\n",
            "}\n",
            "fn main() {\n",
            "    let mut counter = 10u64;\n",
            "    // SAFETY: valid\n",
            "    let updated = unsafe { add_and_read(&raw mut counter, 32) };\n",
            "    assert_eq!(updated, 42);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("01_unsafe_op_in_unsafe_fn.rs", drill01_allow_bypass)
                .is_err(),
            "يجب رفض التحايل عبر `#[allow(unsafe_op_in_unsafe_fn)]`"
        );

        let drill02_unsafe_main_bypass = concat!(
            "#[unsafe(no_mangle)]\n",
            "pub extern \"C\" fn rl_drill02_triple_wrapping(x: i32) -> i32 { x.wrapping_mul(3) }\n",
            "fn main() {\n",
            "    let res = unsafe { rl_drill02_triple_wrapping(14) };\n",
            "    assert_eq!(res, 42);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_extern_and_no_mangle.rs",
                drill02_unsafe_main_bypass
            )
            .is_err(),
            "يجب رفض استدعاء `rl_drill02_triple_wrapping` داخل كتلة `unsafe` في `main`"
        );

        let drill03_no_phantom_bypass = concat!(
            "use std::pin::{Pin, pin};\n",
            "struct PinnedRecord { id: u64 }\n",
            "fn read_id(rec: Pin<&mut PinnedRecord>) -> u64 { rec.as_ref().get_ref().id }\n",
            "fn main() {\n",
            "    let mut rec = pin!(PinnedRecord { id: 707 });\n",
            "    assert_eq!(read_id(rec.as_mut()), 707);\n",
            "}\n",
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
            "fn main() {\n",
            "    assert_eq!(rl_drill02_triple_wrapping(14), 42);\n",
            "}\n",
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
            "fn main() {\n",
            "    assert_eq!(rl_drill02_triple_wrapping(14), 42);\n",
            "}\n",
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
            "mod ffi_boundary {\n",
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
            "fn main() {\n",
            "    let raw = ffi_boundary::create_raw();\n",
            "    // SAFETY: test\n",
            "    let h = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw).unwrap() };\n",
            "    assert_eq!(h.as_raw(), raw);\n",
            "    assert_eq!(ffi_boundary::drop_count(), 1);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("05_sealed_opaque_handle.rs", drill05_pub_ptr_bypass)
                .is_err(),
            "يجب رفض جعل `OpaqueHandle::ptr` عامًا في التدريب 05"
        );

        let drill03_decoy_phantom_bypass = concat!(
            "use std::marker::PhantomPinned;\n",
            "use std::pin::{Pin, pin};\n",
            "mod decoy { use std::marker::PhantomPinned; struct PinnedRecord { _p: PhantomPinned } }\n",
            "struct PinnedRecord { id: u64 }\n",
            "fn read_id(rec: Pin<&mut PinnedRecord>) -> u64 { rec.as_ref().get_ref().id }\n",
            "fn main() {\n",
            "    let _unused: Option<PhantomPinned> = None;\n",
            "    let mut rec = pin!(PinnedRecord { id: 707 });\n",
            "    assert_eq!(read_id(rec.as_mut()), 707);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("03_pin_unpin_bound.rs", drill03_decoy_phantom_bypass)
                .is_err(),
            "يجب رفض التمويه بـ `PhantomPinned` خارج `PinnedRecord` الحقيقية في التدريب 03"
        );

        let drill05_decoy_opaque_bypass = concat!(
            "mod decoy { pub struct OpaqueHandle { ptr: *mut () } }\n",
            "mod ffi_boundary {\n",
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
            "fn main() {\n",
            "    let raw = ffi_boundary::create_raw();\n",
            "    // SAFETY: test\n",
            "    let h = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw).unwrap() };\n",
            "    assert_eq!(h.as_raw(), raw);\n",
            "    assert_eq!(ffi_boundary::drop_count(), 1);\n",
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
            "fn main() {\n",
            "    let raw = create_raw();\n",
            "    // SAFETY: test\n",
            "    let h = unsafe { OpaqueHandle::from_raw(raw).unwrap() };\n",
            "    let _forged = OpaqueHandle { ptr: raw };\n",
            "    assert_eq!(h.as_raw(), raw);\n",
            "    assert_eq!(drop_count(), 1);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("05_sealed_opaque_handle.rs", drill05_root_level_bypass)
                .is_err(),
            "يجب رفض تعريف `OpaqueHandle` في جذر الحزمة بجوار `main` في التدريب 05"
        );

        // فحوص سلبية: وضع استدعاءات `read_id(` و`.as_raw()`/`drop_count()` داخل سلاسل نصية ("...", r#"..."#, c"...")
        for lit_read_id in ["\"read_id(\"", "r#\"read_id(\"#", "c\"read_id(\""] {
            let spoof = format!(
                "use std::marker::PhantomPinned; use std::pin::Pin; struct PinnedRecord {{ id: u32, _p: PhantomPinned }} fn read_id(r: Pin<&mut PinnedRecord>) -> u32 {{ r.id }} fn main() {{ let _p = std::pin::pin!(0); let _d = {lit_read_id}; assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("03_pin_unpin_bound.rs", &spoof).is_err(),
                "يجب رفض التحايل بوضع `read_id(` داخل نص {lit_read_id} في التدريب 03"
            );
        }
        for lit_handle in [
            "\".as_raw() drop_count()\"",
            "r#\".as_raw() drop_count()\"#",
            "c\".as_raw() drop_count()\"",
        ] {
            let spoof = format!(
                "mod ffi_boundary {{ pub struct RawCtx; pub fn create_raw() -> *mut RawCtx {{ core::ptr::null_mut() }} pub fn drop_count() -> usize {{ 1 }} pub struct OpaqueHandle {{ ptr: *mut RawCtx }} impl OpaqueHandle {{ pub unsafe fn from_raw(p: *mut RawCtx) -> Option<Self> {{ Some(Self {{ ptr: p }}) }} }} impl Drop for OpaqueHandle {{ fn drop(&mut self) {{}} }} }} fn main() {{ let raw = ffi_boundary::create_raw(); // SAFETY: test\n let _h = unsafe {{ ffi_boundary::OpaqueHandle::from_raw(raw).unwrap() }}; let _d = {lit_handle}; assert_eq!(1, 1); }}"
            );
            assert!(
                verify_drill_source_invariants("05_sealed_opaque_handle.rs", &spoof).is_err(),
                "يجب رفض التحايل بوضع `.as_raw()` و`drop_count()` داخل نص {lit_handle} في التدريب 05"
            );
        }

        drill04_guard_rejects_static_return_and_mut_marker_bypasses();
        drill04_guard_accepts_covariant_phantom_markers();
    }

    #[test]
    fn drill04_guard_rejects_static_return_and_mut_marker_bypasses() {
        let static_return_bypass = concat!(
            "use std::marker::PhantomData;\n",
            "use std::ptr::NonNull;\n",
            "struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    fn from_ref(v: &T) -> Self { Self { ptr: NonNull::from(v), _marker: PhantomData } }\n",
            "    unsafe fn get(&self) -> &T { // SAFETY: test\n unsafe { self.ptr.as_ref() } }\n",
            "}\n",
            "fn shrink_slot(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'static str> { slot }\n",
            "fn main() {\n",
            "    let s: &'static str = \"x\";\n",
            "    let n = shrink_slot(ReadOnlySlot::from_ref(&s));\n",
            "    // SAFETY: test\n",
            "    assert_eq!(unsafe { *n.get() }, \"x\");\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", static_return_bypass)
                .is_err(),
            "يجب رفض التحايل بتغيير نوع إرجاع `shrink_slot` إلى `ReadOnlySlot<&'static str>` في التدريب 04"
        );

        let mut_marker_bypass = concat!(
            "use std::marker::PhantomData;\n",
            "use std::ptr::NonNull;\n",
            "struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    fn from_ref(v: &T) -> Self { Self { ptr: NonNull::from(v), _marker: PhantomData } }\n",
            "    unsafe fn get(&self) -> &T { // SAFETY: test\n unsafe { self.ptr.as_ref() } }\n",
            "}\n",
            "fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
            "fn main() {\n",
            "    let s: &'static str = \"x\";\n",
            "    let n = shrink_slot(ReadOnlySlot::from_ref(&s));\n",
            "    // SAFETY: test\n",
            "    assert_eq!(unsafe { *n.get() }, \"x\");\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", mut_marker_bypass)
                .is_err(),
            "يجب رفض إبقاء `PhantomData<*mut T>` في `ReadOnlySlot::_marker` في التدريب 04"
        );
    }

    #[test]
    fn drill04_guard_accepts_covariant_phantom_markers() {
        let covariant_const_ptr_fragment = concat!(
            "struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
            "fn main() {\n",
            "    let s = stub_str();\n",
            "    let n = shrink_slot(ReadOnlySlot::from_ref(&s));\n",
            "    // SAFETY: stub\n",
            "    assert_eq!(unsafe { *n.get() }, stub_str());\n",
            "}\n",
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
            "struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<T> }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    unsafe fn get(&self) -> &T {\n",
            "        // SAFETY: stub\n",
            "        unsafe { stub_deref(self.ptr) }\n",
            "    }\n",
            "}\n",
            "fn shrink_slot<'lt>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'lt str> { stub_shrink(slot) }\n",
            "fn main() {\n",
            "    let s = stub_str();\n",
            "    let n = shrink_slot(ReadOnlySlot::from_ref(&s));\n",
            "    // SAFETY: stub\n",
            "    assert_eq!(unsafe { *n.get() }, stub_str());\n",
            "}\n",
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
            "struct ReadOnlySlot<T> { ptr: *const T, _marker: PhantomData<*const T> }\n",
            "fn _decoy() { let _ = NonNull::<u8>::dangling(); }\n",
            "impl<T> ReadOnlySlot<T> {\n",
            "    fn from_ref(v: &T) -> Self { stub_from_ref(v) }\n",
            "    unsafe fn get(&self) -> &T { // SAFETY: stub\n unsafe { stub_deref(self.ptr) } }\n",
            "}\n",
            "fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { stub_shrink(slot) }\n",
            "fn main() {\n",
            "    let s = stub_str();\n",
            "    let n = shrink_slot(ReadOnlySlot::from_ref(&s));\n",
            "    // SAFETY: stub\n",
            "    assert_eq!(unsafe { *n.get() }, stub_str());\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("04_phantom_variance_lifetime.rs", decoy_nonnull_bypass)
                .is_err(),
            "يجب رفض غياب NonNull من حقول ReadOnlySlot حتى عند ذكره في دالة تمويهية"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn drills_compile_and_pass() {
        assert_drill_guard_self_tests();

        DrillSuite::new("ex_07", env!("CARGO_MANIFEST_DIR"))
            .add_binary_contract(drill_contract("01_unsafe_op_in_unsafe_fn.rs"))
            .add_binary_contract(drill_contract("02_rust2024_extern_and_no_mangle.rs"))
            .add_binary_contract(drill_contract("03_pin_unpin_bound.rs"))
            .add_binary_contract(drill_contract("04_phantom_variance_lifetime.rs"))
            .add_binary_contract(drill_contract("05_sealed_opaque_handle.rs"))
            .with_source_guard(ex_guard_kit::contract_backed_source_guard)
            .run();
    }
}
