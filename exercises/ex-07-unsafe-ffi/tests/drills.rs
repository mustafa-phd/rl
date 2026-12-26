#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite};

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

fn drill04_contract() -> DrillContract {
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
                || !shrink_slot_narrows_static_to_generic_lifetime(&shrink_body.sig_compact())
            {
                return Err(
                    "انتهاك اختبار التغاير: يجب الإبقاء على `fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str>` لتقليص العمر من `'static` إلى عمر عام `'a`."
                        .to_string(),
                );
            }
            Ok(())
        })
}

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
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
                .require_unsafe_safety_comments()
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
                    if parsed.has_any_unsafe_block_or_fn() || call_body.has_unsafe_block() {
                        return Err(
                            "انتهاك `safe fn` في `unsafe extern \"C\"`: يجب استدعاء `rl_drill02_triple_wrapping` دون أي كتلة `unsafe` أو دالة `unsafe fn` في الملف."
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
                if parsed.has_any_unsafe_code() {
                    return Err(
                        "انتهاك الأمان في التدريب 03: يُمنع استخدام `unsafe` في أي موضع بالملف مع `PinnedRecord`."
                            .to_string(),
                    );
                }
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
        "04_phantom_variance_lifetime.rs" => drill04_contract(),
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

pub(crate) const DRILL01_DRIVER: &str = r#"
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

pub(crate) const DRILL05_PRIVATE_FIELD_PROBE: &str = r#"
extern crate ex07_drill_05;

fn main() {
    let _forged = ex07_drill_05::ffi_boundary::OpaqueHandle {
        ptr: std::ptr::NonNull::dangling(),
    };
}
"#;

fn assert_all_src_modules_forbid_unbounded_unsafe_lifetimes() {
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files: Vec<_> = std::fs::read_dir(&src_dir)
        .expect("قراءة مجلد src في ex-07-unsafe-ffi")
        .map(|entry| entry.expect("قراءة عنصر في src").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    rs_files.sort();
    assert!(
        !rs_files.is_empty(),
        "يجب وجود ملفات مصدرية في src/ لتدقيق مدد الصلاحية غير المقيدة"
    );

    for path in rs_files {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("تعذّرت قراءة {}: {e}", path.display()));
        let parsed = ex_guard_kit::ParsedSource::parse(&raw)
            .unwrap_or_else(|e| panic!("تعذّر تحليل {}: {e}", path.display()));
        let findings = ex_guard_kit::audit_unbounded_unsafe_lifetimes(&parsed);
        assert!(
            findings.is_empty(),
            "لا يجوز تعريض أي دالة pub unsafe fn بمدة صلاحية غير مقيدة في {}: {findings:?}",
            path.display()
        );
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn drills_compile_and_pass() {
    assert_all_src_modules_forbid_unbounded_unsafe_lifetimes();
    let suite = DrillSuite::new("ex_07", env!("CARGO_MANIFEST_DIR"))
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
        .forbid_trait_compile_fail("03_pin_unpin_bound.rs", "PinnedRecord", "Unpin")
        .forbid_trait_compile_fail(
            "05_sealed_opaque_handle.rs",
            "ffi_boundary::OpaqueHandle",
            "Clone",
        )
        .expect_external_compile_fail(
            "05_sealed_opaque_handle.rs",
            "E0451",
            "ptr",
            DRILL05_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `OpaqueHandle` مباشرة بحقل `ptr`.",
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);
    suite.assert_contract_self_checks(&drills_self_checks::negative_ast_cases());
    drills_self_checks::assert_extra_self_checks();
    suite.run();
}
