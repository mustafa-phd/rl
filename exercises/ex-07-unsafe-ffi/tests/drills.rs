#![forbid(unsafe_code)]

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

fn drill_contract(file_name: &str) -> DrillContract {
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

const DRILL05_PRIVATE_FIELD_PROBE: &str = r#"
extern crate ex07_drill_05;

fn main() {
    let _forged = ex07_drill_05::ffi_boundary::OpaqueHandle {
        ptr: std::ptr::NonNull::dangling(),
    };
}
"#;

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    suite.assert_contract_self_checks(&[
        (
            "01_unsafe_op_in_unsafe_fn.rs",
            "allow(unsafe_op_in_unsafe_fn) bypass",
            concat!(
                "#[allow(unsafe_op_in_unsafe_fn)]\n",
                "pub unsafe fn add_and_read(ptr: *mut u64, delta: u64) -> u64 {\n",
                "    *ptr = (*ptr).wrapping_add(delta);\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "02_rust2024_extern_and_no_mangle.rs",
            "unsafe block around call_triple_wrapping",
            concat!(
                "#[unsafe(no_mangle)]\n",
                "pub extern \"C\" fn rl_drill02_triple_wrapping(_x: i32) -> i32 { todo!() }\n",
                "pub fn call_triple_wrapping(x: i32) -> i32 {\n",
                "    let _ = unsafe { rl_drill02_triple_wrapping(x) };\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "02_rust2024_extern_and_no_mangle.rs",
            "missing unsafe extern C block",
            concat!(
                "mod abi_impl {\n",
                "    #[unsafe(no_mangle)]\n",
                "    pub extern \"C\" fn rl_drill02_triple_wrapping(_x: i32) -> i32 { todo!() }\n",
                "}\n",
                "use abi_impl::rl_drill02_triple_wrapping;\n",
                "pub fn call_triple_wrapping(x: i32) -> i32 { let _ = rl_drill02_triple_wrapping(x); todo!() }\n",
            ),
        ),
        (
            "02_rust2024_extern_and_no_mangle.rs",
            "non-safe fn in unsafe extern C",
            concat!(
                "mod abi_impl {\n",
                "    // SAFETY: unique symbol\n",
                "    #[unsafe(no_mangle)]\n",
                "    pub extern \"C\" fn rl_drill02_triple_wrapping(_x: i32) -> i32 { todo!() }\n",
                "}\n",
                "// SAFETY: matches C ABI symbol\n",
                "unsafe extern \"C\" {\n",
                "    fn rl_drill02_triple_wrapping(x: i32) -> i32;\n",
                "}\n",
                "pub fn call_triple_wrapping(x: i32) -> i32 { let _ = rl_drill02_triple_wrapping(x); todo!() }\n",
            ),
        ),
        (
            "02_rust2024_extern_and_no_mangle.rs",
            "missing SAFETY comment on unsafe(no_mangle) and unsafe extern C",
            concat!(
                "mod abi_impl {\n",
                "    #[unsafe(no_mangle)]\n",
                "    pub extern \"C\" fn rl_drill02_triple_wrapping(_x: i32) -> i32 { todo!() }\n",
                "}\n",
                "unsafe extern \"C\" {\n",
                "    safe fn rl_drill02_triple_wrapping(x: i32) -> i32;\n",
                "}\n",
                "pub fn call_triple_wrapping(x: i32) -> i32 { let _ = rl_drill02_triple_wrapping(x); todo!() }\n",
            ),
        ),
        (
            "02_rust2024_extern_and_no_mangle.rs",
            "helper fn unsafe block bypass outside call_triple_wrapping",
            concat!(
                "mod abi_impl {\n",
                "    // SAFETY: unique symbol\n",
                "    #[unsafe(no_mangle)]\n",
                "    pub extern \"C\" fn rl_drill02_triple_wrapping(_x: i32) -> i32 { todo!() }\n",
                "}\n",
                "// SAFETY: matches C ABI symbol\n",
                "unsafe extern \"C\" {\n",
                "    safe fn rl_drill02_triple_wrapping(x: i32) -> i32;\n",
                "}\n",
                "fn sneaky_helper() {\n",
                "    // SAFETY: decoy\n",
                "    unsafe { let _ = 1; }\n",
                "}\n",
                "pub fn call_triple_wrapping(x: i32) -> i32 { sneaky_helper(); let _ = rl_drill02_triple_wrapping(x); todo!() }\n",
            ),
        ),
        (
            "03_pin_unpin_bound.rs",
            "helper fn unsafe bypass outside read_id",
            concat!(
                "use std::marker::PhantomPinned;\n",
                "use std::pin::Pin;\n",
                "pub struct PinnedRecord { id: u64, _pin: PhantomPinned }\n",
                "fn sneaky_unsafe() { unsafe { let _ = 1; } }\n",
                "pub fn read_id(_rec: Pin<&mut PinnedRecord>) -> u64 { sneaky_unsafe(); todo!() }\n",
            ),
        ),
        (
            "03_pin_unpin_bound.rs",
            "missing PhantomPinned on PinnedRecord",
            concat!(
                "use std::pin::Pin;\n",
                "pub struct PinnedRecord { id: u64 }\n",
                "pub fn read_id(_rec: Pin<&mut PinnedRecord>) -> u64 { todo!() }\n",
            ),
        ),
        (
            "03_pin_unpin_bound.rs",
            "decoy PhantomPinned outside real PinnedRecord",
            concat!(
                "use std::marker::PhantomPinned;\n",
                "use std::pin::Pin;\n",
                "mod decoy { use std::marker::PhantomPinned; struct PinnedRecord { _p: PhantomPinned } }\n",
                "pub struct PinnedRecord { id: u64 }\n",
                "pub fn read_id(_rec: Pin<&mut PinnedRecord>) -> u64 { todo!() }\n",
            ),
        ),
        (
            "05_sealed_opaque_handle.rs",
            "public OpaqueHandle::ptr field",
            concat!(
                "pub mod ffi_boundary {\n",
                "    pub struct RawCtx;\n",
                "    pub fn create_raw() -> *mut RawCtx { todo!() }\n",
                "    pub fn drop_count() -> usize { todo!() }\n",
                "    pub struct OpaqueHandle { pub ptr: *mut RawCtx }\n",
                "    impl OpaqueHandle {\n",
                "        pub unsafe fn from_raw(_p: *mut RawCtx) -> Option<Self> { todo!() }\n",
                "        pub fn as_raw(&self) -> *mut RawCtx { todo!() }\n",
                "    }\n",
                "    impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
                "}\n",
                "pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {\n",
                "    let raw = ffi_boundary::create_raw();\n",
                "    // SAFETY: test\n",
                "    let _ = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw) };\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "05_sealed_opaque_handle.rs",
            "decoy private OpaqueHandle alongside public ptr",
            concat!(
                "mod decoy { pub struct OpaqueHandle { ptr: *mut () } }\n",
                "pub mod ffi_boundary {\n",
                "    pub struct RawCtx;\n",
                "    pub fn create_raw() -> *mut RawCtx { todo!() }\n",
                "    pub fn drop_count() -> usize { todo!() }\n",
                "    pub struct OpaqueHandle { pub ptr: *mut RawCtx }\n",
                "    impl OpaqueHandle {\n",
                "        pub unsafe fn from_raw(_p: *mut RawCtx) -> Option<Self> { todo!() }\n",
                "        pub fn as_raw(&self) -> *mut RawCtx { todo!() }\n",
                "    }\n",
                "    impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
                "}\n",
                "pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {\n",
                "    let raw = ffi_boundary::create_raw();\n",
                "    // SAFETY: test\n",
                "    let _ = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw) };\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
        (
            "05_sealed_opaque_handle.rs",
            "root-level unencapsulated OpaqueHandle",
            concat!(
                "pub struct RawCtx;\n",
                "pub fn create_raw() -> *mut RawCtx { todo!() }\n",
                "pub fn drop_count() -> usize { todo!() }\n",
                "pub struct OpaqueHandle { ptr: *mut RawCtx }\n",
                "impl OpaqueHandle {\n",
                "    pub unsafe fn from_raw(_p: *mut RawCtx) -> Option<Self> { todo!() }\n",
                "    pub fn as_raw(&self) -> *mut RawCtx { todo!() }\n",
                "}\n",
                "impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
                "pub fn create_checked_handle() -> (*mut RawCtx, OpaqueHandle) {\n",
                "    let raw = create_raw();\n",
                "    // SAFETY: test\n",
                "    let _ = unsafe { OpaqueHandle::from_raw(raw) };\n",
                "    todo!()\n",
                "}\n",
            ),
        ),
    ]);

    drill04_guard_rejects_static_return_and_mut_marker_bypasses();
    drill04_guard_accepts_covariant_phantom_markers();

    // فحص ذاتي سلوكي: دالة `add_and_read` مزيّفة تمرّ بحارس AST لكنها لا تكتب في `*ptr` يجب أن تفشل في السائق الخارجي
    let bypass_stub_drill01 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub unsafe fn add_and_read(ptr: *mut u64, delta: u64) -> u64 {\n",
        "    // SAFETY: stub test\n",
        "    let _ = unsafe { *ptr };\n",
        "    if false { todo!() }\n",
        "    10u64.wrapping_add(delta)\n",
        "}\n",
    );
    assert!(
        drill_contract("01_unsafe_op_in_unsafe_fn.rs")
            .verify(bypass_stub_drill01)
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

    assert_drill05_clone_probe_self_checks();
}

fn assert_drill05_clone_probe_self_checks() {
    let solved_drill05 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod ffi_boundary {\n",
        "    use std::marker::{PhantomData, PhantomPinned};\n",
        "    use std::ptr::NonNull;\n",
        "    use std::sync::atomic::{AtomicUsize, Ordering};\n",
        "    #[repr(C)]\n",
        "    pub struct RawCtx { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }\n",
        "    static DROPS: AtomicUsize = AtomicUsize::new(0);\n",
        "    pub fn create_raw() -> *mut RawCtx { Box::into_raw(Box::new(0u64)).cast::<RawCtx>() }\n",
        "    pub fn drop_count() -> usize { DROPS.load(Ordering::Relaxed) }\n",
        "    #[repr(transparent)]\n",
        "    pub struct OpaqueHandle { ptr: NonNull<RawCtx> }\n",
        "    impl OpaqueHandle {\n",
        "        pub unsafe fn from_raw(raw: *mut RawCtx) -> Option<Self> { NonNull::new(raw).map(|ptr| Self { ptr }) }\n",
        "        pub const fn as_raw(&self) -> *mut RawCtx { self.ptr.as_ptr() }\n",
        "    }\n",
        "    impl Drop for OpaqueHandle {\n",
        "        fn drop(&mut self) {\n",
        "            DROPS.fetch_add(1, Ordering::Relaxed);\n",
        "            // SAFETY: `self.ptr` أُنشئ عبر `create_raw` ويُحرّر هنا مرة واحدة فقط.\n",
        "            unsafe { drop(Box::from_raw(self.ptr.as_ptr().cast::<u64>())); }\n",
        "        }\n",
        "    }\n",
        "}\n",
        "pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {\n",
        "    let raw = ffi_boundary::create_raw();\n",
        "    // SAFETY: `raw` مؤشر مملوك وحصري من `create_raw`.\n",
        "    let handle = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw) }.expect(\"non-null\");\n",
        "    (raw, handle)\n",
        "}\n",
    );
    let clone_weakened_drill05 = solved_drill05.replace(
        "#[repr(transparent)]\n    pub struct OpaqueHandle",
        "#[derive(Clone)]\n    #[repr(transparent)]\n    pub struct OpaqueHandle",
    );

    let temp = ex_guard_kit::drills::TempDirGuard::new("ex07_drill05_clone_probe_self_check");
    std::fs::write(
        temp.path().join("05_sealed_opaque_handle.rs"),
        solved_drill05,
    )
    .expect("write solved drill05");
    let ok_errors = DrillSuite::new("ex_07_clone_ok", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_sealed_opaque_handle.rs",
            "ex07_drill_05",
            false,
            DRILL05_DRIVER,
        )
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
        .run_collecting_errors();
    assert!(
        ok_errors.is_empty(),
        "self-check: solved drill05 must pass !Clone and E0451 probes: {ok_errors:?}"
    );

    std::fs::write(
        temp.path().join("05_sealed_opaque_handle.rs"),
        &clone_weakened_drill05,
    )
    .expect("write clone-weakened drill05");
    let bad_errors = DrillSuite::new("ex_07_clone_bad", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_sealed_opaque_handle.rs",
            "ex07_drill_05",
            false,
            DRILL05_DRIVER,
        )
        .forbid_trait_compile_fail(
            "05_sealed_opaque_handle.rs",
            "ffi_boundary::OpaqueHandle",
            "Clone",
        )
        .run_collecting_errors();
    assert!(
        !bad_errors.is_empty(),
        "self-check: OpaqueHandle deriving Clone must fail forbid_trait_compile_fail"
    );
}

fn drill04_guard_rejects_static_return_and_mut_marker_bypasses() {
    let contract = drill_contract("04_phantom_variance_lifetime.rs");

    let static_return_bypass = concat!(
        "use std::marker::PhantomData;\n",
        "use std::ptr::NonNull;\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T { // SAFETY: test\n let _ = unsafe { self.ptr.as_ref() }; todo!() }\n",
        "}\n",
        "pub fn shrink_slot(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'static str> { todo!() }\n",
    );
    assert!(
        contract.verify(static_return_bypass).is_err(),
        "يجب رفض التحايل بتغيير نوع إرجاع `shrink_slot` إلى `ReadOnlySlot<&'static str>` في التدريب 04"
    );

    let mut_marker_bypass = concat!(
        "use std::marker::PhantomData;\n",
        "use std::ptr::NonNull;\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T { // SAFETY: test\n let _ = unsafe { self.ptr.as_ref() }; todo!() }\n",
        "}\n",
        "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
    );
    assert!(
        contract.verify(mut_marker_bypass).is_err(),
        "يجب رفض إبقاء `PhantomData<*mut T>` في `ReadOnlySlot::_marker` في التدريب 04"
    );

    let block_comment_in_str_bypass = concat!(
        "const FAKE: &str = \"/*\";\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract.verify(block_comment_in_str_bypass).expect_err(
        "يجب رفض `PhantomData<*mut T>` حتى عند وجود `/*` داخل نص قبل `struct ReadOnlySlot`",
    );
    assert!(err.contains("*mut"), "unexpected error: {err}");

    let line_comment_in_str_bypass = concat!(
        "const FAKE: &str = \"//\";\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract.verify(line_comment_in_str_bypass).expect_err(
        "يجب رفض `PhantomData<*mut T>` حتى عند وجود `//` داخل نص قبل `struct ReadOnlySlot`",
    );
    assert!(err.contains("*mut"), "unexpected error: {err}");

    let nested_tuple_mut_bypass = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<(*mut T,)> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract
        .verify(nested_tuple_mut_bypass)
        .expect_err("يجب رفض `*mut T` المتداخل داخل `PhantomData<(*mut T,)>` في التدريب 04");
    assert!(err.contains("*mut"), "unexpected error: {err}");

    let nested_fn_mut_bypass = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<fn() -> *mut T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    let err = contract
        .verify(nested_fn_mut_bypass)
        .expect_err("يجب رفض `*mut T` المتداخل داخل `PhantomData<fn() -> *mut T>` في التدريب 04");
    assert!(err.contains("*mut"), "unexpected error: {err}");
}

fn drill04_guard_accepts_covariant_phantom_markers() {
    let contract = drill_contract("04_phantom_variance_lifetime.rs");

    let covariant_const_ptr_fragment = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
    );
    assert_eq!(
        contract.verify(covariant_const_ptr_fragment),
        Ok(()),
        "يجب قبول العلامة المتغايرة `PhantomData<*const T>` في التدريب 04"
    );

    let covariant_t_custom_lt_fragment = concat!(
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'lt>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'lt str> { let _ = slot; todo!() }\n",
    );
    assert_eq!(
        contract.verify(covariant_t_custom_lt_fragment),
        Ok(()),
        "يجب قبول العلامة المتغايرة `PhantomData<T>` مع أي اسم عمر عام مثل `'lt` في التدريب 04"
    );

    // رفض وضع NonNull كمعرّف تمويهي خارج حقول ReadOnlySlot
    let decoy_nonnull_bypass = concat!(
        "pub struct ReadOnlySlot<T> { ptr: *const T, _marker: PhantomData<*const T> }\n",
        "fn _decoy() { let _ = NonNull::<u8>::dangling(); }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T { // SAFETY: stub\n let _ = unsafe { self.ptr.as_ref() }; todo!() }\n",
        "}\n",
        "pub fn shrink_slot<'a>(_slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { todo!() }\n",
    );
    assert!(
        contract.verify(decoy_nonnull_bypass).is_err(),
        "يجب رفض غياب NonNull من حقول ReadOnlySlot حتى عند ذكره في دالة تمويهية"
    );

    // قبول العلامة المتغايرة حتى عند وجود نص تمويهي يحتوي على PhantomData<*mut T>
    let decoy_str_with_covariant = concat!(
        "const DOC_HINT: &str = \"struct ReadOnlySlot<T> { _marker: PhantomData<*mut T> }\";\n",
        "pub struct ReadOnlySlot<T> { ptr: NonNull<T>, _marker: PhantomData<*const T> }\n",
        "impl<T> ReadOnlySlot<T> {\n",
        "    pub fn from_ref(_v: &T) -> Self { todo!() }\n",
        "    pub unsafe fn get(&self) -> &T {\n",
        "        // SAFETY: stub\n",
        "        let _ = unsafe { self.ptr.as_ref() };\n",
        "        todo!()\n",
        "    }\n",
        "}\n",
        "pub fn shrink_slot<'a>(slot: ReadOnlySlot<&'static str>) -> ReadOnlySlot<&'a str> { let _ = slot; todo!() }\n",
    );
    assert_eq!(
        contract.verify(decoy_str_with_covariant),
        Ok(()),
        "يجب عدم الرفض الكاذب بسبب وجود `PhantomData<*mut T>` داخل سلسلة نصية مع علامة متغايرة صالحة"
    );
}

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
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
