//! الاختبارات الذاتية لعقود ومسابر تدريبات المستوى 7 (`ex-07-unsafe-ffi`).

mod drill04_variance;

use ex_guard_kit::DrillSuite;

use super::{DRILL01_DRIVER, DRILL05_PRIVATE_FIELD_PROBE, drill_contract};

const DRILL05_PROBE_NOOP_DRIVER: &str = "extern crate ex07_drill_05;\nfn main() {}\n";

pub(crate) fn negative_ast_cases() -> Vec<(&'static str, &'static str, &'static str)> {
    let mut cases = drill_01_02_03_bypasses();
    cases.extend(drill_05_bypasses());
    cases
}

pub(crate) fn assert_extra_self_checks() {
    drill04_variance::assert_rejects_static_return_and_mut_marker_bypasses();
    drill04_variance::assert_accepts_covariant_phantom_markers();
    assert_drill01_stub_bypass();
    assert_drill05_clone_probe_self_checks();
}

fn drill_01_02_03_bypasses() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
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
            r#"
use std::pin::Pin;
pub struct PinnedRecord { id: u64 }
pub fn read_id(_rec: Pin<&mut PinnedRecord>) -> u64 { todo!() }
"#,
        ),
        (
            "03_pin_unpin_bound.rs",
            "decoy PhantomPinned outside real PinnedRecord",
            r#"
use std::marker::PhantomPinned;
use std::pin::Pin;
mod decoy { use std::marker::PhantomPinned; struct PinnedRecord { _p: PhantomPinned } }
pub struct PinnedRecord { id: u64 }
pub fn read_id(_rec: Pin<&mut PinnedRecord>) -> u64 { todo!() }
"#,
        ),
    ]
}

fn drill_05_bypasses() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "05_sealed_opaque_handle.rs",
            "public OpaqueHandle::ptr field",
            r#"
pub mod ffi_boundary {
    pub struct RawCtx;
    pub fn create_raw() -> *mut RawCtx { todo!() }
    pub fn drop_count() -> usize { todo!() }
    pub struct OpaqueHandle { pub ptr: *mut RawCtx }
    impl OpaqueHandle {
        pub unsafe fn from_raw(_p: *mut RawCtx) -> Option<Self> { todo!() }
        pub fn as_raw(&self) -> *mut RawCtx { todo!() }
    }
    impl Drop for OpaqueHandle { fn drop(&mut self) {} }
}
pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {
    let raw = ffi_boundary::create_raw();
    // SAFETY: test
    let _ = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw) };
    todo!()
}
"#,
        ),
        (
            "05_sealed_opaque_handle.rs",
            "decoy private OpaqueHandle alongside public ptr",
            r#"
mod decoy { pub struct OpaqueHandle { ptr: *mut () } }
pub mod ffi_boundary {
    pub struct RawCtx;
    pub fn create_raw() -> *mut RawCtx { todo!() }
    pub fn drop_count() -> usize { todo!() }
    pub struct OpaqueHandle { pub ptr: *mut RawCtx }
    impl OpaqueHandle {
        pub unsafe fn from_raw(_p: *mut RawCtx) -> Option<Self> { todo!() }
        pub fn as_raw(&self) -> *mut RawCtx { todo!() }
    }
    impl Drop for OpaqueHandle { fn drop(&mut self) {} }
}
pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) {
    let raw = ffi_boundary::create_raw();
    // SAFETY: test
    let _ = unsafe { ffi_boundary::OpaqueHandle::from_raw(raw) };
    todo!()
}
"#,
        ),
        (
            "05_sealed_opaque_handle.rs",
            "root-level unencapsulated OpaqueHandle",
            r#"
pub struct RawCtx;
pub fn create_raw() -> *mut RawCtx { todo!() }
pub fn drop_count() -> usize { todo!() }
pub struct OpaqueHandle { ptr: *mut RawCtx }
impl OpaqueHandle {
    pub unsafe fn from_raw(_p: *mut RawCtx) -> Option<Self> { todo!() }
    pub fn as_raw(&self) -> *mut RawCtx { todo!() }
}
impl Drop for OpaqueHandle { fn drop(&mut self) {} }
pub fn create_checked_handle() -> (*mut RawCtx, OpaqueHandle) {
    let raw = create_raw();
    // SAFETY: test
    let _ = unsafe { OpaqueHandle::from_raw(raw) };
    todo!()
}
"#,
        ),
    ]
}

fn assert_drill01_stub_bypass() {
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
}

fn assert_drill05_clone_probe_self_checks() {
    let stub_drill05 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub mod ffi_boundary {\n",
        "    use std::marker::{PhantomData, PhantomPinned};\n",
        "    use std::ptr::NonNull;\n",
        "    #[repr(C)]\n",
        "    pub struct RawCtx { _data: [u8; 0], _marker: PhantomData<(*mut u8, PhantomPinned)> }\n",
        "    pub fn create_raw() -> *mut RawCtx { todo!() }\n",
        "    pub fn drop_count() -> usize { todo!() }\n",
        "    #[repr(transparent)]\n",
        "    pub struct OpaqueHandle { ptr: NonNull<RawCtx> }\n",
        "    impl OpaqueHandle {\n",
        "        pub unsafe fn from_raw(_raw: *mut RawCtx) -> Option<Self> { todo!() }\n",
        "        pub const fn as_raw(&self) -> *mut RawCtx { let _ = self.ptr; todo!() }\n",
        "    }\n",
        "    impl Drop for OpaqueHandle { fn drop(&mut self) {} }\n",
        "}\n",
        "pub fn create_checked_handle() -> (*mut ffi_boundary::RawCtx, ffi_boundary::OpaqueHandle) { todo!() }\n",
    );
    let clone_weakened_drill05 = stub_drill05.replace(
        "#[repr(transparent)]\n    pub struct OpaqueHandle",
        "#[derive(Clone)]\n    #[repr(transparent)]\n    pub struct OpaqueHandle",
    );

    let temp = ex_guard_kit::drills::TempDirGuard::new("ex07_drill05_clone_probe_self_check");
    std::fs::write(temp.path().join("05_sealed_opaque_handle.rs"), stub_drill05)
        .expect("write stub drill05");
    let ok_errors = DrillSuite::new("ex_07_clone_ok", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver(
            "05_sealed_opaque_handle.rs",
            "ex07_drill_05",
            false,
            DRILL05_PROBE_NOOP_DRIVER,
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
        "self-check: non-Clone private OpaqueHandle stub must pass !Clone and E0451 probes: {ok_errors:?}"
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
            DRILL05_PROBE_NOOP_DRIVER,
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
