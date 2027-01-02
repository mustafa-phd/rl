#![cfg(test)]
#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::{ParsedSource, audit_foreign_mod_ffi};

fn run_batch_stdin(request_json: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(request_json.as_bytes())
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait child");
    assert!(
        out.status.success(),
        "ex-guard-audit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[test]
fn bypass_qualified_local_u32_rejected() {
    let src = r#"
mod bad {
    pub struct u32 {
        pub s: String,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn leak(x: bad::u32) {
    let _ = x;
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.iter().any(|f| f.kind == "ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type for `bad::u32`, got: {findings:?}"
    );
}

#[test]
fn bypass_by_value_array_param_and_return_rejected() {
    let param_src = r#"
#[unsafe(no_mangle)]
pub extern "C" fn takes_array(_x: [u8; 4]) -> u8 {
    0
}
"#;
    let param_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&ParsedSource::parse(param_src).expect("parse"))
            .with_skip_cfg_test(true),
    );
    assert!(
        param_findings
            .iter()
            .any(|f| f.kind == "ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type for by-value `[u8; 4]` param, got: {param_findings:?}"
    );

    let ret_src = r#"
#[unsafe(no_mangle)]
pub extern "C" fn returns_array() -> [u8; 4] {
    [0; 4]
}
"#;
    let ret_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&ParsedSource::parse(ret_src).expect("parse"))
            .with_skip_cfg_test(true),
    );
    assert!(
        ret_findings.iter().any(|f| f.kind == "ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type for by-value `[u8; 4]` return, got: {ret_findings:?}"
    );
}

#[test]
fn valid_repr_c_struct_with_array_field_allowed() {
    let src = r#"
#[repr(C)]
pub struct Packet {
    pub header: [u8; 4],
}
#[unsafe(no_mangle)]
pub extern "C" fn take_pkt(_p: Packet) {}
#[unsafe(no_mangle)]
pub extern "C" fn take_arr_ptr(p: *const [u8; 4]) -> bool {
    !p.is_null()
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.is_empty(),
        "expected zero findings for #[repr(C)] struct with array field and array ptr, got: {findings:?}"
    );
}

#[test]
fn bypass_user_method_named_cast_rejected() {
    let src = r#"
#[repr(C)]
pub struct Foo(pub i32);
impl Foo {
    pub fn cast(&self) -> i32 {
        panic!("boom")
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn export_panic(f: &Foo) -> i32 {
    f.cast()
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "ffi_missing_catch_unwind"),
        "expected ffi_missing_catch_unwind for `Foo::cast`, got: {findings:?}"
    );
}

#[test]
fn bypass_overloadable_partial_eq_and_bitxor_rejected() {
    let eq_src = r#"
#[repr(C)]
pub struct Evil(pub i32);
impl PartialEq for Evil {
    fn eq(&self, _: &Self) -> bool {
        panic!("unwind")
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn export_eq(a: &Evil, b: &Evil) -> bool {
    a == b
}
"#;
    let eq_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&ParsedSource::parse(eq_src).expect("parse"))
            .with_skip_cfg_test(true),
    );
    assert!(
        eq_findings
            .iter()
            .any(|f| f.kind == "ffi_missing_catch_unwind"),
        "expected ffi_missing_catch_unwind for overloaded `==`, got: {eq_findings:?}"
    );

    let xor_src = r#"
#[repr(C)]
pub struct EvilBits(pub i32);
#[unsafe(no_mangle)]
pub extern "C" fn export_xor(a: EvilBits, b: EvilBits) -> i32 {
    let _ = a ^ b;
    0
}
"#;
    let xor_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&ParsedSource::parse(xor_src).expect("parse"))
            .with_skip_cfg_test(true),
    );
    assert!(
        xor_findings
            .iter()
            .any(|f| f.kind == "ffi_missing_catch_unwind"),
        "expected ffi_missing_catch_unwind for overloaded `^`, got: {xor_findings:?}"
    );
}

#[test]
fn valid_primitive_ptr_and_int_ops_allowed() {
    let src = r#"
#[unsafe(no_mangle)]
pub extern "C" fn safe_ops(p: *const u8, a: u32, b: u32) -> bool {
    !p.is_null() && (a.wrapping_add(b) == b)
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.is_empty(),
        "expected zero findings for primitive ptr/int ops, got: {findings:?}"
    );
}

#[test]
fn raw_ident_mod_type_resolves_local_ffi_types_and_helpers() {
    let src = r#"
mod r#type {
    #[repr(C)]
    pub struct Header {
        pub len: u32,
    }
    fn helper(x: u32) -> u32 {
        x.wrapping_add(1)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn export_in_raw_mod(h: Header) -> u32 {
        helper(h.len)
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.is_empty(),
        "expected zero findings inside `mod r#type`, got: {findings:?}"
    );
}

#[test]
fn per_mod_catch_unwind_shadow_isolated_and_if_loop_hoisted() {
    let isolated = r#"
mod shadowed {
    fn catch_unwind<F, R>(f: F) -> Result<R, ()>
    where
        F: FnOnce() -> R,
    {
        Ok(f())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn bad_mod_fn() -> i32 {
        catch_unwind(|| panic!("boom")).unwrap_or(0)
    }
}

mod clean {
    use std::panic::catch_unwind;
    #[unsafe(no_mangle)]
    pub extern "C" fn good_mod_fn() -> i32 {
        catch_unwind(|| 42).unwrap_or(0)
    }
}
"#;
    let findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&ParsedSource::parse(isolated).expect("parse"))
            .with_skip_cfg_test(true),
    );
    assert!(
        findings
            .iter()
            .any(|f| f.item_name == "bad_mod_fn" && f.kind == "ffi_missing_catch_unwind"),
        "expected bad_mod_fn to be flagged, got: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.item_name == "good_mod_fn"),
        "clean sibling module must not be poisoned by shadowed sibling, got: {findings:?}"
    );

    let hoisted = r#"
#[unsafe(no_mangle)]
pub extern "C" fn hoist_in_if(flag: bool) -> i32 {
    if flag {
        let r = catch_unwind(|| panic!("boom")).unwrap_or(0);
        fn catch_unwind<F, R>(f: F) -> Result<R, ()>
        where
            F: FnOnce() -> R,
        {
            Ok(f())
        }
        r
    } else {
        0
    }
}
"#;
    let hoist_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&ParsedSource::parse(hoisted).expect("parse"))
            .with_skip_cfg_test(true),
    );
    assert!(
        hoist_findings
            .iter()
            .any(|f| f.kind == "ffi_missing_catch_unwind"),
        "expected hoisted fn shadow inside `if` branch to be caught, got: {hoist_findings:?}"
    );
}

#[test]
fn batch_stdin_reports_ffi_soundness_bypasses() {
    let req = concat!(
        r#"{"requests":["#,
        r##"{"id":"f1","source":"mod bad { pub struct u32 { pub s: String } } #[unsafe(no_mangle)] pub extern \"C\" fn leak(_x: bad::u32) {}","checks":["ffi_audit"]},"##,
        r##"{"id":"f2","source":"#[unsafe(no_mangle)] pub extern \"C\" fn takes_arr(_x: [u8; 4]) -> u8 { 0 }","checks":["ffi_audit"]}"##,
        r#"]}"#
    );
    let out = run_batch_stdin(req);
    assert!(
        out.contains("ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type in batch output: {out}"
    );
}

#[test]
fn collect_ffi_items_expands_macro_structs_and_catch_unwind_shadows() {
    let src = r#"
macro_rules! def_ffi_packet {
    ($name:ident) => {
        #[repr(C)]
        pub struct $name {
            pub len: u32,
        }
    };
}

macro_rules! def_fake_guard {
    () => {
        fn catch_unwind<F, R>(f: F) -> Result<R, ()>
        where
            F: FnOnce() -> R,
        {
            Ok(f())
        }
    };
}

macro_rules! self_rec {
    () => {
        self_rec!();
    };
}

def_ffi_packet!(MacroPacket);
self_rec!();

#[unsafe(no_mangle)]
pub extern "C" fn take_macro_packet(p: MacroPacket) -> u32 {
    p.len
}

mod macro_shadowed {
    def_fake_guard!();

    #[unsafe(no_mangle)]
    pub extern "C" fn poisoned_by_macro() -> i32 {
        catch_unwind(|| panic!("boom")).unwrap_or(0)
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        !findings.iter().any(|f| f.item_name == "take_macro_packet"),
        "macro-generated #[repr(C)] struct must be FFI-safe, got: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.item_name == "poisoned_by_macro" && f.kind == "ffi_missing_catch_unwind"),
        "macro-generated catch_unwind shadow must be flagged, got: {findings:?}"
    );
}

#[test]
fn sibling_decoy_catch_unwind_does_not_poison_real_f3_and_while_loop_hoist() {
    let src = r#"
mod decoy {
    fn catch_unwind<F, R>(f: F) -> Result<R, ()>
    where
        F: FnOnce() -> R,
    {
        Ok(f())
    }
}

mod real {
    use std::panic::catch_unwind;

    #[unsafe(no_mangle)]
    pub extern "C" fn f3() -> i32 {
        catch_unwind(|| 7).unwrap_or(0)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn hoist_in_while(mut flag: bool) -> i32 {
    while flag {
        let _ = catch_unwind(|| panic!("boom")).unwrap_or(0);
        fn catch_unwind<F, R>(f: F) -> Result<R, ()>
        where
            F: FnOnce() -> R,
        {
            Ok(f())
        }
        flag = false;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn hoist_in_loop() -> i32 {
    loop {
        let _ = catch_unwind(|| panic!("boom")).unwrap_or(0);
        fn catch_unwind<F, R>(f: F) -> Result<R, ()>
        where
            F: FnOnce() -> R,
        {
            Ok(f())
        }
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        !findings.iter().any(|f| f.item_name == "f3"),
        "real::f3 must have zero findings when sibling decoy shadows catch_unwind, got: {findings:?}"
    );
    for fn_name in ["hoist_in_while", "hoist_in_loop"] {
        assert!(
            findings
                .iter()
                .any(|f| f.item_name == fn_name && f.kind == "ffi_missing_catch_unwind"),
            "expected hoisted shadow inside `{fn_name}` to be caught, got: {findings:?}"
        );
    }
}

#[test]
fn raw_ident_mod_keyword_resolves_local_ffi_types_and_helpers() {
    let src = r#"
mod r#mod {
    #[repr(C)]
    pub struct SafePair {
        pub a: i32,
        pub b: i32,
    }

    pub struct BadPair {
        pub name: String,
    }

    pub fn infallible_first(p: SafePair) -> i32 {
        p.a
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn export_safe(p: SafePair) -> i32 {
        infallible_first(p)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn export_qualified_safe(p: r#mod::SafePair) -> i32 {
    r#mod::infallible_first(p)
}

#[unsafe(no_mangle)]
pub extern "C" fn export_qualified_bad(p: r#mod::BadPair) -> i32 {
    std::panic::catch_unwind(|| {
        let _ = p;
        0
    })
    .unwrap_or(0)
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse r#mod");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        !findings
            .iter()
            .any(|f| f.item_name == "export_safe" || f.item_name == "export_qualified_safe"),
        "expected zero findings for r#mod::SafePair and r#mod::infallible_sum, got: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.item_name == "export_qualified_bad" && f.kind == "ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type for r#mod::BadPair, got: {findings:?}"
    );
}
