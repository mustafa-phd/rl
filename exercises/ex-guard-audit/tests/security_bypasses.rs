#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::{
    CrateTypestateContext, ParsedSource, audit_anti_golfing, audit_app_state_and_order_by,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline, audit_token_issuer_secret,
    audit_typestate_with_context,
};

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
fn bypass_typestate_pub_use_sealed_rejected() {
    let bypass = r#"
pub mod auth {
    mod sealed {
        pub trait Sealed {}
    }
    pub use sealed::Sealed;
    pub trait State: sealed::Sealed {}
    pub struct Init(());
    pub struct Ready(());
    impl sealed::Sealed for Init {}
    impl sealed::Sealed for Ready {}
    impl State for Init {}
    impl State for Ready {}
    pub struct Builder<S: State> {
        _marker: core::marker::PhantomData<fn() -> S>,
    }
}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse bypass");
    let ctx = CrateTypestateContext::default();
    let findings = audit_typestate_with_context(&parsed, true, true, Some(&ctx));
    assert!(
        !findings.is_empty(),
        "expected typestate finding for `pub use sealed::Sealed`, got none"
    );

    let bypass_glob = r#"
pub mod auth {
    mod sealed {
        pub trait Sealed {}
    }
    pub use sealed::*;
    pub trait State: sealed::Sealed {}
    pub struct Init(());
    impl sealed::Sealed for Init {}
    impl State for Init {}
    pub struct Builder<S: State> {
        _marker: core::marker::PhantomData<fn() -> S>,
    }
}
"#;
    let parsed_glob = ParsedSource::parse(bypass_glob).expect("parse glob bypass");
    assert!(
        !audit_typestate_with_context(&parsed_glob, true, true, Some(&ctx)).is_empty(),
        "expected typestate finding for `pub use sealed::*`"
    );

    let valid = r#"
pub mod auth {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait State: sealed::Sealed {}
    pub struct Init(());
    impl sealed::Sealed for Init {}
    impl State for Init {}
    pub struct Builder<S: State> {
        _marker: core::marker::PhantomData<fn() -> S>,
    }
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid");
    let valid_findings = audit_typestate_with_context(&parsed_valid, true, true, Some(&ctx));
    assert!(
        valid_findings.is_empty(),
        "expected zero findings for properly sealed typestate, got: {valid_findings:?}"
    );
}

#[test]
fn bypass_shadowed_local_secret_wrapper_rejected() {
    let bypass = r#"
pub struct Secret(pub String);
pub struct AppState {
    pub api_secret: Secret,
}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse bypass");
    let findings = audit_app_state_and_order_by(&parsed);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "app_state_raw_secret_field"),
        "expected app_state_raw_secret_field for local `struct Secret(pub String)`, got: {findings:?}"
    );

    let valid = r#"
pub struct AppState {
    api_secret: secrecy::SecretString,
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid");
    let valid_findings = audit_app_state_and_order_by(&parsed_valid);
    assert!(
        valid_findings.is_empty(),
        "expected zero findings for external SecretString, got: {valid_findings:?}"
    );
}

#[test]
fn bypass_token_issuer_str_slice_returns_rejected() {
    let cases = [
        (
            "box_str",
            r#"pub fn issue_session_token() -> Box<str> { "raw".into() }"#,
        ),
        (
            "cow_str",
            r#"pub fn issue_csrf_token() -> Cow<'static, str> { Cow::Borrowed("raw") }"#,
        ),
        (
            "ref_str",
            r#"pub fn issue_api_token() -> &'static str { "raw" }"#,
        ),
    ];
    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_token_issuer_secret(&parsed);
        assert!(
            findings.iter().any(|f| f.kind == "token_issuer_secret"),
            "case `{label}` must emit token_issuer_secret, got: {findings:?}"
        );
    }

    let valid = r#"
pub fn issue_session_token() -> SecretString {
    SecretString::from("ok")
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid");
    assert!(
        audit_token_issuer_secret(&parsed_valid).is_empty(),
        "valid SecretString return should pass"
    );
}

#[test]
fn bypass_wrapped_ptr_atomic_ptr_raw_addr_and_trampoline_rejected() {
    let ptr_wrap = r#"
pub struct PtrWrap(pub *mut u8);
pub fn write_wrap(w: PtrWrap, v: u8) {
    unsafe { *w.0 = v; }
}
"#;
    let parsed_wrap = ParsedSource::parse(ptr_wrap).expect("parse ptr_wrap");
    assert!(
        !audit_safe_raw_ptr_write(&parsed_wrap, true).is_empty(),
        "expected safe_raw_ptr_write finding for PtrWrap(*mut u8)"
    );

    let atomic_ptr = r#"
use core::sync::atomic::{AtomicPtr, Ordering};
pub fn write_atomic(p: AtomicPtr<u8>, v: u8) {
    unsafe { *p.load(Ordering::Relaxed) = v; }
}
"#;
    let parsed_atomic = ParsedSource::parse(atomic_ptr).expect("parse atomic_ptr");
    assert!(
        !audit_safe_raw_ptr_write(&parsed_atomic, true).is_empty(),
        "expected safe_raw_ptr_write finding for AtomicPtr<u8>"
    );

    let raw_addr_tainted = r#"
pub fn write_raw_addr_param(p: *mut u8) {
    unsafe { *(&raw mut *p) = 1; }
}
"#;
    let parsed_raw_tainted = ParsedSource::parse(raw_addr_tainted).expect("parse raw_addr");
    assert!(
        !audit_safe_raw_ptr_write(&parsed_raw_tainted, true).is_empty(),
        "expected safe_raw_ptr_write finding for `&raw mut *p` on raw ptr param"
    );

    let raw_addr_safe = r#"
pub fn write_raw_addr(x: &mut u8) {
    unsafe { *(&raw mut *x) = 1; }
}
"#;
    let parsed_raw_safe = ParsedSource::parse(raw_addr_safe).expect("parse raw_addr_safe");
    assert!(
        audit_safe_raw_ptr_write(&parsed_raw_safe, true).is_empty(),
        "safe `&raw mut *x` on `&mut u8` should not false-positive"
    );

    let fn_wrap = r#"
pub struct FnWrap(pub unsafe fn());
pub fn run_wrap(w: FnWrap) {
    unsafe { (w.0)(); }
}
"#;
    let parsed_fn = ParsedSource::parse(fn_wrap).expect("parse fn_wrap");
    assert!(
        !audit_safe_unsafe_fn_trampoline(&parsed_fn).is_empty(),
        "expected safe_unsafe_fn_trampoline finding for FnWrap(unsafe fn())"
    );
}

#[test]
fn bypass_order_by_format_args_rejected() {
    let bypass = r#"
pub fn query_sorted(col: &str) -> String {
    std::fmt::format(format_args!("SELECT * FROM users ORDER BY {}", col))
}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse bypass");
    let findings = audit_app_state_and_order_by(&parsed);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "order_by_format_interpolation"),
        "expected order_by_format_interpolation for format_args!, got: {findings:?}"
    );

    let valid = r#"
pub fn query_sorted(asc: bool) -> &'static str {
    if asc {
        "SELECT * FROM users ORDER BY id ASC"
    } else {
        "SELECT * FROM users ORDER BY id DESC"
    }
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid");
    assert!(
        audit_app_state_and_order_by(&parsed_valid).is_empty(),
        "static ORDER BY branches should pass"
    );
}

#[test]
fn anti_golfing_catches_control_flow_if_else_and_ufcs_bool_then() {
    let src = r#"
pub fn golfed(cond: bool) -> Result<(), &'static str> {
    if cond { return Err("bad") } else { return Ok(()) }
}
pub fn golfed_ufcs(cond: bool, x: &mut u32) {
    bool::then(cond, || { *x += 1; });
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_anti_golfing(&parsed);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "anti_golfing_compressed_if_else"),
        "expected anti_golfing_compressed_if_else for single-line if/else return, got: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == "anti_golfing_then_stmt"),
        "expected anti_golfing_then_stmt for UFCS bool::then, got: {findings:?}"
    );
}

#[test]
fn batch_stdin_reports_security_bypasses() {
    let req = concat!(
        r#"{"requests":["#,
        r#"{"id":"b1","source":"pub fn q(c: &str) -> String { std::fmt::format(format_args!(\"SELECT * FROM t ORDER BY {}\", c)) }","checks":["app_state_and_order_by"]},"#,
        r#"{"id":"b2","source":"pub fn issue_session_token() -> Box<str> { \"x\".into() }","checks":["token_issuer_secret"]}"#,
        r#"]}"#
    );
    let out = run_batch_stdin(req);
    assert!(
        out.contains("order_by_format_interpolation"),
        "expected order_by_format_interpolation in batch output: {out}"
    );
    assert!(
        out.contains("token_issuer_secret"),
        "expected token_issuer_secret in batch output: {out}"
    );
}
