#![cfg(test)]
#![forbid(unsafe_code)]

mod ast_bypass_regressions {
    pub mod batch_stdin;
    pub mod ebpf_and_ffi;
    #[cfg(feature = "cli")]
    pub mod guard_hardening;
    pub mod guardrail_consolidation;
    pub mod level06_audit_hardening;
    pub mod macros_and_hygiene;
    pub mod raw_ident_guards;
    pub mod typestate_and_stubs;
    pub mod unbounded_capacity_and_sealing_regressions;
    pub mod unified_ast_and_clock_guards;
}

use ex_guard_audit::{
    AuditContext, CfgTestPolicy, CrateTypestateContext, ParsedSource, audit_anti_golfing,
    audit_app_state_and_order_by, audit_blocking_in_async, audit_ctor_safety,
    audit_discarded_audit_log, audit_ebpf_unchecked_data_add, audit_extern_c_requires_catch_unwind,
    audit_fail_closed_clock, audit_monotonic_counter_arithmetic, audit_safe_raw_ptr_write,
    audit_safe_unsafe_fn_trampoline, audit_token_issuer_secret, audit_typestate,
};
use std::io::Write;
use std::process::{Command, Stdio};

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
    let findings = audit_typestate(&{
        let mut _c = ex_guard_audit::AuditContext::new(&parsed).with_typestate_options(true, true);
        if let Some(_t) = Some(&ctx) {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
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
        !audit_typestate(&{
            let mut _c =
                ex_guard_audit::AuditContext::new(&parsed_glob).with_typestate_options(true, true);
            if let Some(_t) = Some(&ctx) {
                _c = _c.with_typestate_ctx(_t);
            }
            _c
        })
        .is_empty(),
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
    let valid_findings = audit_typestate(&{
        let mut _c =
            ex_guard_audit::AuditContext::new(&parsed_valid).with_typestate_options(true, true);
        if let Some(_t) = Some(&ctx) {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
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
    let findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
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
    let valid_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_valid).with_skip_cfg_test(true),
    );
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
        let findings = audit_token_issuer_secret(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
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
        audit_token_issuer_secret(
            &ex_guard_audit::AuditContext::new(&parsed_valid).with_skip_cfg_test(true)
        )
        .is_empty(),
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
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed_wrap).with_skip_cfg_test(true)
        )
        .is_empty(),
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
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed_atomic).with_skip_cfg_test(true)
        )
        .is_empty(),
        "expected safe_raw_ptr_write finding for AtomicPtr<u8>"
    );

    let raw_addr_tainted = r#"
pub fn write_raw_addr_param(p: *mut u8) {
    unsafe { *(&raw mut *p) = 1; }
}
"#;
    let parsed_raw_tainted = ParsedSource::parse(raw_addr_tainted).expect("parse raw_addr");
    assert!(
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed_raw_tainted).with_skip_cfg_test(true)
        )
        .is_empty(),
        "expected safe_raw_ptr_write finding for `&raw mut *p` on raw ptr param"
    );

    let raw_addr_safe = r#"
pub fn write_raw_addr(x: &mut u8) {
    unsafe { *(&raw mut *x) = 1; }
}
"#;
    let parsed_raw_safe = ParsedSource::parse(raw_addr_safe).expect("parse raw_addr_safe");
    assert!(
        audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed_raw_safe).with_skip_cfg_test(true)
        )
        .is_empty(),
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
        !audit_safe_unsafe_fn_trampoline(&ex_guard_audit::AuditContext::new(&parsed_fn)).is_empty(),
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
    let findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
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
        audit_app_state_and_order_by(
            &ex_guard_audit::AuditContext::new(&parsed_valid).with_skip_cfg_test(true)
        )
        .is_empty(),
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
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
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

#[test]
fn bypass_extern_c_catch_unwind_dead_decoy_and_shadowed_rejected() {
    let bypasses = [
        (
            "dead if false branch with catch_unwind",
            r#"
pub extern "C" fn dead_branch() -> i32 {
    if false {
        let _ = std::panic::catch_unwind(|| 0);
    }
    0
}
"#,
        ),
        (
            "unreachable catch_unwind after early return",
            r#"
pub extern "C" fn dead_after_return() -> i32 {
    return 0;
    let _ = std::panic::catch_unwind(|| 0);
}
"#,
        ),
        (
            "decoy catch_unwind before unguarded panic",
            r#"
pub extern "C" fn decoy_panic() -> i32 {
    let _ = std::panic::catch_unwind(|| {});
    panic!("unguarded")
}
"#,
        ),
        (
            "decoy catch_unwind before unguarded fallible call",
            r#"
fn may_panic() -> i32 { panic!("boom") }
pub extern "C" fn decoy_call() -> i32 {
    let _ = std::panic::catch_unwind(|| {});
    may_panic()
}
"#,
        ),
        (
            "local mod std shadowing std::panic::catch_unwind",
            r#"
pub extern "C" fn shadowed_std() -> i32 {
    mod std {
        pub mod panic {
            pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
        }
    }
    std::panic::catch_unwind(|| 0).unwrap_or(-1)
}
"#,
        ),
        (
            "local mod panic shadowing panic::catch_unwind",
            r#"
pub extern "C" fn shadowed_panic() -> i32 {
    mod panic {
        pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
    }
    panic::catch_unwind(|| 0).unwrap_or(-1)
}
"#,
        ),
        (
            "local fn catch_unwind stub",
            r#"
pub extern "C" fn shadowed_fn() -> i32 {
    fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
    catch_unwind(|| 0).unwrap_or(-1)
}
"#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass");
        let findings =
            audit_extern_c_requires_catch_unwind(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "extern_c_missing_catch_unwind"),
            "extern_c_catch_unwind must reject ({desc}), got: {findings:?}"
        );
    }

    let valid_cases = [
        (
            "direct std::panic::catch_unwind wrapping closure",
            r#"
pub extern "C" fn safe_export(x: i32) -> i32 {
    std::panic::catch_unwind(|| x.wrapping_add(1)).unwrap_or(-1)
}
"#,
        ),
        (
            "AssertUnwindSafe wrapping closure",
            r#"
pub extern "C" fn safe_export_assert(ptr: *mut i32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ptr;
        0
    }))
    .unwrap_or(-1)
}
"#,
        ),
    ];

    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid");
        let findings =
            audit_extern_c_requires_catch_unwind(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "extern_c_catch_unwind must accept ({desc}), got: {findings:?}"
        );
    }
}

#[test]
fn bypass_ebpf_unchecked_data_add_shadowing_and_tuple_destructuring() {
    let shadowed_src = r#"
pub fn xdp_shadow(ctx: &XdpContext) -> usize {
    let data = ctx.data();
    {
        let data = 0usize;
        let _ = data + 1;
    }
    data + 14
}
"#;
    let parsed_shadow = ParsedSource::parse(shadowed_src).expect("parse shadowed");
    let shadow_findings =
        audit_ebpf_unchecked_data_add(&ex_guard_audit::AuditContext::new(&parsed_shadow));
    assert_eq!(
        shadow_findings.len(),
        1,
        "expected exactly 1 finding for outer tainted `data + 14` (not inner shadowed `data + 1`), got: {shadow_findings:?}"
    );
    assert_eq!(shadow_findings[0].kind, "ebpf_unchecked_data_add");
    assert_eq!(shadow_findings[0].line, 8);

    let tuple_src = r#"
pub fn xdp_tuple(ctx: &XdpContext) -> usize {
    let (data, end) = (ctx.data(), ctx.data_end());
    let _safe_end = end + 14;
    let mut off = data + 14;
    let (mut p, _) = (ctx.data(), 0usize);
    p += 8;
    let ((nested, _), _) = ((ctx.data(), 0usize), ctx.data_end());
    off + nested
}
"#;
    let parsed_tuple = ParsedSource::parse(tuple_src).expect("parse tuple");
    let tuple_findings =
        audit_ebpf_unchecked_data_add(&ex_guard_audit::AuditContext::new(&parsed_tuple));
    assert_eq!(
        tuple_findings.len(),
        3,
        "expected 3 findings for tuple-destructured `+`, `+=`, and nested tuple `+`, got: {tuple_findings:?}"
    );
    let lines: Vec<usize> = tuple_findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, vec![5, 7, 9]);

    let valid_tuple_src = r#"
pub fn xdp_tuple_checked(ctx: &XdpContext) -> Option<usize> {
    let (data, end) = (ctx.data(), ctx.data_end());
    let next = data.checked_add(14)?;
    if next > end { None } else { Some(next) }
}
"#;
    let parsed_valid = ParsedSource::parse(valid_tuple_src).expect("parse valid tuple");
    let valid_findings =
        audit_ebpf_unchecked_data_add(&ex_guard_audit::AuditContext::new(&parsed_valid));
    assert!(
        valid_findings.is_empty(),
        "expected zero findings for checked_add on tuple-destructured data, got: {valid_findings:?}"
    );
}

#[test]
fn unified_five_guards_close_all_bypass_vectors_and_preserve_clean_controls() {
    type AuditFn = fn(&AuditContext<'_>) -> Vec<ex_guard_audit::SecurityAuditFinding>;
    let run = |f: AuditFn, (k, n): (&str, usize), bad: &str, ok: &str| {
        let p = ParsedSource::parse(bad).expect(k);
        let c = AuditContext::new(&p).with_cfg_policy(CfgTestPolicy::SkipTests);
        let res = f(&c);
        let lines: std::collections::BTreeSet<_> =
            res.iter().filter(|x| x.kind == k).map(|x| x.line).collect();
        assert_eq!(lines.len(), n, "{k}: got lines {lines:?}");
        let p = ParsedSource::parse(ok).expect(k);
        assert!(f(&AuditContext::new(&p).with_cfg_policy(CfgTestPolicy::SkipTests)).is_empty());
    };
    run(
        audit_ctor_safety,
        ("ctor_unbounded_alloc", 13),
        "pub struct S; impl S {\npub fn new_0(n: usize) -> Vec<u8> { Vec::with_capacity(n) }\npub fn new_1(n: usize) -> Vec<u8> { unsafe { Vec::with_capacity(n) } }\npub fn new_2(n: usize) -> Vec<u8> { loop { break Vec::with_capacity(n); } }\npub fn new_3(n: usize) -> Vec<u8> { dbg!(Vec::with_capacity(n)) }\npub fn new_4(n: usize) -> [Vec<u8>; 2] { [Vec::with_capacity(n); 2] }\npub fn new_5(n: usize, a: &[u8]) -> u8 { a[Vec::<u8>::with_capacity(n).len()] }\npub fn new_6(n: usize) -> core::ops::Range<usize> { 0..Vec::<u8>::with_capacity(n).len() }\npub fn new_7(n: usize) { println!(\"{:?}\", Vec::<u8>::with_capacity(n)); }\npub fn new_8(n: usize) { fn h(n: usize) -> Vec<u8> { Vec::with_capacity(n) } let _ = h(n); }\npub fn new_9(n: usize, h: H) -> HashMap<u8, u8, H> { HashMap::with_capacity_and_hasher(n, h) }\npub fn new_10(n: usize) -> Vec<u8> { let mut v = Vec::new(); Vec::r#reserve(&mut v, n); v }\npub fn new_11(n: usize) -> Vec<u8> { let mut v = Vec::new(); Vec::reserve_exact(&mut v, n); v }\npub fn new_12(n: usize) -> Vec<u8> { vec![0u8; n] }\n}",
        "pub struct S; impl S { pub fn new(n: usize) -> Option<Vec<u8>> { if n > 64 { return None; } Some(vec![0u8; n]) } }",
    );
    run(
        audit_discarded_audit_log,
        ("discarded_audit_log", 6),
        "pub fn a0() { let _ = append_audit_log(); }\npub fn a1() { sink({ let _ = append_audit_log(); }); }\npub fn a2() { sink(r#drop(r#append_audit_log())); }\npub fn a3(x: X) { x.put({ let _ = append_audit_log(); }); }\npub fn a4() { wrap!(let _ = append_audit_log();); }\nmacro_rules! g { () => { pub fn a5() { Result::r#ok(append_audit_log()); } }; } g!();",
        "pub fn f() -> Result<(), ()> { append_audit_log()?; Ok(()) }",
    );
    run(
        audit_blocking_in_async,
        ("blocking_in_async", 2),
        "pub async fn b0() { let _ = std::fs::read_to_string(\"a\"); }\npub async fn b1() { let _ = tokio::task::spawn_blocking({ dbg!(std::fs::read_to_string(\"a\")); move || {} }); }",
        "pub async fn f() { let _ = tokio::task::spawn_blocking(|| std::fs::read_to_string(\"a\")); }",
    );
    run(
        audit_fail_closed_clock,
        ("fail_open_duration_since", 9),
        "pub fn c0() -> Duration { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() }\npub fn c1() -> Duration { Result::unwrap_or_default(SystemTime::now().duration_since(UNIX_EPOCH)) }\npub fn c2() -> Duration { Result::unwrap_or(SystemTime::now().duration_since(UNIX_EPOCH), Duration::ZERO) }\npub fn c3() -> Duration { Result::unwrap_or_else(SystemTime::now().duration_since(UNIX_EPOCH), |_| Duration::ZERO) }\npub fn c4() -> u64 { Result::map_or(SystemTime::now().duration_since(UNIX_EPOCH), 0, |d| d.as_secs()) }\npub fn c5() -> u64 { Result::map_or_else(SystemTime::now().duration_since(UNIX_EPOCH), |_| 0, |d| d.as_secs()) }\npub fn c6() { dbg!(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()); }\nmacro_rules! g { () => { pub fn c7() -> Duration { Result::unwrap_or_default(SystemTime::now().duration_since(UNIX_EPOCH)) } }; } g!();\npub fn c8() -> Duration { match SystemTime::now().duration_since(UNIX_EPOCH) { Ok(d) => d, r#Err => Duration::ZERO } }",
        "pub fn f() -> Result<Duration, ()> { SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| ()) }",
    );
    run(
        audit_monotonic_counter_arithmetic,
        ("forbidden_monotonic_counter_add", 9),
        "pub fn d0(s: &mut S) { s.wal_seq = s.wal_seq.saturating_add(1); }\npub fn d1(s: &mut S) { let _ = s.wal_seq.overflowing_add(1); }\npub fn d2(s: &mut S) { let _ = u64::unchecked_add(s.ack_seq, 1); }\npub fn d3(s: &mut S) { let _ = s.next_seq.saturating_add_signed(1); }\npub fn d4(s: &mut S) { s.current_term += 1; }\npub fn d5(s: &mut S) { s.wal_seq = s.wal_seq + 1; }\npub fn d6(s: &mut S) { let mut seq = s.next_lease_token; seq += 1; }\npub fn d7(s: &mut S) { let next = s.wal_seq + 1; s.wal_seq = next; }\nmacro_rules! g { () => { pub fn d8(s: &mut S) { s.wal_seq += 1; } }; } g!();",
        "pub fn f(s: &mut S) -> Option<u64> { let seq = s.wal_seq; { let seq = 0u64; let _ = seq.saturating_add(1); } seq.checked_add(1) }",
    );
}
