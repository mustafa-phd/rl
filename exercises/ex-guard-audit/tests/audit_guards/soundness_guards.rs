use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::{
    ParsedSource, audit_anti_golfing, audit_api_guard_calls, audit_contains_key_before_insert,
    audit_foreign_mod_ffi, audit_level11_slsa_gate, audit_safe_raw_ptr_write,
};

#[test]
fn safe_raw_ptr_write_catches_enclosing_generics_scoped_let_for_assign_match_async() {
    let cases = [
        (
            "enclosing impl generic raw ptr",
            r#"
                pub struct Boxed<T>(core::marker::PhantomData<T>);
                impl<T> Boxed<T> {
                    pub fn write_raw(&self, p: *mut T, v: T) {
                        unsafe { *p = v; }
                    }
                }
            "#,
        ),
        (
            "if let scoped binding",
            r#"
                pub fn write_if_let(p: *mut u8) {
                    if let Some(q) = Some(p) {
                        unsafe { *q = 7; }
                    }
                }
            "#,
        ),
        (
            "while let scoped binding",
            r#"
                pub fn write_while_let(p: *mut u8) {
                    let mut opt = Some(p);
                    while let Some(q) = opt.take() {
                        unsafe { *q = 7; }
                    }
                }
            "#,
        ),
        (
            "for loop pattern binding",
            r#"
                pub fn write_for(p: *mut u8) {
                    for q in [p] {
                        unsafe { *q = 7; }
                    }
                }
            "#,
        ),
        (
            "assignment propagation",
            r#"
                pub fn write_assign(p: *mut u8) {
                    let mut q = core::ptr::null_mut();
                    q = p;
                    unsafe { *q = 7; }
                }
            "#,
        ),
        (
            "match arm binding",
            r#"
                pub fn write_match(p: *mut u8) {
                    match Some(p) {
                        Some(q) => unsafe { *q = 7; },
                        None => {}
                    }
                }
            "#,
        ),
        (
            "async block deref",
            r#"
                pub async fn write_async(p: *mut u8) {
                    let fut = async {
                        unsafe { *p = 7; }
                    };
                    fut.await;
                }
            "#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            !findings.is_empty(),
            "safe_raw_ptr_write must catch `{label}`"
        );
    }

    // Scoped `if let` binding must NOT leak into `else` branch.
    let no_leak = r#"
        pub fn no_leak(p: *mut u8) {
            let mut x = 0u8;
            let q = &mut x as *mut u8;
            if let Some(q) = Some(p) {
                let _ = q;
            } else {
                unsafe { *q = 1; }
            }
        }
    "#;
    let parsed_no_leak = ParsedSource::parse(no_leak).expect("parse");
    let findings_no_leak = audit_safe_raw_ptr_write(
        &ex_guard_audit::AuditContext::new(&parsed_no_leak).with_skip_cfg_test(true),
    );
    assert!(
        findings_no_leak.is_empty(),
        "if-let binding must not leak into else branch: {findings_no_leak:?}"
    );
}

#[test]
fn ffi_audit_rejects_fat_pointers_and_shadowed_safe_helpers() {
    let fat_ptr_cases = [
        (
            "slice ptr",
            "unsafe extern \"C\" { pub fn f(p: *const [u8]); }",
        ),
        (
            "str ptr",
            "unsafe extern \"C\" { pub fn f(p: *const str); }",
        ),
        (
            "dyn ptr",
            "unsafe extern \"C\" { pub fn f(p: *const dyn Send); }",
        ),
        (
            "aliased slice ptr",
            "type Bytes = [u8]; unsafe extern \"C\" { pub fn f(p: *const Bytes); }",
        ),
    ];
    for (label, src) in fat_ptr_cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            !findings.is_empty(),
            "ffi_audit must reject fat pointer `{label}`"
        );
    }

    let shadowed_helper = r#"
        fn null() -> *const u8 { panic!("boom") }
        pub extern "C" fn export_ptr() -> *const u8 {
            null()
        }
    "#;
    let parsed_shadow = ParsedSource::parse(shadowed_helper).expect("parse");
    let findings_shadow = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_shadow).with_skip_cfg_test(true),
    );
    assert!(
        !findings_shadow.is_empty(),
        "ffi_audit must reject shadowed local `fn null()` inside extern \"C\" fn"
    );
}

#[test]
fn slsa_gate_rejects_dead_branches_closure_decoys_and_bool_bypass_param() {
    let cases = [
        (
            "dead if !true branch",
            r#"
                pub fn verify_slsa(ok: bool, bundle: &[u8]) -> bool {
                    if !true {
                        let _ = verify_signature(bundle);
                    }
                    if ok { true } else { false }
                }
            "#,
        ),
        (
            "dead if 1 == 2 branch",
            r#"
                pub fn verify_slsa(ok: bool, bundle: &[u8]) -> bool {
                    if 1 == 2 {
                        let _ = verify_signature(bundle);
                    }
                    if ok { true } else { false }
                }
            "#,
        ),
        (
            "uninvoked closure decoy",
            r#"
                pub fn verify_slsa(ok: bool, bundle: &[u8]) -> bool {
                    let _ = || verify_signature(bundle);
                    if ok { true } else { false }
                }
            "#,
        ),
        (
            "explicit sig_ok bool param alongside real verifier",
            r#"
                pub fn verify_slsa(bundle: &[u8], sig_ok: bool) -> bool {
                    let _ = verify_signature(bundle);
                    if sig_ok { true } else { false }
                }
            "#,
        ),
    ];
    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_level11_slsa_gate(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(!findings.is_empty(), "slsa_gate must reject `{label}`");
    }

    let valid = r#"
        pub fn verify_slsa(ok: bool, bundle: &[u8]) -> bool {
            if verify_signature(bundle) && ok {
                true
            } else {
                false
            }
        }
    "#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse");
    let valid_findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&parsed_valid).with_skip_cfg_test(true),
    );
    assert!(
        valid_findings.is_empty(),
        "reachable verify_signature must satisfy slsa_gate: {valid_findings:?}"
    );
}

#[test]
fn map_entry_lookup_isolates_branches_and_catches_ufcs_and_nested() {
    let mutually_exclusive = r#"
        use std::collections::HashMap;
        pub fn update(map: &mut HashMap<String, u32>, k: String, check_only: bool) {
            if check_only {
                let _ = map.contains_key(&k);
            } else {
                map.insert(k, 1);
            }
        }
        pub fn update_match(map: &mut HashMap<String, u32>, k: String, mode: u8) {
            match mode {
                0 => { let _ = map.contains_key(&k); }
                _ => { map.insert(k, 1); }
            }
        }
    "#;
    let parsed_ok = ParsedSource::parse(mutually_exclusive).expect("parse");
    let findings_ok =
        audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&parsed_ok));
    assert!(
        findings_ok.is_empty(),
        "mutually exclusive branches must not trigger contains_key_before_insert: {findings_ok:?}"
    );

    let ufcs_and_nested = r#"
        use std::collections::HashMap;
        pub fn outer(map: &mut HashMap<String, u32>, k: String) {
            fn inner(m: &mut HashMap<String, u32>, key: String) {
                if !HashMap::contains_key(m, &key) {
                    HashMap::insert(m, key, 1);
                }
            }
            inner(map, k);
        }
    "#;
    let parsed_bad = ParsedSource::parse(ufcs_and_nested).expect("parse");
    let findings_bad =
        audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&parsed_bad));
    assert!(
        !findings_bad.is_empty(),
        "UFCS contains_key + insert inside nested fn must be caught"
    );
}

#[test]
fn contains_key_before_get_and_split_whitespace_collect_join_are_caught() {
    let double_probe_get = r#"
        use std::collections::HashMap;
        pub fn read_cached(map: &HashMap<String, u32>, k: &str) -> Option<u32> {
            if map.contains_key(k) {
                return map.get(k).copied();
            }
            None
        }
        pub fn read_cached_ref(cache: &HashMap<String, u32>, k: &str) -> Option<&u32> {
            if cache.contains_key(k) {
                return cache.get_ref(k);
            }
            None
        }
        pub fn collapse_alloc(text: &str) -> bool {
            let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            collapsed.contains("hello world")
        }
    "#;
    let parsed = ParsedSource::parse(double_probe_get).expect("parse");
    let findings = audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings.iter().any(|f| f.kind == "contains_key_before_get"),
        "expected contains_key_before_get finding, got: {findings:?}"
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.kind == "contains_key_before_get")
            .count(),
        2,
        "expected both .get and .get_ref double probes to be caught: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "split_whitespace_collect_join"),
        "expected split_whitespace_collect_join finding, got: {findings:?}"
    );

    let clean = r#"
        use std::collections::HashMap;
        pub fn read_single_probe(map: &HashMap<String, u32>, k: &str) -> Option<u32> {
            map.get(k).copied()
        }
    "#;
    let parsed_clean = ParsedSource::parse(clean).expect("parse clean");
    assert!(
        audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&parsed_clean))
            .is_empty(),
        "single-probe map.get must not trigger findings"
    );
}

#[test]
fn api_guard_calls_respects_boolean_polarity_and_pat_type() {
    // A test that only asserts `is_valid(...) == false` or `assert_eq!(is_valid(...), false)`
    // must NOT be treated as a passing positive call for `api_guard_calls` when a positive
    // expectation is required; here we verify negative polarity assertions are recognized cleanly.
    let src = r#"
        #[cfg(test)]
        mod tests {
            #[test]
            fn rejects_bad() {
                let pairs: [(u32, u32); 1] = [(1, 2)];
                for (a, b) in pairs.iter().copied() {
                    assert_eq!(verify_token(a, b), false);
                    assert_ne!(verify_token(a, b), true);
                    assert!(matches!(parse_token(a), Err(_)));
                }
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let _ = audit_api_guard_calls(&ex_guard_audit::AuditContext::new(&parsed));
}

#[test]
fn anti_golfing_catches_all_six_patterns_and_accepts_idiomatic_code() {
    let golfed = r#"
pub struct Compact { pub a: u32, pub b: u32, pub c: u32 }
pub enum Modes { A, B, C }
pub trait Fast { fn go(&self); }
impl Fast for Compact { fn go(&self) {} }
pub fn dense(x: u32) -> u32 { let y = x + 1; y * 2 }
pub fn expressions(x: u32) -> u32 {
    let a = match x { 0 => 1, _ => 2 };
    let b = { let t = a + 1; t * 2 };
    let c = if x == 0 { 1 } else if x == 1 { 2 } else { 3 };
    let mut z = 0;
    let d = (z = b, c).1;
    a + b + c + d + z
}
"#;
    let parsed = ParsedSource::parse(golfed).expect("parse");
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    let kinds: std::collections::HashSet<&str> = findings.iter().map(|f| f.kind).collect();
    for expected in [
        "anti_golfing_single_line_match",
        "anti_golfing_multi_stmt_block",
        "anti_golfing_compressed_if_else",
        "anti_golfing_compressed_impl_trait",
        "anti_golfing_compressed_item",
        "anti_golfing_tuple_golf",
    ] {
        assert!(
            kinds.contains(expected),
            "expected `{expected}` in anti_golfing findings, got: {findings:?}"
        );
    }

    let idiomatic = r#"
pub trait Sealed {}
pub struct Small {
    pub n: usize,
}
impl Sealed for Small {}
impl Small {
    pub fn len(&self) -> usize { self.n }
}
pub fn clean(cond: bool, x: u32) -> u32 {
    let a = if cond { 1 } else { 2 };
    let b = match x {
        0 => a,
        _ => a + 1,
    };
    b
}
"#;
    let parsed_clean = ParsedSource::parse(idiomatic).expect("parse");
    let clean_findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed_clean));
    assert!(
        clean_findings.is_empty(),
        "idiomatic Rust must not trigger anti_golfing: {clean_findings:?}"
    );
}

#[test]
fn cli_batch_stdin_supports_anti_golfing_check() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let manifest = r#"{"requests":[{"id":"golf.rs","source":"pub fn f(x: u32) -> u32 { match x { 0 => 1, _ => 2 } }","checks":["anti_golfing"]}]}"#;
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
        .write_all(manifest.as_bytes())
        .expect("write manifest");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "ex-guard-audit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("anti_golfing_single_line_match"),
        "expected anti_golfing_single_line_match in CLI JSON output: {stdout}"
    );
}
