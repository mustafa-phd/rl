//! اختبارات انحدار الموجة 10C: تحصين `ffi_audit` و`prod_panics` و`ttl_store_hygiene`.

use ex_guard_audit::{
    ParsedSource, audit_foreign_mod_ffi, audit_prod_panics, audit_ttl_store_hygiene,
};

pub fn run() {
    test_ffi_audit_rejects_dead_and_shadowed_catch_unwind();
    test_prod_panics_flags_extended_apis_and_panic_any();
    test_empty_zeroize_on_drop_flagged_without_ttl_consumer();
}

fn test_ffi_audit_rejects_dead_and_shadowed_catch_unwind() {
    let dead_branch_src = r#"
        pub extern "C" fn dead_guard() -> i32 {
            if false {
                let _ = std::panic::catch_unwind(|| 1);
            }
            panic!("escapes across extern C");
        }
    "#;
    let parsed_dead = ParsedSource::parse(dead_branch_src).expect("parse dead_guard");
    let dead_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_dead).with_skip_cfg_test(true),
    );
    assert!(
        dead_findings
            .iter()
            .any(|f| f.item_name == "dead_guard" && f.kind == "ffi_missing_catch_unwind"),
        "if false {{ catch_unwind(...); }} must not satisfy ffi_audit: {dead_findings:?}"
    );

    let local_shadow_src = r#"
        pub extern "C" fn shadowed_guard() -> i32 {
            fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> {
                Ok(f())
            }
            catch_unwind(|| panic!("escapes through shadowed catch_unwind")).unwrap_or(-1)
        }
    "#;
    let parsed_shadow = ParsedSource::parse(local_shadow_src).expect("parse shadowed_guard");
    let shadow_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_shadow).with_skip_cfg_test(true),
    );
    assert!(
        shadow_findings
            .iter()
            .any(|f| f.item_name == "shadowed_guard" && f.kind == "ffi_missing_catch_unwind"),
        "locally shadowed fn catch_unwind must be rejected by ffi_audit: {shadow_findings:?}"
    );

    let file_shadow_src = r#"
        fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> {
            Ok(f())
        }
        pub extern "C" fn file_shadowed_guard() -> i32 {
            catch_unwind(|| panic!("escapes")).unwrap_or(-1)
        }
    "#;
    let parsed_file_shadow = ParsedSource::parse(file_shadow_src).expect("parse file_shadowed");
    let file_shadow_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_file_shadow).with_skip_cfg_test(true),
    );
    assert!(
        file_shadow_findings
            .iter()
            .any(|f| f.item_name == "file_shadowed_guard" && f.kind == "ffi_missing_catch_unwind"),
        "file-level shadowed fn catch_unwind must be rejected by ffi_audit: {file_shadow_findings:?}"
    );

    let outside_fallible_src = r#"
        pub extern "C" fn leaky_after_guard(x: i32) -> i32 {
            let _ = std::panic::catch_unwind(|| x);
            panic!("after catch_unwind")
        }
    "#;
    let parsed_leaky = ParsedSource::parse(outside_fallible_src).expect("parse leaky");
    let leaky_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_leaky).with_skip_cfg_test(true),
    );
    assert!(
        leaky_findings
            .iter()
            .any(|f| f.item_name == "leaky_after_guard" && f.kind == "ffi_missing_catch_unwind"),
        "fallible statement outside catch_unwind must be rejected: {leaky_findings:?}"
    );
}

fn test_prod_panics_flags_extended_apis_and_panic_any() {
    let src = r#"
        pub fn bad_panics(r: Result<i32, i32>, o: Option<i32>) {
            let _ = r.unwrap_err();
            let _ = r.expect_err("boom");
            let _ = unsafe { o.unwrap_unchecked() };
            let _ = Result::unwrap_err(r);
            let _ = Result::expect_err(r, "boom");
            let _ = unsafe { Option::unwrap_unchecked(o) };
            std::panic::panic_any("boom");
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse bad_panics");
    let findings =
        audit_prod_panics(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    for expected_name in ["unwrap_err", "expect_err", "unwrap_unchecked", "panic_any"] {
        assert!(
            findings.iter().any(|f| f.item_name == expected_name),
            "audit_prod_panics must flag `{expected_name}`, got: {findings:?}"
        );
    }
    assert_eq!(
        findings.len(),
        7,
        "expected all 7 panic calls (method, UFCS, and panic_any) to be flagged: {findings:?}"
    );
}

fn test_empty_zeroize_on_drop_flagged_without_ttl_consumer() {
    let bad = r#"
        pub struct SecretKey([u8; 32]);
        impl zeroize::ZeroizeOnDrop for SecretKey {}
    "#;
    let parsed_bad = ParsedSource::parse(bad).expect("parse SecretKey");
    let findings_bad = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed_bad).with_skip_cfg_test(true),
    );
    assert!(
        findings_bad.iter().any(|f| {
            f.kind == "ttl_empty_zeroize_on_drop_without_drop" && f.item_name == "SecretKey"
        }),
        "empty impl ZeroizeOnDrop without impl Drop must be flagged on non-consumer files: {findings_bad:?}"
    );

    let ok = r#"
        pub struct SecretKey([u8; 32]);
        impl Drop for SecretKey {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }
        impl zeroize::ZeroizeOnDrop for SecretKey {}
    "#;
    let parsed_ok = ParsedSource::parse(ok).expect("parse ok SecretKey");
    let findings_ok = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed_ok).with_skip_cfg_test(true),
    );
    assert!(
        findings_ok.is_empty(),
        "impl ZeroizeOnDrop paired with impl Drop must produce 0 findings: {findings_ok:?}"
    );
}
