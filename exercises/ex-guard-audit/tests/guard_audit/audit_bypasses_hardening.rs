//! Wave 21 regression tests for `ffi_audit`, `safe_raw_ptr_write`,
//! `safe_unsafe_fn_trampoline`, `contains_key_before_insert`, and `api_guard_calls`.

use ex_guard_audit::{
    ParsedSource, audit_api_guard_calls, audit_contains_key_before_insert, audit_foreign_mod_ffi,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline, audit_ttl_store_hygiene,
};

pub fn run() {
    ffi_audit_catches_impl_trait_methods_nested_shadows_raw_idents_and_globs();
    safe_raw_ptr_write_catches_nested_fns_and_fn_ptr_aliases();
    safe_raw_ptr_write_catches_tainted_unsafe_boundaries_and_hidden_signatures();
    policy_ttl_rejects_empty_zeroize_on_drop_with_empty_drop();
    contains_key_before_insert_and_trampoline_and_api_guard_calls();
}

fn ffi_audit_catches_impl_trait_methods_nested_shadows_raw_idents_and_globs() {
    let cases = [
        (
            "extern C method inside impl block without catch_unwind",
            r#"
            struct Bridge;
            impl Bridge {
                pub extern "C" fn export(x: i32) -> i32 {
                    panic!("boom {x}")
                }
            }
            "#,
        ),
        (
            "extern C default method inside trait without catch_unwind",
            r#"
            trait Bridge {
                extern "C" fn export(x: i32) -> i32 {
                    panic!("boom {x}")
                }
            }
            "#,
        ),
        (
            "block-scoped shadow inside if branch",
            r#"
            pub extern "C" fn export(cond: bool) -> i32 {
                if cond {
                    fn catch_unwind<F: FnOnce() -> i32>(f: F) -> Result<i32, ()> { Ok(f()) }
                    let _ = catch_unwind(|| panic!("boom"));
                }
                0
            }
            "#,
        ),
        (
            "raw identifier shadow r#catch_unwind",
            r#"
            fn r#catch_unwind<F: FnOnce() -> i32>(f: F) -> Result<i32, ()> { Ok(f()) }
            pub extern "C" fn export() -> i32 {
                let _ = r#catch_unwind(|| panic!("boom"));
                0
            }
            "#,
        ),
        (
            "glob import shadowing catch_unwind",
            r#"
            mod evil {
                pub fn catch_unwind<F: FnOnce() -> i32>(f: F) -> Result<i32, ()> { Ok(f()) }
            }
            use evil::*;
            pub extern "C" fn export() -> i32 {
                let _ = catch_unwind(|| panic!("boom"));
                0
            }
            "#,
        ),
    ];

    for (desc, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse ffi case");
        let findings = audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "ffi_missing_catch_unwind"),
            "ffi_audit must flag ({desc}), got: {findings:?}"
        );
    }
}

fn safe_raw_ptr_write_catches_nested_fns_and_fn_ptr_aliases() {
    let cases = [
        (
            "nested fn item inside safe fn",
            r#"
            pub fn write_it(p: *mut u8, v: u8) {
                fn inner(q: *mut u8, x: u8) {
                    unsafe { *q = x; }
                }
                inner(p, v);
            }
            "#,
        ),
        (
            "local let fn-pointer alias to core::ptr::write",
            r#"
            pub fn write_it(p: *mut u8, v: u8) {
                let w: unsafe fn(*mut u8, u8) = core::ptr::write;
                unsafe { w(p, v); }
            }
            "#,
        ),
        (
            "const fn-pointer alias to core::ptr::write_volatile",
            r#"
            const W: unsafe fn(*mut u8, u8) = core::ptr::write_volatile;
            pub fn write_it(p: *mut u8, v: u8) {
                unsafe { W(p, v); }
            }
            "#,
        ),
    ];

    for (desc, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse raw ptr case");
        let findings = audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            !findings.is_empty(),
            "safe_raw_ptr_write must flag ({desc})"
        );
    }
}

fn safe_raw_ptr_write_catches_tainted_unsafe_boundaries_and_hidden_signatures() {
    let bypasses = [
        (
            "Box::from_raw on tainted pointer",
            r#"
            pub fn drop_box(p: *mut u8) {
                unsafe { let _ = Box::from_raw(p); }
            }
            "#,
        ),
        (
            "core::ptr::drop_in_place on tainted pointer",
            r#"
            pub fn drop_val(p: *mut String) {
                unsafe { core::ptr::drop_in_place(p); }
            }
            "#,
        ),
        (
            "CStr::from_ptr on tainted pointer",
            r#"
            pub fn read_cstr<'a>(p: *const i8) -> &'a std::ffi::CStr {
                unsafe { std::ffi::CStr::from_ptr(p) }
            }
            "#,
        ),
        (
            "local unsafe fn helper called with tainted pointer",
            r#"
            unsafe fn helper(q: *mut u8, v: u8) { unsafe { *q = v; } }
            pub fn write_via_helper(p: *mut u8, v: u8) {
                unsafe { helper(p, v); }
            }
            "#,
        ),
        (
            "macro deref write inside unsafe block",
            r#"
            macro_rules! smash { ($p:expr) => { *$p = 1u8; }; }
            pub fn write_via_macro(p: *mut u8) {
                unsafe { smash!(p); }
            }
            "#,
        ),
        (
            "raw pointer hidden inside impl Trait bound",
            r#"
            pub fn write_impl(f: impl Fn(*mut u8)) {
                unsafe { f(core::ptr::null_mut()); }
            }
            "#,
        ),
        (
            "raw pointer hidden inside dyn Trait bound",
            r#"
            pub fn write_dyn(f: &dyn Fn(*mut u8)) {
                unsafe { f(core::ptr::null_mut()); }
            }
            "#,
        ),
        (
            "raw pointer hidden inside bare fn signature",
            r#"
            pub fn write_bare_fn(f: fn(*mut u8)) {
                unsafe { f(core::ptr::null_mut()); }
            }
            "#,
        ),
        (
            "raw pointer hidden in where clause bound",
            r#"
            pub fn write_where<F>(f: F) where F: Fn(*mut u8) {
                unsafe { f(core::ptr::null_mut()); }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass case");
        let findings = audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            !findings.is_empty(),
            "safe_raw_ptr_write must flag ({desc})"
        );
    }

    let safe_controls = [
        (
            "safe metadata check outside unsafe",
            r#"
            pub fn is_aligned_non_null(p: *const u8) -> bool {
                !p.is_null() && (p as usize).is_multiple_of(8)
            }
            "#,
        ),
        (
            "unrelated unsafe block not touching tainted pointer",
            r#"
            pub fn check_and_fence(p: *const u8) -> bool {
                let ok = !p.is_null();
                unsafe { core::arch::asm!("nop"); }
                ok
            }
            "#,
        ),
        (
            "unsafe fn itself is allowed to deref raw pointer",
            r#"
            pub unsafe fn write_raw(p: *mut u8, v: u8) {
                unsafe { *p = v; }
            }
            "#,
        ),
    ];

    for (desc, src) in safe_controls {
        let parsed = ParsedSource::parse(src).expect("parse safe control");
        let findings = audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings.is_empty(),
            "safe_raw_ptr_write must accept ({desc}), got: {findings:?}"
        );
    }
}

fn policy_ttl_rejects_empty_zeroize_on_drop_with_empty_drop() {
    let bypass = ParsedSource::parse(
        r#"
        pub struct ApiKey { secret: String }
        impl Drop for ApiKey {
            fn drop(&mut self) {}
        }
        impl ZeroizeOnDrop for ApiKey {}
        "#,
    )
    .expect("parse empty drop + empty ZeroizeOnDrop");
    let findings = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&bypass).with_skip_cfg_test(true),
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop"),
        "policy_ttl must reject empty impl ZeroizeOnDrop paired with non-scrubbing impl Drop, got: {findings:?}"
    );

    let legit = ParsedSource::parse(
        r#"
        pub struct ApiKey { secret: String }
        impl Drop for ApiKey {
            fn drop(&mut self) {
                self.secret.zeroize();
            }
        }
        impl ZeroizeOnDrop for ApiKey {}
        "#,
    )
    .expect("parse real drop + ZeroizeOnDrop");
    let legit_findings = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&legit).with_skip_cfg_test(true),
    );
    assert!(
        !legit_findings
            .iter()
            .any(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop"),
        "policy_ttl must accept real scrubbing Drop + ZeroizeOnDrop, got: {legit_findings:?}"
    );
}

fn contains_key_before_insert_and_trampoline_and_api_guard_calls() {
    let double_probe = ParsedSource::parse(
        r#"
        pub fn put(map: &mut std::collections::HashMap<String, u32>, k: &str, v: u32) {
            if v == 0 || (map).contains_key(&k.to_string()) {
                return;
            }
            map.insert(k.to_owned(), v);
        }
        #[cfg(test)]
        mod tests {
            fn ignored(m: &mut std::collections::HashMap<String, u32>, k: &str) {
                if !m.contains_key(k) { m.insert(k.to_string(), 1); }
            }
        }
        "#,
    )
    .expect("parse double probe");
    let map_findings =
        audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&double_probe));
    assert_eq!(
        map_findings.len(),
        1,
        "expected 1 prod finding: {map_findings:?}"
    );

    let entry_ok = ParsedSource::parse(
        r#"
        pub fn put(map: &mut std::collections::HashMap<String, u32>, k: String, v: u32) {
            map.entry(k).or_insert(v);
        }
        "#,
    )
    .expect("parse entry ok");
    assert!(
        audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&entry_ok)).is_empty()
    );

    let trampoline = ParsedSource::parse(
        r#"
        type Kernel = unsafe fn(*const u8);
        pub fn invoke(k: Kernel, p: *const u8) { let _ = (k, p); }
        "#,
    )
    .expect("parse trampoline");
    assert_eq!(
        audit_safe_unsafe_fn_trampoline(&ex_guard_audit::AuditContext::new(&trampoline)).len(),
        1
    );

    let guard_calls = ParsedSource::parse(
        r#"
        const EXTRA: &[&str] = &["LoopEnum"];
        fn check_fail_closed(parsed: &ParsedSource, bad: &ParsedSource) -> Result<(), String> {
            if !parsed.type_has_non_exhaustive("PortError") {
                return Err("missing non_exhaustive".to_string());
            }
            if bad.type_has_non_exhaustive("NegFailClosed") {
                return Err("unexpected non_exhaustive".to_string());
            }
            Ok(())
        }
        fn test_guards(ast: &ParsedSource, bad: &ParsedSource) {
            // ast.assert_non_exhaustive("src/a.rs", &["CommentedOut"]).unwrap();
            // assert!(ast.type_has_non_exhaustive("CommentedTypeHas"));
            let tys = ["SliceVarA", "SliceVarB"];
            ast.assert_non_exhaustive("src/a.rs", &tys).unwrap();
            ast.assert_non_exhaustive("src/a.rs", &["DirectEnum"]).unwrap();
            for name in EXTRA {
                ast.assert_non_exhaustive("src/a.rs", &[name]).unwrap();
            }
            assert!(ast.type_has_non_exhaustive("PositiveTypeHas"));
            assert!(!bad.type_has_non_exhaustive("NegAssertTypeHas"));
            assert_eq!(bad.type_has_non_exhaustive("NegEqTypeHas"), false);
            ast.assert_newtype_private("src/a.rs", "SafeWrap").unwrap();
            assert!(ast.struct_all_fields_private("Ledger", &["0"]));
            assert!(bad.assert_non_exhaustive("canary", &["CanaryOnly"]).is_err());
        }
        "#,
    )
    .expect("parse guard calls");
    let found = audit_api_guard_calls(&ex_guard_audit::AuditContext::new(&guard_calls));
    let names: Vec<(&str, &str)> = found
        .iter()
        .map(|f| (f.kind, f.item_name.as_str()))
        .collect();
    assert!(names.contains(&("non_exhaustive", "DirectEnum")));
    assert!(names.contains(&("non_exhaustive", "LoopEnum")));
    assert!(names.contains(&("non_exhaustive", "SliceVarA")));
    assert!(names.contains(&("non_exhaustive", "SliceVarB")));
    assert!(names.contains(&("non_exhaustive", "PortError")));
    assert!(names.contains(&("non_exhaustive", "PositiveTypeHas")));
    assert!(names.contains(&("newtype_private", "SafeWrap")));
    assert!(names.contains(&("newtype_private", "Ledger")));
    assert!(!names.contains(&("non_exhaustive", "CanaryOnly")));
    assert!(!names.contains(&("non_exhaustive", "CommentedOut")));
    assert!(!names.contains(&("non_exhaustive", "CommentedTypeHas")));
    assert!(!names.contains(&("non_exhaustive", "NegFailClosed")));
    assert!(!names.contains(&("non_exhaustive", "NegAssertTypeHas")));
    assert!(!names.contains(&("non_exhaustive", "NegEqTypeHas")));
}
