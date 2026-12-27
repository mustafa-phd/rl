//! Wave 21 regression tests for `ffi_audit`, `safe_raw_ptr_write`,
//! `safe_unsafe_fn_trampoline`, `contains_key_before_insert`, and `api_guard_calls`.

use ex_guard_audit::{
    ParsedSource, audit_api_guard_calls, audit_contains_key_before_insert, audit_foreign_mod_ffi,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline,
};

pub fn run() {
    ffi_audit_catches_impl_trait_methods_nested_shadows_raw_idents_and_globs();
    safe_raw_ptr_write_catches_nested_fns_and_fn_ptr_aliases();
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
        let findings = audit_foreign_mod_ffi(&parsed);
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
        let findings = audit_safe_raw_ptr_write(&parsed, true);
        assert!(
            !findings.is_empty(),
            "safe_raw_ptr_write must flag ({desc})"
        );
    }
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
    let map_findings = audit_contains_key_before_insert(&double_probe);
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
    assert!(audit_contains_key_before_insert(&entry_ok).is_empty());

    let trampoline = ParsedSource::parse(
        r#"
        type Kernel = unsafe fn(*const u8);
        pub fn invoke(k: Kernel, p: *const u8) { let _ = (k, p); }
        "#,
    )
    .expect("parse trampoline");
    assert_eq!(audit_safe_unsafe_fn_trampoline(&trampoline).len(), 1);

    let guard_calls = ParsedSource::parse(
        r#"
        const EXTRA: &[&str] = &["LoopEnum"];
        fn test_guards(ast: &ParsedSource, bad: &ParsedSource) {
            ast.assert_non_exhaustive("src/a.rs", &["DirectEnum"]).unwrap();
            for name in EXTRA {
                ast.assert_non_exhaustive("src/a.rs", &[name]).unwrap();
            }
            ast.assert_newtype_private("src/a.rs", "SafeWrap").unwrap();
            assert!(ast.struct_all_fields_private("Ledger", &["0"]));
            assert!(bad.assert_non_exhaustive("canary", &["CanaryOnly"]).is_err());
        }
        "#,
    )
    .expect("parse guard calls");
    let found = audit_api_guard_calls(&guard_calls);
    let names: Vec<(&str, &str)> = found
        .iter()
        .map(|f| (f.kind, f.item_name.as_str()))
        .collect();
    assert!(names.contains(&("non_exhaustive", "DirectEnum")));
    assert!(names.contains(&("non_exhaustive", "LoopEnum")));
    assert!(names.contains(&("newtype_private", "SafeWrap")));
    assert!(names.contains(&("newtype_private", "Ledger")));
    assert!(!names.contains(&("non_exhaustive", "CanaryOnly")));
}
