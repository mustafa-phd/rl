//! Adversarial regression tests covering all AST guard soundness fixes,
//! helper unifications, and zero-clone branch isolation in `ex-guard-audit`.

#![cfg(test)]
#![forbid(unsafe_code)]

use ex_guard_audit::{
    ParsedSource, audit_anti_golfing, audit_constant_time_helpers,
    audit_contains_key_before_insert, audit_foreign_mod_ffi, audit_level11_slsa_gate,
    audit_mac_verifier_ct, audit_safe_raw_ptr_write, audit_safety_rule, audit_stack_buf_zeroize,
    audit_ttl_store_hygiene,
};

#[test]
fn ffi_audit_rejects_local_and_closure_shadowed_safe_helpers_and_assert_unwind_safe() {
    let cases = [
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn shadow_let_ok() -> i32 {
                let Ok = |x: i32| -> i32 { panic!("boom {x}") };
                Ok(1)
            }
        "#,
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn shadow_closure_param() -> i32 {
                let f = |Some: fn(i32) -> i32| Some(1);
                let _ = f;
                0
            }
        "#,
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn shadow_assert_unwind_safe() -> i32 {
                let AssertUnwindSafe = |f: fn()| f;
                let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    panic!("unwrapped");
                }));
                0
            }
        "#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "ffi_missing_catch_unwind"),
            "case {idx} must be rejected, got: {findings:?}"
        );
    }

    let genuine = ParsedSource::parse(
        r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn genuine_wrapped() -> i32 {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = 1 + 1;
            }));
            0
        }
        "#,
    )
    .expect("parse genuine");
    let genuine_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&genuine).with_skip_cfg_test(true),
    );
    assert!(
        genuine_findings.is_empty(),
        "genuine AssertUnwindSafe must pass, got: {genuine_findings:?}"
    );
}

#[test]
fn ffi_audit_rejects_locally_shadowed_option_nonnull_and_primitives() {
    let cases = [
        r#"
            type Option<T> = String;
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_option(x: Option<extern "C" fn()>) -> i32 { 0 }
        "#,
        r#"
            type NonNull<T> = Vec<T>;
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_nonnull(x: NonNull<u8>) -> i32 { 0 }
        "#,
        r#"
            #[allow(non_camel_case_types)]
            type u32 = String;
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_prim(x: u32) -> i32 { 0 }
        "#,
        r#"
            pub struct Option<T>(String, core::marker::PhantomData<T>);
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_struct_option(x: Option<extern "C" fn()>) -> i32 { 0 }
        "#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings.iter().any(|f| f.kind == "ffi_non_repr_c_type"),
            "case {idx} must flag non-FFI-safe shadowed type, got: {findings:?}"
        );
    }
}

#[test]
fn safe_raw_ptr_write_catches_ref_deref_assign_replace_swap_and_macros() {
    let cases = [
        r#"
            pub fn by_ref_deref(p: *mut u8, v: u8) {
                unsafe { (&mut *p) = v; }
            }
        "#,
        r#"
            pub fn by_replace(p: *mut u8, v: u8) {
                unsafe {
                    let _ = core::mem::replace(&mut *p, v);
                }
            }
        "#,
        r#"
            pub fn by_swap(p: *mut u8, mut v: u8) {
                unsafe {
                    std::mem::swap(&mut *p, &mut v);
                }
            }
        "#,
        r#"
            pub fn by_macro(p: *mut u8) {
                unsafe {
                    write_macro!(p);
                }
            }
        "#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            !findings.is_empty(),
            "case {idx} must be flagged by audit_safe_raw_ptr_write"
        );
    }
}

#[test]
fn mac_verifier_ct_handles_raw_idents_and_rejects_shadowed_ct_calls() {
    let raw_ident_bypass = ParsedSource::parse(
        r#"
        pub fn r#verify_mac(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
        "#,
    )
    .expect("parse");
    assert!(
        !audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&raw_ident_bypass)).is_empty(),
        "r#verify_mac with == must be flagged"
    );

    let shadowed_ct = ParsedSource::parse(
        r#"
        fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
        pub fn verify_mac(a: &[u8], b: &[u8]) -> bool {
            constant_time_eq(a, b)
        }
        "#,
    )
    .expect("parse");
    let findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&shadowed_ct));
    assert!(
        findings.iter().any(|f| f.item_name == "verify_mac"),
        "shadowed constant_time_eq must not satisfy verify_mac, got: {findings:?}"
    );
}

#[test]
fn slsa_gate_handles_raw_idents_bool_aliases_and_discarded_verifier_decoys() {
    let raw_and_alias = ParsedSource::parse(
        r#"
        type BypassFlag = bool;
        pub fn r#verify_slsa(att: &str, r#sig_ok: BypassFlag) -> bool {
            if r#sig_ok {
                return true;
            }
            verify_signature(att.as_bytes())
        }
        "#,
    )
    .expect("parse");
    let findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&raw_and_alias).with_skip_cfg_test(true),
    );
    assert!(
        findings.iter().any(|f| f.kind == "slsa_caller_gate"),
        "aliased bool bypass param on r#verify_slsa must be flagged, got: {findings:?}"
    );

    let discarded_decoy = ParsedSource::parse(
        r#"
        pub fn verify_slsa(issuer: &str) -> bool {
            let _ = verify_signature(issuer.as_bytes());
            issuer == "https://trusted.example"
        }
        "#,
    )
    .expect("parse");
    let decoy_findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&discarded_decoy).with_skip_cfg_test(true),
    );
    assert!(
        !decoy_findings.is_empty(),
        "discarded `let _ = verify_signature(...)` must not satisfy SLSA crypto verifier"
    );
}

#[test]
fn zeroize_rule_catches_typed_self_raw_idents_and_destructured_bindings() {
    let typed_self_and_raw = ParsedSource::parse(
        r#"
        pub struct SecretBuf {
            key: [u8; 32],
        }
        impl r#Drop for SecretBuf {
            fn r#drop(self: &mut Self) {
                self.key = [0u8; 32];
            }
        }
        "#,
    )
    .expect("parse");
    assert!(
        !audit_stack_buf_zeroize(&ex_guard_audit::AuditContext::new(&typed_self_and_raw))
            .is_empty(),
        "impl r#Drop with fn r#drop(self: &mut Self) and plain overwrite must be flagged"
    );

    let destructured = ParsedSource::parse(
        r#"
        pub fn wipe_key() {
            let (mut key_buf, _tag) = ([0u8; 32], 0u8);
            key_buf.fill(0);
        }
        "#,
    )
    .expect("parse");
    assert!(
        !audit_stack_buf_zeroize(&ex_guard_audit::AuditContext::new(&destructured)).is_empty(),
        "destructured stack secret buffer binding with plain fill(0) must be flagged"
    );
}

#[test]
fn map_entry_lookup_catches_macros_aliases_and_preserves_undo_log_branch_semantics() {
    let src = ParsedSource::parse(
        r#"
        use std::collections::HashMap;
        use std::collections::HashMap as MyHashMap;

        type AliasMap = HashMap<String, i32>;

        pub fn macro_and_alias_cases(m: &mut HashMap<String, i32>, k: String, flag: bool) {
            if dbg!(m.contains_key(&k)) {
                dbg!(m.insert(k.clone(), 1));
            }
            if AliasMap::contains_key(m, "a") {
                MyHashMap::insert(m, "a".to_owned(), 2);
            }
            if flag {
                let _ = m.contains_key("branch_isolated");
            } else {
                m.insert("branch_isolated".to_owned(), 3);
            }
            if flag {
                let _ = m.contains_key("after_if");
            }
            m.insert("after_if".to_owned(), 4);
        }
        "#,
    )
    .expect("parse");

    let findings = audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&src));
    assert_eq!(
        findings.len(),
        3,
        "expected exactly 3 findings (macro, alias UFCS, after-if union) with else-branch isolated, got: {findings:?}"
    );
}

#[test]
fn anti_golfing_catches_single_line_if_tuple_destructure_blocks_and_assoc_consts() {
    let bad = ParsedSource::parse(
        r#"
        pub struct S;
        impl S {
            const C: i32 = { let a = 1; a + 2 };
        }
        pub trait T {
            const D: i32 = { let b = 2; b + 3 };
        }
        pub fn bad_patterns(cond: bool, mut x: i32, mut y: i32) {
            if cond { x += 1; y += 2; }
            (_, _) = (foo(), bar());
            let _ = (x += 1, y += 2);
            unsafe { x += 1; y += 1; }
            loop { x += 1; break; }
            while cond { x += 1; break; }
            for i in 0..2 { x += i; y += i; }
        }
        pub async fn bad_async(mut x: i32) {
            let _ = async { x += 1; x }.await;
        }
        fn foo() -> i32 { 1 }
        fn bar() -> i32 { 2 }
        "#,
    )
    .expect("parse");
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&bad));
    assert!(
        findings.len() >= 9,
        "expected >= 9 anti-golfing findings across all new rules, got: {findings:?}"
    );

    let idiomatic = ParsedSource::parse(
        r#"
        pub fn idiomatic_patterns(cond: bool, mut a: i32, mut b: i32) -> i32 {
            let x = if cond { 1 } else { 2 };
            (a, b) = (b, a);
            x + a + b
        }
        "#,
    )
    .expect("parse");
    let idiomatic_findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&idiomatic));
    assert!(
        idiomatic_findings.is_empty(),
        "idiomatic `let x = if c {{ 1 }} else {{ 2 }}` and `(a, b) = (b, a)` must pass, got: {idiomatic_findings:?}"
    );
}

#[test]
fn unified_helpers_resolve_ttl_aliases_and_skip_test_fn_in_ct_helpers() {
    let aliased_ttl = ParsedSource::parse(
        r#"
        use crate::ttl::KeyBlinder as BlinderAlias;
        pub struct Holder {
            pub blinder: BlinderAlias,
        }
        "#,
    )
    .expect("parse");
    let ttl_findings = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&aliased_ttl).with_skip_cfg_test(true),
    );
    assert!(
        ttl_findings
            .iter()
            .any(|f| f.kind == "ttl_key_blinder_missing_zeroize_on_drop"),
        "aliased KeyBlinder must be detected via unified type_mentions_any_ident, got: {ttl_findings:?}"
    );

    let ct_with_test_fn = ParsedSource::parse(
        r#"
        #[test]
        fn ct_eq_demo() {
            assert_eq!(1, 1);
        }
        "#,
    )
    .expect("parse");
    let ct_findings =
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&ct_with_test_fn));
    assert!(
        ct_findings.is_empty(),
        "#[test] fn must be skipped by unified attrs_is_skipped_in_prod, got: {ct_findings:?}"
    );
}

#[test]
fn taint_scope_outer_taint_persists_without_corrupting_inner_rollback() {
    // 1. Unseen outer binding tainted inside an inner block persists after block exit.
    let unseen_persists = ParsedSource::parse(
        r#"
        pub fn unseen_outer_persists(p: *mut u8, cond: bool) {
            if cond {
                let inner_only = p;
                let _ = inner_only;
                unseen_outer = p;
            }
            unsafe { *unseen_outer = 1; }
        }
        "#,
    )
    .expect("parse unseen_persists");
    assert!(
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&unseen_persists).with_skip_cfg_test(true)
        )
        .is_empty(),
        "tainting an unseen outer binding inside in_scope must persist after scope exit"
    );

    // 2. Regression for latent Vec::insert(0) + truncate(mark) index-shift bug:
    //    tainting an unseen outer binding inside an inner block must NOT evict
    //    previously bound outer aliases on scope exit.
    let outer_preserved = ParsedSource::parse(
        r#"
        pub fn outer_alias_survives_unseen_taint(p: *mut u8, cond: bool) {
            let outer_alias = p;
            if cond {
                unseen_outer = p;
            }
            unsafe { *outer_alias = 1; }
        }
        "#,
    )
    .expect("parse outer_preserved");
    assert!(
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&outer_preserved).with_skip_cfg_test(true)
        )
        .is_empty(),
        "outer_alias must remain tainted after inner block taints unseen_outer"
    );

    // 3. Inner-only and shadowed bindings must still roll back cleanly on scope exit.
    let inner_rolled_back = ParsedSource::parse(
        r#"
        pub fn inner_rollback_clean(p: *mut u8, clean: *mut u8, cond: bool) {
            let mut shadowed = 0usize;
            if cond {
                let inner_only = p;
                let mut shadowed = 0usize;
                shadowed = p;
                unseen_outer = p;
                let _ = (inner_only, shadowed);
            }
            let _ = clean;
            unsafe {
                let _ = core::ptr::read(&shadowed);
                let _ = core::ptr::read(&inner_only);
            }
        }
        "#,
    )
    .expect("parse inner_rolled_back");
    assert!(
        audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&inner_rolled_back).with_skip_cfg_test(true)
        )
        .is_empty(),
        "inner_only and shadowed bindings must roll back after inner block exits"
    );
}

#[test]
fn taint_scope_scales_with_many_bindings_and_nested_scopes() {
    use std::fmt::Write;

    let mut body = String::from("pub fn many_bindings(p: *mut u8, cond: bool) {\n");
    for i in 0..256 {
        let _ = writeln!(body, "    let v{i} = {i}usize;");
    }
    body.push_str("    let outer_tainted = p;\n");
    body.push_str("    if cond {\n");
    for i in 0..64 {
        let _ = writeln!(body, "        let s{i} = v{i};");
    }
    body.push_str("        outer_unseen = p;\n");
    body.push_str("    }\n");
    body.push_str("    unsafe { *outer_tainted = 1; *outer_unseen = 2; }\n");
    body.push_str("}\n");

    let parsed = ParsedSource::parse(&body).expect("parse scaling sample");
    let findings = audit_safe_raw_ptr_write(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert!(
        !findings.is_empty(),
        "large scope with 256+ bindings must detect outer taint cleanly"
    );
}

#[test]
fn safety_rule_rejects_undocumented_pub_unsafe_items_across_cfg_branches() {
    let src = ParsedSource::parse(
        r#"
        pub unsafe fn free_undoc() {}
        pub struct S;
        impl S { pub unsafe fn method_undoc(&self) {} }
        pub unsafe trait UnsafeTraitUndoc { unsafe fn trait_method_undoc(&self); }
        unsafe extern "C" {
            pub fn ffi_undoc(x: u32) -> u32;
            pub unsafe fn ffi_explicit_undoc(x: u32) -> u32;
        }
        #[cfg(target_arch = "aarch64")]
        pub unsafe fn neon_undoc() {}
        #[cfg(loom)]
        pub unsafe trait LoomTraitUndoc {}
        #[cfg(target_arch = "riscv64")]
        unsafe extern "C" { pub fn riscv_ffi_undoc(); }
        "#,
    )
    .expect("parse");
    let findings = audit_safety_rule(&ex_guard_audit::AuditContext::new(&src));
    let missing: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "missing_safety_doc")
        .map(|f| f.detail.as_str())
        .collect();
    let expected = [
        "free_undoc",
        "method_undoc",
        "UnsafeTraitUndoc",
        "UnsafeTraitUndoc::trait_method_undoc",
        "ffi_undoc",
        "ffi_explicit_undoc",
        "neon_undoc",
        "LoomTraitUndoc",
        "riscv_ffi_undoc",
    ];
    assert_eq!(missing.len(), expected.len(), "got findings: {findings:?}");
    for name in expected {
        assert!(
            missing.iter().any(|detail| detail.contains(name)),
            "expected missing_safety_doc for `{name}`, got: {missing:?}"
        );
    }
}

#[test]
fn safety_rule_accepts_documented_pub_unsafe_items_safe_extern_and_private_unsafe() {
    let src = ParsedSource::parse(
        r#"
        /// # Safety
        /// Caller must uphold invariants.
        pub unsafe fn free_doc() {}
        pub struct S;
        impl S {
            /// ## Safety
            /// Caller must uphold method invariants.
            pub unsafe fn method_doc(&self) {}
            unsafe fn private_method(&self) {}
        }
        /// # Safety
        /// Implementors must uphold trait invariants.
        pub unsafe trait UnsafeTraitDoc {
            /// # Safety
            /// Caller must uphold trait method invariants.
            unsafe fn trait_method_doc(&self);
        }
        unsafe extern "C" {
            /// # Safety
            /// C symbol must be linked and valid.
            pub fn ffi_doc(x: u32) -> u32;
            pub safe fn ffi_safe(x: u32) -> u32;
            fn ffi_private(x: u32) -> u32;
        }
        unsafe fn private_free() {}
        pub(crate) unsafe fn crate_free() {}
        "#,
    )
    .expect("parse");
    let findings = audit_safety_rule(&ex_guard_audit::AuditContext::new(&src));
    assert!(
        findings.iter().all(|f| f.kind != "missing_safety_doc"),
        "expected no missing_safety_doc, got: {findings:?}"
    );
}

#[test]
fn audit_safety_rule_emits_both_comment_and_doc_findings_for_same_file() {
    let raw = "pub unsafe fn both_missing(p: *const u32) -> u32 { unsafe { *p } }\n";
    let parsed = ParsedSource::parse_preserving_tests(raw).expect("parse");
    let ctx = ex_guard_audit::AuditContext::new(&parsed).with_raw_src(raw);
    let findings = audit_safety_rule(&ctx);
    assert!(findings.iter().any(|f| f.kind == "missing_safety_comment"));
    assert!(findings.iter().any(|f| f.kind == "missing_safety_doc"));
}
