//! اختبارات الانحدار للموجة 11 في `ex-guard-audit`:
//! سياسة `ZeroizeOnDrop` المغلقة، تظليل `catch_unwind` في FFI، وتصنيف `bail!`/`ensure!` في `main`.

#[path = "anti_golfing_rules.rs"]
mod anti_golfing_rules;
#[path = "bypass_guards.rs"]
mod bypass_guards;
#[path = "hardening_guards.rs"]
mod hardening_guards;
#[path = "soundness_guards.rs"]
mod soundness_guards;

use ex_guard_audit::{
    ParsedSource, audit_blocking_in_async, audit_constant_time_helpers, audit_discarded_audit_log,
    audit_foreign_mod_ffi, audit_level11_slsa_gate, audit_primitive_policy_enums,
    audit_safe_raw_ptr_write, audit_ttl_store_hygiene, extract_symbol_index,
};

#[test]
fn policy_ttl_rejects_aliased_transitive_hashmap_and_cyclic_empty_zeroize_on_drop() {
    let src = r#"
        use std::collections::HashMap;
        use zeroize::ZeroizeOnDrop;

        type RawAlias = Vec<u8>;
        pub struct AliasedHolder { buf: RawAlias }
        impl ZeroizeOnDrop for AliasedHolder {}

        pub struct RawInner { bytes: Vec<u8> }
        pub struct TransitiveOuter { inner: RawInner }
        impl ZeroizeOnDrop for TransitiveOuter {}

        pub struct MapHolder { entries: HashMap<String, Vec<u8>> }
        impl ZeroizeOnDrop for MapHolder {}

        pub struct SelfCycle { next: Option<Box<SelfCycle>> }
        impl ZeroizeOnDrop for SelfCycle {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let flagged: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop")
        .map(|f| f.item_name.as_str())
        .collect();

    assert!(flagged.contains(&"AliasedHolder"), "flagged: {flagged:?}");
    assert!(flagged.contains(&"TransitiveOuter"), "flagged: {flagged:?}");
    assert!(flagged.contains(&"MapHolder"), "flagged: {flagged:?}");
    assert!(flagged.contains(&"SelfCycle"), "flagged: {flagged:?}");
}

#[test]
fn policy_ttl_accepts_known_zeroizing_and_scalar_pure_wrappers() {
    let src = r#"
        use std::marker::PhantomData;
        use std::num::NonZeroU64;
        use std::sync::Arc;
        use zeroize::ZeroizeOnDrop;

        #[derive(ZeroizeOnDrop)]
        pub struct SessionId {
            inner: SecretString,
        }

        pub struct AuthSession<S> {
            id: SessionId,
            limit: NonZeroU64,
            _state: PhantomData<fn() -> S>,
        }
        impl<S> ZeroizeOnDrop for AuthSession<S> {}

        pub struct SafeAppState {
            db: LibsqlStore,
            auth: Arc<BearerAuthenticator>,
        }
        impl ZeroizeOnDrop for SafeAppState {}

        pub enum SafeStep {
            Ready(AuthSession<()>),
            Done(SecretKeyBytes<32>),
        }
        impl ZeroizeOnDrop for SafeStep {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings: Vec<_> = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    )
    .into_iter()
    .filter(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop")
    .collect();
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn ffi_audit_rejects_shadowed_panic_imports_and_four_segment_std_paths() {
    let cases = [
        r#"
            use crate::fake::panic::catch_unwind;

            #[unsafe(no_mangle)]
            pub extern "C" fn bad_import() -> i32 {
                let _ = catch_unwind(|| { panic!("boom"); });
                0
            }
        "#,
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_four_seg() -> i32 {
                let _ = crate::std::panic::catch_unwind(|| { panic!("boom"); });
                0
            }
        "#,
        r#"
            use crate::std::panic::catch_unwind;

            #[unsafe(no_mangle)]
            pub extern "C" fn bad_crate_std_use() -> i32 {
                let _ = catch_unwind(|| { panic!("boom"); });
                0
            }
        "#,
    ];
    for src in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "ffi_missing_catch_unwind"),
            "expected ffi_missing_catch_unwind for:\n{src}\ngot: {findings:?}"
        );
    }
}

#[test]
fn ffi_audit_accepts_genuine_std_panic_catch_unwind() {
    let src = r#"
        use std::panic::catch_unwind;

        #[unsafe(no_mangle)]
        pub extern "C" fn ok_imported() -> i32 {
            let _ = catch_unwind(|| { panic!("contained"); });
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn ok_qualified() -> i32 {
            let _ = std::panic::catch_unwind(|| { panic!("contained"); });
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn ok_leading_colon() -> i32 {
            let _ = ::std::panic::catch_unwind(|| { panic!("contained"); });
            0
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn symbol_index_marks_bail_and_ensure_main_as_fallible_but_keeps_infallible_true() {
    let bail_src = r#"
        fn main() -> anyhow::Result<()> {
            if false {
                anyhow::bail!("bad input");
            }
            Ok(())
        }
    "#;
    let ensure_src = r#"
        fn main() -> anyhow::Result<()> {
            anyhow::ensure!(1 == 1, "must hold");
            Ok(())
        }
    "#;
    let expr_bail_src = r#"
        fn main() -> anyhow::Result<()> {
            let _x: i32 = if true { 1 } else { bail!("oops") };
            Ok(())
        }
    "#;
    let infallible_src = r#"
        fn main() -> anyhow::Result<()> {
            println!("always succeeds");
            Ok(())
        }
    "#;

    for (label, src, expected) in [
        ("bail_stmt", bail_src, false),
        ("ensure_stmt", ensure_src, false),
        ("bail_expr", expr_bail_src, false),
        ("infallible_ok", infallible_src, true),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse");
        let idx = extract_symbol_index(&parsed, 0);
        let main_fn = idx
            .functions
            .iter()
            .find(|f| f.name == "main")
            .expect("main fn");
        assert_eq!(
            main_fn.is_infallible_result_main, expected,
            "unexpected is_infallible_result_main for {label}"
        );
    }
}

#[test]
fn ffi_audit_rejects_std_panic_and_block_scoped_shadows() {
    let cases = [
        r#"
            mod std {
                pub mod panic {
                    pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
                }
            }
            pub extern "C" fn bad_mod_std() -> i32 {
                std::panic::catch_unwind(|| { panic!("boom"); }).unwrap_or(-1)
            }
        "#,
        r#"
            mod fake {
                pub mod panic {
                    pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
                }
            }
            use fake as std;
            pub extern "C" fn bad_use_as_std() -> i32 {
                std::panic::catch_unwind(|| { panic!("boom"); }).unwrap_or(-1)
            }
        "#,
        r#"
            mod fake {
                pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
            }
            use fake as panic;
            pub extern "C" fn bad_use_as_panic() -> i32 {
                panic::catch_unwind(|| { panic!("boom"); }).unwrap_or(-1)
            }
        "#,
        r#"
            pub extern "C" fn bad_block_scoped_mod_std() -> i32 {
                mod std {
                    pub mod panic {
                        pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
                    }
                }
                std::panic::catch_unwind(|| { panic!("boom"); }).unwrap_or(-1)
            }
        "#,
        r#"
            mod fake {
                pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }
            }
            pub extern "C" fn bad_nested_block_shadow() -> i32 {
                {
                    use fake as panic;
                    panic::catch_unwind(|| { panic!("boom"); }).unwrap_or(-1)
                }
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
            "case {idx} should trigger ffi_missing_catch_unwind, got: {findings:?}"
        );
    }
    let ok_src = r#"
        pub extern "C" fn good_std() -> i32 {
            match std::panic::catch_unwind(|| { panic!("boom"); }) { Ok(_) => 0, Err(_) => -1 }
        }
        pub extern "C" fn good_abs_std() -> i32 {
            match ::std::panic::catch_unwind(|| { panic!("boom"); }) { Ok(_) => 0, Err(_) => -1 }
        }
    "#;
    let parsed_ok = ParsedSource::parse(ok_src).expect("parse");
    let findings_ok: Vec<_> = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_ok).with_skip_cfg_test(true),
    )
    .into_iter()
    .filter(|f| f.kind == "ffi_missing_catch_unwind")
    .collect();
    assert!(
        findings_ok.is_empty(),
        "unexpected findings: {findings_ok:?}"
    );
}

#[test]
fn policy_ttl_flags_bool_aliases_generic_into_string_and_macro_zeroize_on_drop() {
    let bool_alias_src = r#"
        type Flag = bool;
        type FlagRef<'a> = &'a Flag;
        pub struct CacheKeyPolicy { pub include_query: Flag }
        pub fn split_jwt_parts(_token: &str, _allow_none: FlagRef<'_>) {}
    "#;
    let parsed = ParsedSource::parse(bool_alias_src).expect("parse");
    let findings = audit_primitive_policy_enums(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "policy_struct_raw_bool_field")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "policy_fn_raw_bool_param")
    );

    let ttl_src = r#"
        use ttl_store::KeyedTtlStore;
        use zeroize::ZeroizeOnDrop;
        pub struct Store { inner: KeyedTtlStore<String> }
        impl Store {
            pub fn insert_bound<S: Into<String>>(&mut self, key: S) { let _ = key; }
            pub fn insert_where<S>(&mut self, nonce: S) where S: std::convert::Into<String> { let _ = nonce; }
            pub fn insert_good(&mut self, key: &str) { let _ = key; }
        }
        pub struct MacroSecret { buf: Vec<u8> }
        macro_rules! impl_empty_zeroize {
            () => { impl ZeroizeOnDrop for MacroSecret {} };
        }
        impl_empty_zeroize!();
    "#;
    let parsed_ttl = ParsedSource::parse(ttl_src).expect("parse");
    let ttl_findings = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed_ttl).with_skip_cfg_test(true),
    );
    let into_hits: Vec<&str> = ttl_findings
        .iter()
        .filter(|f| f.kind == "ttl_hashed_key_impl_into_string")
        .map(|f| f.item_name.as_str())
        .collect();
    assert!(into_hits.contains(&"Store::insert_bound::key"));
    assert!(into_hits.contains(&"Store::insert_where::nonce"));
    assert!(!into_hits.contains(&"Store::insert_good::key"));
    assert!(ttl_findings.iter().any(
        |f| f.kind == "ttl_empty_zeroize_on_drop_without_drop" && f.item_name == "MacroSecret"
    ));
}

#[test]
fn safe_raw_ptr_write_catches_aliases_imports_paren_deref_and_replace_swap() {
    let bad_cases = [
        "type RawBuf = *mut u8; pub fn aliased_write(dst: RawBuf, val: u8) { unsafe { *dst = val; } }",
        "use core::ptr::write; pub fn imported_write(dst: *mut u8, val: u8) { unsafe { write(dst, val); } }",
        "use std::ptr::write as raw_write; pub fn renamed_write(dst: *mut u8, val: u8) { unsafe { raw_write(dst, val); } }",
        "use core::slice::from_raw_parts; pub fn imported_slice<'a>(p: *const u8, n: usize) -> &'a [u8] { unsafe { from_raw_parts(p, n) } }",
        "pub fn paren_deref(p: *mut u32) { unsafe { *(p) = 1; } }",
        "pub fn ptr_replace(p: *mut u32, v: u32) -> u32 { unsafe { core::ptr::replace(p, v) } }",
        "pub fn ptr_swap(a: *mut u32, b: *mut u32) { unsafe { core::ptr::swap(a, b); } }",
    ];
    for (idx, src) in bad_cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert_eq!(findings.len(), 1, "case {idx} got: {findings:?}");
        assert_eq!(findings[0].audit, "safe_raw_ptr_write");
    }
    let ok_src = r#"
        type RawBuf = *mut u8;
        pub unsafe fn unsafe_write(dst: RawBuf, val: u8) { unsafe { *dst = val; } }
        pub fn safe_slice(buf: &mut [u8]) { let p = buf.as_mut_ptr(); unsafe { *p = 1; } }
        pub fn inspect_addr(p: *const u8) -> usize { p as usize }
        #[cfg(test)] mod tests { fn test_only(p: *mut u8) { unsafe { *(p) = 1; } } }
    "#;
    let parsed_ok = ParsedSource::parse(ok_src).expect("parse");
    assert!(
        audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&parsed_ok).with_skip_cfg_test(true)
        )
        .is_empty()
    );
}

#[test]
fn closure_bound_naive_xor_fold_ct_eq_is_flagged() {
    let src = r#"
fn verify_token(a: &[u8], b: &[u8]) -> bool {
    let ct_eq = |x: &[u8], y: &[u8]| -> bool {
        x.len() == y.len()
            && x.iter().zip(y).fold(0u8, |acc, (l, r)| acc | (l ^ r)) == 0
    };
    ct_eq(a, b)
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "expected closure-bound ct_eq to be flagged, got: {findings:?}"
    );
}

#[test]
fn closure_bound_ct_eq_with_black_box_passes() {
    let src = r#"
use std::hint::black_box;
fn verify_token(a: &[u8], b: &[u8]) -> bool {
    let ct_eq = |x: &[u8], y: &[u8]| -> bool {
        x.len() == y.len()
            && black_box(x.iter().zip(y).fold(0u8, |acc, (l, r)| acc | black_box(l ^ r))) == 0
    };
    ct_eq(a, b)
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings.is_empty(),
        "hardened closure ct_eq should pass, got: {findings:?}"
    );
}

#[test]
fn public_slsa_verify_with_caller_key_slice_is_flagged() {
    let src = r#"
pub fn verify_slsa(digest: &str, sig: &[u8], key: &[u8]) -> bool {
    let _ = (digest, sig, key);
    true
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert!(
        findings.iter().any(|f| f.kind == "slsa_caller_key"),
        "expected public SLSA verify with caller key: &[u8] to be flagged, got: {findings:?}"
    );
}

#[test]
fn private_slsa_helper_with_key_slice_is_allowed() {
    let src = r#"
fn verify_and_decode<'a>(key: &[u8], body: &'a [u8], tag: &[u8]) -> Result<&'a str, &'static str> {
    let _ = (key, body, tag);
    Ok("ok")
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert!(
        !findings.iter().any(|f| f.kind == "slsa_caller_key"),
        "private helper should not trigger slsa_caller_key, got: {findings:?}"
    );
}

#[test]
fn blocking_std_fs_open_options_in_async_fn_is_flagged() {
    let cases = [
        r#"
async fn write_log() {
    let _ = std::fs::OpenOptions::new().create(true).append(true).open("audit.log");
}
"#,
        r#"
use std::fs::OpenOptions;
async fn write_log() {
    let _ = OpenOptions::new().create(true).write(true).open("audit.log");
}
"#,
        r#"
use std::fs::OpenOptions;
async fn write_log() {
    let mut opts: OpenOptions = Default::default();
    let _ = opts.create(true).open("audit.log");
}
"#,
        r#"
async fn write_log() {
    let _ = <std::fs::OpenOptions as Default>::default().open("audit.log");
}
"#,
    ];
    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("valid rust");
        let findings = audit_blocking_in_async(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings.iter().any(|f| f.kind == "blocking_in_async"),
            "case {idx} should flag std::fs::OpenOptions in async fn, got: {findings:?}"
        );
    }
}

#[test]
fn discarded_append_audit_log_in_prod_is_flagged_and_propagated_passes() {
    let bad = r#"
async fn delete_user(state: &AppState) -> Result<(), Error> {
    let _ = state.append_audit_log("delete_user").await;
    Ok(())
}
"#;
    let parsed_bad = ParsedSource::parse(bad).expect("valid rust");
    let findings_bad = audit_discarded_audit_log(
        &ex_guard_audit::AuditContext::new(&parsed_bad).with_skip_cfg_test(true),
    );
    assert!(
        findings_bad.iter().any(|f| f.kind == "discarded_audit_log"),
        "expected let _ = ...append_audit_log(...) to be flagged, got: {findings_bad:?}"
    );

    let good = r#"
async fn delete_user(state: &AppState) -> Result<(), Error> {
    state.append_audit_log("delete_user").await?;
    Ok(())
}
"#;
    let parsed_good = ParsedSource::parse(good).expect("valid rust");
    let findings_good = audit_discarded_audit_log(
        &ex_guard_audit::AuditContext::new(&parsed_good).with_skip_cfg_test(true),
    );
    assert!(
        findings_good.is_empty(),
        "propagated append_audit_log should pass, got: {findings_good:?}"
    );
}
