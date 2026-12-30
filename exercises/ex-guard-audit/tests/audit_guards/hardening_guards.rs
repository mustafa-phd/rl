//! اختبارات انحدار Wave 28B لـ `ex-guard-audit` تغطي جميع الثغرات المغلقة:
//! 1. FFI `#[cfg_attr(..., no_mangle / export_name)]` + `-> !` + حلقات `for` بدون `catch_unwind`
//! 2. `safe_raw_ptr_write`: ربط خارجي، `MethodCall`، وماكرو خارج `unsafe`
//! 3. `secret_guards`: أسماء مستعارة عامة (`type Secret<T> = Vec<T>`) و`r#`
//! 4. `ct_and_headers`: تظليل `core::hint::black_box` وطعم `black_box`
//! 5. SQL `ORDER BY` عبر `use std::format as fmt;`
//! 6. `impl Deserialize` اليدوي على تعداد سياسة و`impl Clone` اليدوي على `*Issuer`
//! 7. `map_entry_lookup` على مستقبل `MethodCall` (`self.map().contains_key` ثم `self.map().insert`)
//! 8. `slsa_gate` وتصفية الرموز السريعة (`source_may_contain_slsa_tokens`)

use ex_guard_audit::{
    ParsedSource, audit_app_state_and_order_by, audit_constant_time_helpers,
    audit_contains_key_before_insert, audit_foreign_mod_ffi, audit_invariant_zeroize_guard,
    audit_level11_slsa_gate, audit_primitive_policy_enums, audit_safe_raw_ptr_write,
    audit_token_issuer_secret,
};

#[test]
fn ffi_catches_cfg_attr_export_and_for_loop_unwind() {
    let src = r#"
        #[cfg_attr(not(test), unsafe(no_mangle))]
        pub extern "C" fn export_with_for(n: usize) -> i32 {
            let mut sum = 0i32;
            for i in 0..n {
                sum = sum.wrapping_add(i as i32);
            }
            sum
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        !findings.is_empty(),
        "expected FFI audit to flag cfg_attr(no_mangle) extern C fn with for-loop unwind"
    );

    let diverging = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn panicking_div() -> ! {
            panic!("unwinds across FFI")
        }
    "#;
    let parsed_div = ParsedSource::parse(diverging).expect("parse");
    let div_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_div).with_skip_cfg_test(true),
    );
    assert!(
        !div_findings.is_empty(),
        "expected FFI audit to flag panicking diverging `-> !` extern C fn without catch_unwind"
    );

    let abort_loop = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn abort_like() -> ! {
            loop {}
        }
    "#;
    let parsed_abort = ParsedSource::parse(abort_loop).expect("parse");
    assert!(
        audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed_abort).with_skip_cfg_test(true)
        )
        .is_empty(),
        "genuinely infallible diverging `loop {{}}` should not false-positive"
    );

    let safe_ffi = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn safe_add(a: i32, b: i32) -> i32 {
            std::panic::catch_unwind(|| a.wrapping_add(b)).unwrap_or(0)
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_ffi).expect("parse");
    assert!(
        audit_foreign_mod_ffi(
            &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true)
        )
        .is_empty(),
        "genuine catch_unwind extern C fn should pass"
    );
}

#[test]
fn safe_raw_ptr_write_catches_outer_binding_method_call_and_macro() {
    let src_outer = r#"
        pub fn write_via_outer(p: *mut u8) {
            let q = p;
            unsafe { *q = 1; }
        }
    "#;
    assert!(
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&ParsedSource::parse(src_outer).unwrap())
                .with_skip_cfg_test(false)
        )
        .is_empty(),
        "outer binding derived from raw ptr param must be flagged"
    );

    let src_method = r#"
        pub fn write_via_method(p: *mut u8) {
            unsafe { p.write(42); }
        }
    "#;
    assert!(
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&ParsedSource::parse(src_method).unwrap())
                .with_skip_cfg_test(false)
        )
        .is_empty(),
        "MethodCall `p.write(...)` on raw ptr param must be flagged"
    );

    let src_macro = r#"
        macro_rules! do_write {
            ($x:expr) => { unsafe { *$x = 1; } };
        }
        pub fn write_via_macro(p: *mut u8) {
            do_write!(p);
        }
    "#;
    assert!(
        !audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&ParsedSource::parse(src_macro).unwrap())
                .with_skip_cfg_test(false)
        )
        .is_empty(),
        "macro invocation outside unsafe passing raw ptr param must be flagged"
    );

    let src_safe = r#"
        pub unsafe fn valid_unsafe_write(p: *mut u8) {
            unsafe { *p = 1; }
        }
    "#;
    assert!(
        audit_safe_raw_ptr_write(
            &ex_guard_audit::AuditContext::new(&ParsedSource::parse(src_safe).unwrap())
                .with_skip_cfg_test(false)
        )
        .is_empty(),
        "explicit `unsafe fn` should not be flagged by safe_raw_ptr_write"
    );
}

#[test]
fn secret_guards_resolve_generic_aliases_and_raw_idents() {
    let src_issuer = r#"
        type Wrapped<T> = Option<T>;
        pub fn r#issue_token() -> Wrapped<String> {
            None
        }
    "#;
    let parsed = ParsedSource::parse(src_issuer).expect("parse");
    let findings = audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert!(
        !findings.is_empty(),
        "generic alias `Wrapped<String>` on public token issuer must be flagged"
    );

    let src_app_state = r#"
        type RawBuf<T> = Vec<T>;
        pub struct AppState {
            r#secret: RawBuf<u8>,
        }
    "#;
    let parsed_state = ParsedSource::parse(src_app_state).expect("parse");
    let state_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_state).with_skip_cfg_test(true),
    );
    assert!(
        state_findings
            .iter()
            .any(|f| f.kind == "app_state_raw_secret_field"),
        "generic alias `RawBuf<u8>` on AppState raw-ident secret field must be flagged"
    );

    let src_clone = r#"
        pub struct JwtIssuer {
            signing_key: [u8; 32],
        }
        impl Clone for JwtIssuer {
            fn clone(&self) -> Self {
                Self { signing_key: self.signing_key }
            }
        }
    "#;
    let parsed_clone = ParsedSource::parse(src_clone).expect("parse");
    let clone_findings =
        audit_primitive_policy_enums(&ex_guard_audit::AuditContext::new(&parsed_clone));
    assert!(
        clone_findings
            .iter()
            .any(|f| f.kind == "issuer_impls_clone"),
        "manual `impl Clone` on `*Issuer` must be flagged"
    );

    let src_zeroize = r#"
        type Alias<T> = T;
        impl Zeroize for Alias<r#MinLenSecret> {
            fn zeroize(&mut self) {}
        }
    "#;
    let parsed_z = ParsedSource::parse(src_zeroize).expect("parse");
    let z_findings = audit_invariant_zeroize_guard(
        &ex_guard_audit::AuditContext::new(&parsed_z).with_skip_cfg_test(false),
    );
    assert!(
        !z_findings.is_empty(),
        "generic alias `Alias<r#MinLenSecret>` implementing `Zeroize` must be flagged"
    );
}

#[test]
fn ct_helpers_reject_shadowed_black_box_and_decoy_black_box() {
    let shadowed = r#"
        mod core {
            pub mod hint {
                pub fn black_box<T>(x: T) -> T { x }
            }
        }
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            let mut acc = 0u8;
            for (x, y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            core::hint::black_box(acc) == 0
        }
    "#;
    let parsed = ParsedSource::parse(shadowed).expect("parse");
    assert!(
        !audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed)).is_empty(),
        "locally shadowed `mod core` must be rejected by ct_and_headers"
    );

    let decoy = r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let _ = std::hint::black_box(0u8);
            a == b
        }
    "#;
    let parsed_decoy = ParsedSource::parse(decoy).expect("parse");
    assert!(
        !audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_decoy)).is_empty(),
        "decoy `black_box(0u8)` with short-circuit `a == b` must be flagged"
    );

    let valid = r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            let mut acc = 0u8;
            for (x, y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            std::hint::black_box(acc) == 0
        }
    "#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse");
    assert!(
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_valid)).is_empty(),
        "valid constant-time helper with std::hint::black_box must pass"
    );
}

#[test]
fn order_by_catches_aliased_format_macro() {
    let src = r#"
        use std::format as fmt;
        pub fn list_users(sort_col: &str) -> String {
            fmt!("SELECT id FROM users ORDER BY {}", sort_col)
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    assert!(
        !audit_app_state_and_order_by(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true)
        )
        .is_empty(),
        "aliased `format!` interpolating ORDER BY must be flagged"
    );
}

#[test]
fn primitive_policy_enum_catches_manual_deserialize_impl() {
    let src = r#"
        #[non_exhaustive]
        pub enum TokenPolicy {
            Strict,
            Legacy,
        }
        impl<'de> serde::Deserialize<'de> for TokenPolicy {
            fn deserialize<D>(_d: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                Ok(Self::Strict)
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_primitive_policy_enums(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "policy_enum_impls_deserialize"),
        "manual `impl Deserialize` on security policy enum must be flagged"
    );
}

#[test]
fn map_entry_lookup_catches_method_call_receiver() {
    let src = r#"
        use std::collections::HashMap;
        struct Cache {
            inner: HashMap<String, usize>,
        }
        impl Cache {
            fn map_mut(&mut self) -> &mut HashMap<String, usize> {
                &mut self.inner
            }
            pub fn put(&mut self, k: String, v: usize) {
                if !self.map_mut().contains_key(&k) {
                    self.map_mut().insert(k, v);
                }
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    assert!(
        !audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&parsed)).is_empty(),
        "contains_key followed by insert on identical MethodCall receiver must be flagged"
    );
}

#[test]
fn slsa_gate_prefilter_skips_unrelated_and_catches_bypass() {
    let unrelated = r#"
        pub fn add(a: i32, b: i32) -> i32 {
            a + b
        }
    "#;
    assert!(
        audit_level11_slsa_gate(
            &ex_guard_audit::AuditContext::new(&ParsedSource::parse(unrelated).unwrap())
                .with_skip_cfg_test(false)
        )
        .is_empty(),
        "unrelated file must pass SLSA gate cleanly"
    );

    let bypass = r#"
        pub fn verify_slsa_provenance(digest: &str, expected: &str, sig_ok: bool) -> bool {
            if sig_ok {
                return true;
            }
            digest == expected
        }
    "#;
    assert!(
        !audit_level11_slsa_gate(
            &ex_guard_audit::AuditContext::new(&ParsedSource::parse(bypass).unwrap())
                .with_skip_cfg_test(false)
        )
        .is_empty(),
        "SLSA provenance verifier with bool bypass parameter must be flagged"
    );
}
