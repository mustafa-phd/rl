//! اختبارات انحدار الموجة 8B لحزمة `ex-guard-audit`:
//! - كشف الأسرار الخام العودي (`RawSecretTypeIndex`) في البنى والتعدادات والصفوف والحاويات
//! - فحص تصفير المكدس الواعي بـ `MacroIndex`
//! - رصد `Option::unwrap` / `Result::expect` بصيغة UFCS في `prod_panics`
//! - القواعد التكميلية لـ `primitive_policy_enums` و`ttl_store_hygiene`
//! - قاعدة الزمن الثابت لمدقّق MAC (`audit_mac_verifier_ct`)
//! - حل أسماء `pub type` عبر الوحدات (`CrateStringAliasContext`)
//! - وضع فحص FFI لكتل `Item::ForeignMod` (`inspect_foreign_mods`, `audit_foreign_mod_ffi`)

use ex_guard_audit::{
    CrateStringAliasContext, ParsedSource, audit_app_state_and_order_by, audit_foreign_mod_ffi,
    audit_mac_verifier_ct, audit_primitive_policy_enums, audit_prod_panics,
    audit_stack_buf_zeroize, audit_token_issuer_secret_with_context, audit_ttl_store_hygiene,
    inspect_foreign_mods,
};

fn test_recursive_raw_secret_detection() {
    let bad = r#"
        use std::collections::HashMap;
        struct KeyMaterial { raw_bytes: Vec<u8> }
        enum KeySlot { Plain(String), Empty }
        struct Node { next: Option<Box<Node>>, secret_val: String }
        struct AppState {
            signing_key: KeyMaterial,
            hmac_slot: KeySlot,
            api_key_pair: (u32, String),
            pepper_map: HashMap<u64, [u8; 32]>,
            password_cycle: Node,
        }
    "#;
    let parsed = ParsedSource::parse(bad).expect("parse");
    let findings = audit_app_state_and_order_by(&parsed);
    let raw_hits: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "app_state_raw_secret_field")
        .map(|f| f.item_name.as_str())
        .collect();
    assert_eq!(
        raw_hits.len(),
        5,
        "expected all 5 nested/tuple/map/cyclic raw secret fields to be flagged, got {raw_hits:?}"
    );

    let clean = r#"
        struct SafeKey(Zeroizing<Vec<u8>>);
        struct AppState {
            signing_key: SafeKey,
            api_key: SecretString,
        }
    "#;
    let parsed_ok = ParsedSource::parse(clean).expect("parse");
    let clean_findings = audit_app_state_and_order_by(&parsed_ok);
    assert!(
        clean_findings.is_empty(),
        "Zeroizing / SecretString wrappers must not be flagged, got {clean_findings:?}"
    );
}

fn test_macro_indexed_zeroize_rule() {
    let src = r#"
        macro_rules! non_volatile_wipe {
            ($b:expr) => { $b.fill(0); };
        }
        struct SecretBuf { data: [u8; 32] }
        impl Drop for SecretBuf {
            fn drop(&mut self) {
                non_volatile_wipe!(self.data);
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_stack_buf_zeroize(&parsed);
    assert!(
        findings.iter().any(|f| f.kind == "non_volatile_fill_zero"),
        "macro-invoked `.fill(0)` inside Drop must be caught via MacroIndex, got {findings:?}"
    );
}

fn test_ufcs_prod_panics_detected() {
    let src = r#"
        pub fn bad_ufcs(o: Option<u32>, r: Result<u32, ()>) -> u32 {
            let a = Option::unwrap(o);
            let b = core::result::Result::expect(r, "boom");
            let c = <Option<u32>>::unwrap(Some(1));
            a + b + c
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_prod_panics(&parsed);
    let unwrap_count = findings.iter().filter(|f| f.kind == "prod_unwrap").count();
    let expect_count = findings.iter().filter(|f| f.kind == "prod_expect").count();
    assert_eq!(unwrap_count, 2, "expected 2 UFCS prod_unwrap findings");
    assert_eq!(expect_count, 1, "expected 1 UFCS prod_expect finding");
}

fn test_complementary_policy_and_ttl_rules() {
    let policy_src = r#"
        pub struct CacheKeyPolicy {
            pub include_tenant: bool,
        }
        pub fn split_jwt_parts(raw: &str, strict: bool) -> (&str, &str) {
            let _ = strict;
            (raw, raw)
        }
        pub struct CorsAllowOrigin;
        impl CorsAllowOrigin {
            pub fn allow_credentials(allow: bool) -> Self { let _ = allow; Self }
        }
        pub struct HttpsIssuer;
        impl HttpsIssuer {
            pub fn parse(url: &str) -> Self {
                let _ = Some(url).expect("bad url");
                Self
            }
        }
    "#;
    let parsed_p = ParsedSource::parse(policy_src).expect("parse");
    let p_findings = audit_primitive_policy_enums(&parsed_p);
    assert!(
        p_findings
            .iter()
            .any(|f| f.kind == "policy_struct_raw_bool_field")
    );
    assert_eq!(
        p_findings
            .iter()
            .filter(|f| f.kind == "policy_fn_raw_bool_param")
            .count(),
        2
    );
    assert!(p_findings.iter().any(|f| f.kind == "https_issuer_expect"));

    let ttl_src = r#"
        use crate::ttl_store::KeyedTtlStore;
        pub struct ReplayCache {
            store: KeyedTtlStore<String>,
        }
        impl ZeroizeOnDrop for ReplayCache {}
        impl ReplayCache {
            pub fn build() -> Self {
                let store = KeyedTtlStore::try_new(100).unwrap();
                Self { store }
            }
            pub fn record(&mut self, jti: impl Into<String>) {
                let _ = jti;
            }
        }
    "#;
    let parsed_t = ParsedSource::parse(ttl_src).expect("parse");
    let t_findings = audit_ttl_store_hygiene(&parsed_t);
    assert!(
        t_findings
            .iter()
            .any(|f| f.kind == "ttl_try_new_unwrap_expect")
    );
    assert!(
        t_findings
            .iter()
            .any(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop")
    );
    assert!(
        t_findings
            .iter()
            .any(|f| f.kind == "ttl_hashed_key_impl_into_string")
    );
}

fn test_mac_verifier_ct_rule() {
    let bad = r#"
        pub fn verify_hmac(expected: &[u8], actual: &[u8]) -> bool {
            expected == actual
        }
    "#;
    let parsed_bad = ParsedSource::parse(bad).expect("parse");
    let bad_findings = audit_mac_verifier_ct(&parsed_bad);
    assert_eq!(bad_findings.len(), 1);
    assert_eq!(bad_findings[0].kind, "mac_verifier_short_circuit_eq");

    let good = r#"
        pub fn verify_hmac(expected: &[u8], actual: &[u8]) -> bool {
            if expected.len() != actual.len() {
                return false;
            }
            ct_eq(expected, actual)
        }
    "#;
    let parsed_good = ParsedSource::parse(good).expect("parse");
    assert!(
        audit_mac_verifier_ct(&parsed_good).is_empty(),
        "verify_hmac delegating to ct_eq must pass"
    );
}

fn test_cross_module_pub_type_string_alias() {
    let types_mod = ParsedSource::parse("pub type RawSessionToken = String;").expect("parse");
    let issuer_mod = ParsedSource::parse(
        r#"
        use crate::types::RawSessionToken;
        pub fn issue_session_token() -> Result<RawSessionToken, ()> {
            Ok(String::new())
        }
        "#,
    )
    .expect("parse");

    let ctx = CrateStringAliasContext::from_parsed_files([&types_mod, &issuer_mod]);
    let findings = audit_token_issuer_secret_with_context(&issuer_mod, Some(&ctx));
    assert_eq!(
        findings.len(),
        1,
        "cross-module `pub type RawSessionToken = String` must be resolved and flagged"
    );
    assert_eq!(findings[0].kind, "token_issuer_secret");
}

fn test_foreign_mod_ffi_audit() {
    let bad = r#"
        extern "C" {
            static mut GLOBAL_ERRNO: i32;
            fn c_printf(fmt: *const u8, ...) -> i32;
        }
        unsafe extern {
            fn implicit_abi();
        }
    "#;
    let parsed_bad = ParsedSource::parse(bad).expect("parse");
    let summary = inspect_foreign_mods(&parsed_bad);
    assert_eq!(summary.foreign_block_count, 2);
    assert_eq!(summary.functions.len(), 2);
    assert_eq!(summary.statics.len(), 1);
    assert!(summary.statics[0].is_mut);
    assert!(summary.functions[0].is_variadic);

    let findings = audit_foreign_mod_ffi(&parsed_bad);
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&"ffi_bare_extern_block"));
    assert!(kinds.contains(&"ffi_extern_mut_static"));
    assert!(kinds.contains(&"ffi_variadic_extern_fn"));
    assert!(kinds.contains(&"ffi_missing_abi"));

    let clean = r#"
        unsafe extern "C" {
            fn safe_ffi_call(x: i32) -> i32;
        }
    "#;
    let parsed_clean = ParsedSource::parse(clean).expect("parse");
    assert!(
        audit_foreign_mod_ffi(&parsed_clean).is_empty(),
        "well-formed Rust 2024 `unsafe extern \"C\"` must produce 0 findings"
    );
}

pub fn run() {
    test_recursive_raw_secret_detection();
    test_macro_indexed_zeroize_rule();
    test_ufcs_prod_panics_detected();
    test_complementary_policy_and_ttl_rules();
    test_mac_verifier_ct_rule();
    test_cross_module_pub_type_string_alias();
    test_foreign_mod_ffi_audit();
}
