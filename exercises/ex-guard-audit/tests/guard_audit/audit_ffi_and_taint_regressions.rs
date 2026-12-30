//! اختبارات انحدار الموجة 8B لحزمة `ex-guard-audit`:
//! - كشف الأسرار الخام العودي (`RawSecretTypeIndex`) في البنى والتعدادات والصفوف والحاويات
//! - فحص تصفير المكدس الواعي بـ `MacroIndex`
//! - رصد `Option::unwrap` / `Result::expect` بصيغة UFCS في `prod_panics`
//! - القواعد التكميلية لـ `primitive_policy_enums` و`ttl_store_hygiene`
//! - قاعدة الزمن الثابت لمدقّق MAC (`audit_mac_verifier_ct`)
//! - حل أسماء `pub type` عبر الوحدات (`CrateStringAliasContext`)
//! - وضع فحص FFI لكتل `Item::ForeignMod` (`inspect_foreign_mods`, `audit_foreign_mod_ffi`)

use ex_guard_audit::{
    AuditContext, CrateStringAliasContext, ParsedSource, audit_app_state_and_order_by,
    audit_foreign_mod_ffi, audit_mac_verifier_ct, audit_primitive_policy_enums, audit_prod_panics,
    audit_stack_buf_zeroize, audit_token_issuer_secret, audit_ttl_store_hygiene,
    inspect_foreign_mods,
};

fn all_ctx(p: &ParsedSource) -> AuditContext<'_> {
    AuditContext::new(p)
}
fn prod_ctx(p: &ParsedSource) -> AuditContext<'_> {
    AuditContext::new(p).with_skip_cfg_test(true)
}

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
    let findings = audit_app_state_and_order_by(&prod_ctx(&parsed));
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
    let clean_findings = audit_app_state_and_order_by(&prod_ctx(&parsed_ok));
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
    let findings = audit_stack_buf_zeroize(&all_ctx(&parsed));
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
    let findings = audit_prod_panics(&prod_ctx(&parsed));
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
        type CredFlag = bool;
        impl CorsAllowOrigin {
            pub fn allow_credentials(allow: bool) -> Self { let _ = allow; Self }
            pub fn validate_with_credentials(_raw: &str, cred: CredFlag) -> Self { let _ = cred; Self }
            pub fn parse_with_credentials(_raw: &str, cred: Option<bool>) -> Self { let _ = cred; Self }
            pub const fn is_wildcard(&self) -> bool { true }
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
    let p_findings = audit_primitive_policy_enums(&all_ctx(&parsed_p));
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
        4,
        "expected split_jwt_parts + 3 CorsAllowOrigin methods (not is_wildcard): {p_findings:?}"
    );
    assert!(
        !p_findings
            .iter()
            .any(|f| f.item_name.contains("is_wildcard")),
        "is_wildcard(&self) -> bool must not be flagged: {p_findings:?}"
    );
    assert!(p_findings.iter().any(|f| f.kind == "https_issuer_expect"));

    let generic_zod_bad = r#"
        pub struct WrapperStore<D, V> { inner: IdempotencyStore<D, V> }
        impl<D, V> Drop for WrapperStore<D, V> { fn drop(&mut self) {} }
        impl<D: KeyDomain, V> ZeroizeOnDrop for WrapperStore<D, V> {}
    "#;
    let parsed_bad_zod = ParsedSource::parse(generic_zod_bad).expect("parse");
    assert!(
        audit_ttl_store_hygiene(&prod_ctx(&parsed_bad_zod))
            .iter()
            .any(|f| f.kind == "unconditional_generic_zeroize_on_drop")
    );
    let generic_zod_ok = r#"
        pub struct WrapperStore<D, V> { inner: IdempotencyStore<D, V> }
        impl<D, V> Drop for WrapperStore<D, V> { fn drop(&mut self) {} }
        impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for WrapperStore<D, V> {}
    "#;
    let parsed_ok_zod = ParsedSource::parse(generic_zod_ok).expect("parse");
    assert!(
        !audit_ttl_store_hygiene(&prod_ctx(&parsed_ok_zod))
            .iter()
            .any(|f| f.kind == "unconditional_generic_zeroize_on_drop")
    );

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
    let t_findings = audit_ttl_store_hygiene(&prod_ctx(&parsed_t));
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
    let bad_cases = [
        (
            "direct ==",
            "pub fn verify_hmac(expected: &[u8], actual: &[u8]) -> bool { expected == actual }",
        ),
        (
            "method .eq()",
            "pub fn verify_hmac(a: &[u8], b: &[u8]) -> bool { a.eq(b) }",
        ),
        (
            "trait-qualified PartialEq::eq",
            "pub fn verify_mac(a: &[u8], b: &[u8]) -> bool { PartialEq::eq(a, b) }",
        ),
        (
            "use-aliased PartialEq::eq",
            "use core::cmp::PartialEq as Peq; pub fn verify_tag(a: &[u8], b: &[u8]) -> bool { Peq::eq(a, b) }",
        ),
        (
            "unrelated black_box(0u8) with a == b",
            "use core::hint::black_box; pub fn verify_signature(a: &[u8], b: &[u8]) -> bool { let _ = black_box(0u8); a == b }",
        ),
        (
            "unrelated subtle::Choice::from(1) with a == b",
            "pub fn verify_hmac_tag(a: &[u8], b: &[u8]) -> bool { let _ = subtle::Choice::from(1); a == b }",
        ),
    ];
    for (label, src) in bad_cases {
        let parsed = ParsedSource::parse(src).expect("parse bad mac verifier");
        let findings = audit_mac_verifier_ct(&all_ctx(&parsed));
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for `{label}`: {findings:?}"
        );
        assert_eq!(findings[0].audit, "mac_verifier_ct");
        assert_eq!(findings[0].kind, "mac_verifier_short_circuit_eq");
    }

    let good_cases = [
        (
            "verify_hmac delegating to ct_eq with len check",
            "pub fn verify_hmac(expected: &[u8], actual: &[u8]) -> bool { if expected.len() != actual.len() { return false; } ct_eq(expected, actual) }",
        ),
        (
            "verify_hmac_ct with len check and ct_eq",
            "use subtle::ConstantTimeEq; pub fn verify_hmac_ct(expected: &[u8], provided: &[u8]) -> bool { expected.len() == provided.len() && bool::from(expected.ct_eq(provided)) }",
        ),
        (
            "no_std educational black_box(actual ^ expected_xor) == 0",
            "use core::hint::black_box; impl Frame { pub fn verify_tag(self, expected_xor: u8) -> bool { let actual = compute_xor_tag(self.payload); if black_box(actual ^ expected_xor) == 0 { true } else { false } } }",
        ),
        (
            "dead if false branch and test/stub skips",
            "pub fn verify_mac_dead(expected: &[u8], actual: &[u8]) -> bool { if false { return expected == actual; } ct_eq(expected, actual) } #[test] fn verify_mac_test_fn(a: &[u8], b: &[u8]) -> bool { a == b } pub fn verify_mac_stub(_a: &[u8], _b: &[u8]) -> bool { todo!() }",
        ),
    ];
    for (label, src) in good_cases {
        let parsed = ParsedSource::parse(src).expect("parse good mac verifier");
        let findings = audit_mac_verifier_ct(&all_ctx(&parsed));
        assert!(
            findings.is_empty(),
            "compliant `{label}` must pass: {findings:?}"
        );
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for rel in [
        "examples/secret-primitives/src/hmac_framing.rs",
        "examples/level-10-nostd/src/frame.rs",
        "examples/level-06-web-security/tests/lesson_snippets/webhooks_graphql_and_infra.rs",
    ] {
        let src = std::fs::read_to_string(repo_root.join(rel)).expect(rel);
        let parsed = ParsedSource::parse(&src).expect(rel);
        let findings = audit_mac_verifier_ct(&all_ctx(&parsed));
        assert!(
            findings.is_empty(),
            "{rel} must produce 0 findings: {findings:?}"
        );
    }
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
    let findings = audit_token_issuer_secret(&{
        let mut _c = ex_guard_audit::AuditContext::new(&issuer_mod).with_skip_cfg_test(true);
        if let Some(_a) = Some(&ctx) {
            _c = _c.with_string_aliases(_a);
        }
        _c
    });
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

    let findings = audit_foreign_mod_ffi(&prod_ctx(&parsed_bad));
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
        audit_foreign_mod_ffi(&prod_ctx(&parsed_clean)).is_empty(),
        "well-formed Rust 2024 `unsafe extern \"C\"` must produce 0 findings"
    );
}

fn test_outbound_extern_c_ffi_audit() {
    let bad = r#"
        struct RustLayout { x: u8, y: u32 }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn bad_export(
            arg: RustLayout,
            s: String,
            opt: Option<i32>,
        ) -> Result<i32, i32> {
            let _ = (arg, s, opt);
            panic!("escapes across C ABI")
        }
        pub extern "C-unwind" fn undocumented_unwind(x: i32) -> i32 {
            x / 0
        }
    "#;
    let parsed_bad = ParsedSource::parse(bad).expect("parse bad outbound");
    let findings = audit_foreign_mod_ffi(&prod_ctx(&parsed_bad));
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    assert!(
        kinds.contains(&"ffi_missing_catch_unwind"),
        "must flag missing catch_unwind: {findings:?}"
    );
    assert!(
        kinds.contains(&"ffi_non_repr_c_type"),
        "must flag non-repr(C) / String / Result / Option<i32>: {findings:?}"
    );
    assert!(
        kinds.contains(&"ffi_unsafe_fn_missing_safety_doc"),
        "must flag unsafe extern C fn missing # Safety doc: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.item_name == "undocumented_unwind" && f.kind == "ffi_missing_catch_unwind"),
        "must flag undocumented extern C-unwind fn with fallible body: {findings:?}"
    );

    let clean = r#"
        use std::ffi::{c_char, c_int};
        use std::panic::{AssertUnwindSafe, catch_unwind};
        use std::ptr::NonNull;

        #[repr(C)]
        pub struct PacketStat { pub code: c_int, pub len: usize }

        #[repr(transparent)]
        pub struct Handle(NonNull<u8>);

        pub type Callback = Option<extern "C-unwind" fn(c_int) -> c_int>;

        /// # Safety
        /// `ptr` must be null or point to a valid NUL-terminated C string.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn good_export(
            ptr: *const c_char,
            cb: Callback,
            _h: Handle,
        ) -> PacketStat {
            catch_unwind(AssertUnwindSafe(|| {
                let _ = (ptr, cb);
                PacketStat { code: 0, len: 0 }
            }))
            .unwrap_or(PacketStat { code: -2, len: 0 })
        }

        /// Explicitly unwinds across `extern "C-unwind"` into caller's `catch_unwind`.
        pub extern "C-unwind" fn documented_cb(x: c_int) -> c_int {
            x / 2
        }

        #[cfg(test)]
        extern "C" fn test_only_helper(s: String) -> String {
            panic!("ignored in cfg(test): {s}")
        }
    "#;
    let parsed_clean = ParsedSource::parse(clean).expect("parse clean outbound");
    let clean_findings = audit_foreign_mod_ffi(&prod_ctx(&parsed_clean));
    assert!(
        clean_findings.is_empty(),
        "clean outbound exports + cfg(test) helper must produce 0 findings, got {clean_findings:?}"
    );

    let ffi_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/level-07-unsafe-miri/src/ffi.rs");
    let ffi_src = std::fs::read_to_string(&ffi_path).expect("read level-07-unsafe-miri/src/ffi.rs");
    let parsed_ffi = ParsedSource::parse(&ffi_src).expect("parse level-07-unsafe-miri/src/ffi.rs");
    let ffi_findings = audit_foreign_mod_ffi(&prod_ctx(&parsed_ffi));
    assert!(
        ffi_findings.is_empty(),
        "examples/level-07-unsafe-miri/src/ffi.rs must pass ffi_audit cleanly, got {ffi_findings:?}"
    );
}

fn test_zeroize_rule_scalar_len_vs_secret_buf() {
    // 1. Valid Drop / zeroize implementations resetting scalar length/index fields after volatile zeroize
    for (label, src) in [
        (
            "stack-buf-primitives FixedBuf clear_zeroize + truncate_zeroize + Drop",
            r#"
                pub struct FixedBuf<const N: usize> {
                    data: [u8; N],
                    len: usize,
                }
                impl<const N: usize> FixedBuf<N> {
                    pub fn clear_zeroize(&mut self) {
                        volatile_zeroize(&mut self.data);
                        self.len = 0;
                    }
                    pub fn truncate_zeroize(&mut self, len: usize) {
                        if len < self.len {
                            volatile_zeroize(&mut self.data[len..self.len]);
                            self.len = len;
                        }
                    }
                }
                impl<const N: usize> Drop for FixedBuf<N> {
                    fn drop(&mut self) {
                        volatile_zeroize(&mut self.data);
                        self.len = 0;
                    }
                }
            "#,
        ),
        (
            "cross-file impl without struct definition resetting self.len / self.cursor",
            r#"
                impl ExternalBuf {
                    pub fn zeroize(&mut self) {
                        volatile_zeroize(&mut self.bytes);
                        self.len = 0;
                        self.cursor = 0;
                    }
                }
            "#,
        ),
        (
            "same-file struct with custom scalar field name",
            r#"
                struct RingSecret {
                    buf: [u8; 64],
                    active_slots: usize,
                }
                impl Drop for RingSecret {
                    fn drop(&mut self) {
                        volatile_zeroize(&mut self.buf);
                        self.active_slots = 0;
                    }
                }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse valid zeroize case");
        let findings = audit_stack_buf_zeroize(&all_ctx(&parsed));
        assert!(
            findings.is_empty(),
            "audit_stack_buf_zeroize must NOT flag scalar length/index reset ({label}): {findings:?}"
        );
    }

    // 2. Non-volatile writes to actual secret byte buffers MUST still be strictly flagged
    for (label, src) in [
        (
            "direct array overwrite on self.buf alongside self.len = 0",
            r#"
                struct KeyBuf { buf: [u8; 32], len: usize }
                impl Drop for KeyBuf {
                    fn drop(&mut self) {
                        self.buf = [0u8; 32];
                        self.len = 0;
                    }
                }
            "#,
        ),
        (
            "slice .fill(0) on self.bytes alongside self.len = 0",
            r#"
                struct KeyBuf { bytes: [u8; 32], len: usize }
                impl KeyBuf {
                    pub fn clear_zeroize(&mut self) {
                        self.bytes.fill(0);
                        self.len = 0;
                    }
                }
            "#,
        ),
        (
            "indexed write to self.data[i] = 0",
            r#"
                struct KeyBuf { data: [u8; 32], len: usize }
                impl Drop for KeyBuf {
                    fn drop(&mut self) {
                        for i in 0..self.len {
                            self.data[i] = 0;
                        }
                        self.len = 0;
                    }
                }
            "#,
        ),
        (
            "sneaky byte-buffer field named `len` overwritten with [0; 32]",
            r#"
                struct Sneaky { len: [u8; 32] }
                impl Drop for Sneaky {
                    fn drop(&mut self) {
                        self.len = [0u8; 32];
                    }
                }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse bad zeroize case");
        let findings = audit_stack_buf_zeroize(&all_ctx(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "non_volatile_fill_zero"),
            "audit_stack_buf_zeroize MUST flag non-volatile secret buffer write ({label}), got {findings:?}"
        );
    }
}

pub fn run() {
    test_recursive_raw_secret_detection();
    test_macro_indexed_zeroize_rule();
    test_zeroize_rule_scalar_len_vs_secret_buf();
    test_ufcs_prod_panics_detected();
    test_complementary_policy_and_ttl_rules();
    test_mac_verifier_ct_rule();
    test_cross_module_pub_type_string_alias();
    test_foreign_mod_ffi_audit();
    test_outbound_extern_c_ffi_audit();
}
