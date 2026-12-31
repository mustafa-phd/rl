#![forbid(unsafe_code)]

use ex_guard_audit::{
    CrateTypestateContext, ParsedSource, SecurityAuditFinding, audit_anti_golfing,
    audit_api_guard_calls, audit_app_state_and_order_by, audit_auth_extractor_encapsulation,
    audit_blocking_in_async, audit_canonical_ed25519_key, audit_constant_time_helpers,
    audit_contains_key_before_insert, audit_foreign_mod_ffi, audit_from_request_parts_raw_headers,
    audit_invariant_zeroize_guard, audit_jwt_claims, audit_level11_empty_signer,
    audit_level11_slsa_gate, audit_level11_traceparent, audit_level11_vault_xor,
    audit_mac_verifier_ct, audit_newtype_privacy, audit_parsed_verifiers,
    audit_primitive_policy_enums, audit_prod_panics, audit_provenance_structs,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline, audit_session_auth_drift,
    audit_stack_buf_zeroize, audit_token_issuer_secret, audit_ttl_store_hygiene, audit_typestate,
    audit_typestate_builder_option, extract_symbol_index, inspect_exercise_ast,
};
use rl_alloc_counter::AllocDelta;
fn check_core_audits() -> ParsedSource {
    let ffi_src = ParsedSource::parse(
        r#"
        #[repr(C)]
        pub struct Header { pub len: u32, pub flags: u16 }
        unsafe extern "C" {
            pub fn process_header(hdr: *const Header) -> i32;
        }
        pub extern "C" fn export_len(hdr: *const Header) -> i32 {
            std::panic::catch_unwind(|| {
                if hdr.is_null() { 0 } else { 1 }
            })
            .unwrap_or(-1)
        }
        "#,
    )
    .expect("parse ffi sample");

    let ffi_findings =
        ALLOC.assert_max_allocs("audit_foreign_mod_ffi", AllocDelta::new(256, 32), || {
            audit_foreign_mod_ffi(
                &ex_guard_audit::AuditContext::new(&ffi_src).with_skip_cfg_test(true),
            )
        });
    assert!(
        ffi_findings.is_empty(),
        "unexpected ffi findings: {ffi_findings:?}"
    );

    let ptr_src = ParsedSource::parse(
        r#"
        pub fn check_ptr(p: *const u8) -> bool {
            let aligned = (p as usize).is_multiple_of(8);
            !p.is_null() && aligned
        }
        "#,
    )
    .expect("parse raw ptr sample");

    let ptr_findings =
        ALLOC.assert_max_allocs("audit_safe_raw_ptr_write", AllocDelta::new(128, 16), || {
            audit_safe_raw_ptr_write(
                &ex_guard_audit::AuditContext::new(&ptr_src).with_skip_cfg_test(true),
            )
        });
    assert!(
        ptr_findings.is_empty(),
        "unexpected ptr findings: {ptr_findings:?}"
    );

    let ttl_src = ParsedSource::parse(
        r#"
        pub struct ApiKey { secret: String }
        impl Drop for ApiKey {
            fn drop(&mut self) { self.secret.zeroize(); }
        }
        impl ZeroizeOnDrop for ApiKey {}
        "#,
    )
    .expect("parse ttl sample");

    let ttl_findings =
        ALLOC.assert_max_allocs("audit_ttl_store_hygiene", AllocDelta::new(256, 32), || {
            audit_ttl_store_hygiene(
                &ex_guard_audit::AuditContext::new(&ttl_src).with_skip_cfg_test(true),
            )
        });
    assert!(
        ttl_findings.is_empty(),
        "unexpected ttl findings: {ttl_findings:?}"
    );

    let ttl_findings_warm = ALLOC.assert_max_allocs(
        "audit_ttl_store_hygiene_warm",
        AllocDelta::new(96, 16),
        || {
            audit_ttl_store_hygiene(
                &ex_guard_audit::AuditContext::new(&ttl_src).with_skip_cfg_test(true),
            )
        },
    );
    assert!(ttl_findings_warm.is_empty());

    ptr_src
}

fn check_simple_audits(clean_src: &ParsedSource) {
    type SimpleAudit = (
        &'static str,
        fn(&ex_guard_audit::AuditContext<'_>) -> Vec<SecurityAuditFinding>,
        usize,
        usize,
    );
    let simple_audits: &[SimpleAudit] = &[
        ("audit_jwt_claims", audit_jwt_claims, 256, 32),
        (
            "audit_constant_time_helpers",
            audit_constant_time_helpers,
            128,
            16,
        ),
        ("audit_mac_verifier_ct", audit_mac_verifier_ct, 128, 16),
        (
            "audit_auth_extractor_encapsulation",
            audit_auth_extractor_encapsulation,
            128,
            16,
        ),
        (
            "audit_session_auth_drift",
            audit_session_auth_drift,
            128,
            16,
        ),
        (
            "audit_provenance_structs",
            audit_provenance_structs,
            128,
            16,
        ),
        (
            "audit_from_request_parts_raw_headers",
            audit_from_request_parts_raw_headers,
            128,
            16,
        ),
        (
            "audit_typestate_builder_option",
            audit_typestate_builder_option,
            128,
            16,
        ),
        (
            "audit_app_state_and_order_by",
            audit_app_state_and_order_by,
            256,
            32,
        ),
        (
            "audit_primitive_policy_enums",
            audit_primitive_policy_enums,
            256,
            32,
        ),
        ("audit_prod_panics", audit_prod_panics, 128, 16),
        ("audit_stack_buf_zeroize", audit_stack_buf_zeroize, 128, 16),
        ("audit_newtype_privacy", audit_newtype_privacy, 128, 16),
        (
            "audit_canonical_ed25519_key",
            audit_canonical_ed25519_key,
            128,
            16,
        ),
        (
            "audit_safe_unsafe_fn_trampoline",
            audit_safe_unsafe_fn_trampoline,
            128,
            16,
        ),
        (
            "audit_contains_key_before_insert",
            audit_contains_key_before_insert,
            128,
            16,
        ),
        ("audit_api_guard_calls", audit_api_guard_calls, 256, 32),
        (
            "audit_token_issuer_secret",
            audit_token_issuer_secret,
            128,
            16,
        ),
        ("audit_anti_golfing", audit_anti_golfing, 128, 16),
    ];

    let ctx = ex_guard_audit::AuditContext::new(clean_src);
    for &(name, audit_fn, max_allocs, max_reallocs) in simple_audits {
        let findings =
            ALLOC.assert_max_allocs(name, AllocDelta::new(max_allocs, max_reallocs), || {
                audit_fn(&ctx)
            });
        assert!(
            findings.is_empty(),
            "unexpected findings in {name}: {findings:?}"
        );
    }
}

fn check_cfg_and_index_audits(clean_raw: &str, clean_src: &ParsedSource, ptr_src: &ParsedSource) {
    type CfgAudit = (
        &'static str,
        fn(&ex_guard_audit::AuditContext<'_>) -> Vec<SecurityAuditFinding>,
        usize,
        usize,
    );
    let cfg_audits: &[CfgAudit] = &[
        ("audit_blocking_in_async", audit_blocking_in_async, 128, 16),
        (
            "audit_invariant_zeroize_guard",
            audit_invariant_zeroize_guard,
            128,
            16,
        ),
        (
            "audit_level11_traceparent",
            audit_level11_traceparent,
            128,
            16,
        ),
        (
            "audit_level11_empty_signer",
            audit_level11_empty_signer,
            128,
            16,
        ),
        ("audit_level11_vault_xor", audit_level11_vault_xor, 128, 16),
        ("audit_level11_slsa_gate", audit_level11_slsa_gate, 128, 16),
    ];

    let prod_ctx = ex_guard_audit::AuditContext::new(clean_src).with_skip_cfg_test(true);
    for &(name, audit_fn, max_allocs, max_reallocs) in cfg_audits {
        let findings =
            ALLOC.assert_max_allocs(name, AllocDelta::new(max_allocs, max_reallocs), || {
                audit_fn(&prod_ctx)
            });
        assert!(
            findings.is_empty(),
            "unexpected findings in {name}: {findings:?}"
        );
    }

    let ts_ctx = CrateTypestateContext::default();
    let ts_findings = ALLOC.assert_max_allocs("audit_typestate", AllocDelta::new(256, 32), || {
        audit_typestate(&{
            let mut _c =
                ex_guard_audit::AuditContext::new(clean_src).with_typestate_options(false, false);
            if let Some(_t) = Some(&ts_ctx) {
                _c = _c.with_typestate_ctx(_t);
            }
            _c
        })
    });
    assert!(
        ts_findings.is_empty(),
        "unexpected typestate findings: {ts_findings:?}"
    );

    let phantom_src = ParsedSource::parse(
        r#"
        use std::marker::PhantomData;
        mod sealed { pub trait State {} }
        pub struct Init;
        pub struct Ready;
        impl sealed::State for Init {}
        impl sealed::State for Ready {}
        pub struct Machine<S: sealed::State> {
            id: u64,
            _state: PhantomData<fn() -> S>,
            _invariant: PhantomData<fn(S) -> S>,
            _ptr: PhantomData<fn() -> *const u8>,
        }
        pub struct Channel<A, B> {
            _a: PhantomData<fn() -> A>,
            _b: PhantomData<fn() -> B>,
            _pair: PhantomData<fn() -> (A, B)>,
        }
        "#,
    )
    .expect("parse phantom sample");
    let phantom_cold = ALLOC.assert_max_allocs(
        "audit_typestate_with_context_phantom_cold",
        AllocDelta::new(280, 32),
        || {
            audit_typestate(&{
                let mut _c = ex_guard_audit::AuditContext::new(&phantom_src)
                    .with_typestate_options(false, false);
                if let Some(_t) = Some(&ts_ctx) {
                    _c = _c.with_typestate_ctx(_t);
                }
                _c
            })
        },
    );
    assert!(
        phantom_cold.is_empty(),
        "unexpected phantom typestate findings: {phantom_cold:?}"
    );
    let phantom_warm = ALLOC.assert_max_allocs(
        "audit_typestate_with_context_phantom_warm",
        AllocDelta::new(208, 24),
        || {
            audit_typestate(&{
                let mut _c = ex_guard_audit::AuditContext::new(&phantom_src)
                    .with_typestate_options(false, false);
                if let Some(_t) = Some(&ts_ctx) {
                    _c = _c.with_typestate_ctx(_t);
                }
                _c
            })
        },
    );
    assert!(phantom_warm.is_empty());

    let sym = ALLOC.assert_max_allocs("extract_symbol_index", AllocDelta::new(256, 32), || {
        extract_symbol_index(clean_src, 0)
    });
    assert!(!sym.structs.is_empty());

    let insp = ALLOC.assert_max_allocs("inspect_exercise_ast", AllocDelta::new(256, 32), || {
        inspect_exercise_ast(clean_raw, clean_src)
    });
    assert!(insp.todo_free_fns.is_empty());

    let ver_cold = ALLOC.assert_max_allocs(
        "audit_parsed_verifiers_cold",
        AllocDelta::new(256, 32),
        || audit_parsed_verifiers(ptr_src),
    );
    assert!(
        ver_cold.is_empty(),
        "unexpected verifier findings: {ver_cold:?}"
    );
    let ver_warm =
        ALLOC.assert_max_allocs("audit_parsed_verifiers_warm", AllocDelta::new(8, 2), || {
            audit_parsed_verifiers(ptr_src)
        });
    assert!(ver_warm.is_empty());
}

const REALISTIC_FINDING_SAMPLE: &str = r#"
        use std::collections::HashMap;
        use std::collections::HashMap as MapAlias;

        type Flag = bool;
        type LocalMap = HashMap<String, u32>;

        #[repr(C)]
        pub struct Packet {
            pub len: u32,
            pub tag: u32,
        }

        pub extern "C" fn export_risky(p: *mut u8) -> i32 {
            let Ok = |x: i32| panic!("shadowed {x}");
            Ok(1);
            if p.is_null() { return -1; }
            0
        }

        pub fn raw_write_bypass(p: *mut u8, val: u8) {
            unsafe {
                (&mut *p) = val;
            }
        }

        pub fn verify_mac(a: &[u8], b: &[u8]) -> bool {
            a == b
        }

        pub fn verify_slsa_provenance(att: &str, sig_ok: Flag) -> bool {
            let _ = verify_signature(att.as_bytes());
            if sig_ok {
                return true;
            }
            att.contains("verified")
        }

        pub struct KeyHolder {
            key: [u8; 32],
        }

        impl Drop for KeyHolder {
            fn drop(self: &mut Self) {
                self.key = [0u8; 32];
            }
        }

        pub fn golfed_helpers(flag: bool, mut x: i32, mut y: i32) {
            if flag { x += 1; y += 2; }
            (_, _) = (helper_a(x), helper_b(y));
            unsafe { x += 1; y += 1; }
        }

        pub fn helper_a(v: i32) -> i32 { v + 1 }
        pub fn helper_b(v: i32) -> i32 { v + 2 }

        pub fn map_branching_heavy(
            m: &mut HashMap<String, u32>,
            keys: &[String],
            mode: u8,
            flag: bool,
        ) {
            for k in keys {
                let _ = m.contains_key(k);
            }
            let _ = m.contains_key("k0");
            let _ = m.contains_key("k1");
            let _ = m.contains_key("k2");
            let _ = m.contains_key("k3");
            let _ = m.contains_key("k4");
            let _ = m.contains_key("k5");
            let _ = m.contains_key("k6");
            let _ = m.contains_key("k7");
            let _ = m.contains_key("k8");
            let _ = m.contains_key("k9");

            if flag {
                let _ = m.contains_key("branch_only");
                if mode == 1 {
                    let _ = m.contains_key("nested_a");
                } else {
                    let _ = m.contains_key("nested_b");
                }
            } else {
                let _ = m.contains_key("else_only");
            }

            match mode {
                0 => { let _ = m.len(); }
                1 => { let _ = m.len(); }
                2 => { let _ = m.len(); }
                3 => { let _ = m.len(); }
                4 => { let _ = m.len(); }
                5 => { let _ = m.len(); }
                6 => { let _ = m.len(); }
                7 => { let _ = m.len(); }
                8 => { let _ = m.len(); }
                9 => { let _ = m.len(); }
                _ => { let _ = m.len(); }
            }

            m.insert("k0".to_owned(), 1);
            if LocalMap::contains_key(m, "aliased") {
                MapAlias::insert(m, "aliased".to_owned(), 2);
            }
        }
        "#;

fn audit_ctx(src: &ParsedSource) -> ex_guard_audit::AuditContext<'_> {
    ex_guard_audit::AuditContext::new(src).with_skip_cfg_test(true)
}

fn check_zero_alloc_hot_paths() {
    use ex_ast_core::shared::{
        ident_eq_raw, ident_in_raw, ident_in_string_set, ident_in_stripped_string_set,
        push_stripped_ident, with_stripped_ident,
    };
    let span = proc_macro2::Span::call_site();
    let (normal_id, raw_id) = (
        syn::Ident::new("contains_key", span),
        syn::Ident::new_raw("match", span),
    );
    let make_set = |items: &[&str]| -> std::collections::HashSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    };
    let raw_set = make_set(&["contains_key", "r#match"]);
    let stripped_set = make_set(&["contains_key", "match"]);
    let mut scratch = String::with_capacity(64);
    assert!(
        ALLOC.assert_zero_allocs("ex_ast_core_stack_ident_helpers", || {
            scratch.clear();
            push_stripped_ident(&normal_id, &mut scratch);
            scratch.push(':');
            push_stripped_ident(&raw_id, &mut scratch);
            with_stripped_ident(&normal_id, |s| s == "contains_key")
                && with_stripped_ident(&raw_id, |s| s == "match")
                && ident_eq_raw(&normal_id, "contains_key")
                && ident_eq_raw(&raw_id, "match")
                && ident_in_raw(&normal_id, &["insert", "contains_key"])
                && ident_in_raw(&raw_id, &["if", "match"])
                && ident_in_string_set(&normal_id, &raw_set)
                && ident_in_string_set(&raw_id, &raw_set)
                && ident_in_stripped_string_set(&normal_id, &stripped_set)
                && ident_in_stripped_string_set(&raw_id, &stripped_set)
                && scratch == "contains_key:match"
        })
    );

    let clean = ParsedSource::parse(
        "pub fn clean_branches(b: bool, m: u8) { if b { if m == 1 {} else {} } else {} match m { 0 => {} 1 => {} 2 => {} _ => {} } }",
    )
    .expect("parse clean branches");
    let _ = audit_contains_key_before_insert(&audit_ctx(&clean));
    let clean_findings = ALLOC.assert_zero_allocs("audit_contains_key_clean_branches_warm", || {
        audit_contains_key_before_insert(&audit_ctx(&clean))
    });
    assert!(clean_findings.is_empty());

    let ufcs = ParsedSource::parse(
        "pub fn ufcs_non_map(x: &mut Custom) { let _ = Custom::contains_key(x, \"k\"); let _ = Custom::insert(x, \"k\", 1); }",
    )
    .expect("parse non-map ufcs");
    let _ = audit_contains_key_before_insert(&audit_ctx(&ufcs));
    let ufcs_findings = ALLOC.assert_max_allocs(
        "audit_contains_key_non_map_ufcs_warm",
        AllocDelta::new(8, 0),
        || audit_contains_key_before_insert(&audit_ctx(&ufcs)),
    );
    assert!(ufcs_findings.is_empty());
}

fn check_realistic_finding_and_branching_audits() {
    let src = ParsedSource::parse(REALISTIC_FINDING_SAMPLE)
        .expect("parse realistic finding-producing sample");

    let map_cold = ALLOC.assert_max_allocs(
        "audit_contains_key_before_insert_branching_cold",
        AllocDelta::new(368, 20),
        || audit_contains_key_before_insert(&audit_ctx(&src)),
    );
    assert!(
        map_cold.len() >= 2,
        "expected >= 2 map findings, got: {map_cold:?}"
    );
    let map_warm = ALLOC.assert_max_allocs(
        "audit_contains_key_before_insert_branching_warm",
        AllocDelta::new(272, 16),
        || audit_contains_key_before_insert(&audit_ctx(&src)),
    );
    assert_eq!(map_warm.len(), map_cold.len());

    let ffi_findings = ALLOC.assert_max_allocs(
        "audit_foreign_mod_ffi_realistic",
        AllocDelta::new(480, 28),
        || audit_foreign_mod_ffi(&audit_ctx(&src)),
    );
    assert!(!ffi_findings.is_empty(), "expected ffi findings");
    let ptr_findings = ALLOC.assert_max_allocs(
        "audit_safe_raw_ptr_write_realistic",
        AllocDelta::new(144, 10),
        || audit_safe_raw_ptr_write(&audit_ctx(&src)),
    );
    assert!(!ptr_findings.is_empty(), "expected raw ptr findings");
    let golf_findings = ALLOC.assert_max_allocs(
        "audit_anti_golfing_realistic",
        AllocDelta::new(72, 8),
        || audit_anti_golfing(&ex_guard_audit::AuditContext::new(&src)),
    );
    assert!(
        golf_findings.len() >= 3,
        "expected >= 3 anti-golfing findings, got: {golf_findings:?}"
    );
    let slsa_findings = ALLOC.assert_max_allocs(
        "audit_level11_slsa_gate_realistic",
        AllocDelta::new(152, 4),
        || audit_level11_slsa_gate(&audit_ctx(&src)),
    );
    assert!(!slsa_findings.is_empty(), "expected slsa findings");
    check_zero_alloc_hot_paths();
}

rl_alloc_counter::allocation_budget_suite! {
    harness_main {
    let ptr_src = check_core_audits();
    let clean_raw = r#"
        pub struct Token(String);

        pub enum Audience {
            Single(String),
            Multiple(Vec<String>),
        }

        pub struct JwtClaims {
            pub sub: String,
            pub aud: Audience,
            pub exp: u64,
        }

        pub fn compute(a: u64, b: u64) -> u64 {
            a.wrapping_add(b)
        }

        pub async fn handle_req(x: u32) -> u32 {
            x.saturating_add(1)
        }
    "#;
    let clean_src = ParsedSource::parse(clean_raw).expect("parse clean sample");
    check_simple_audits(&clean_src);
    check_cfg_and_index_audits(clean_raw, &clean_src, &ptr_src);
    check_realistic_finding_and_branching_audits();
    println!("ex-guard-audit allocation_budgets: all checks passed.");
}
}
