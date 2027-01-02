#![cfg(test)]
#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

static COUNT_LOCK: Mutex<()> = Mutex::new(());

use ex_ast_core::ast::LexicalScopeStack;
use ex_ast_core::index::ExpandedFileIndex;
use ex_guard_audit::{
    CrateTypestateContext, ParsedSource, audit_anti_golfing, audit_api_guard_calls,
    audit_app_state_and_order_by, audit_auth_extractor_encapsulation, audit_blocking_in_async,
    audit_canonical_ed25519_key, audit_constant_time_helpers, audit_contains_key_before_insert,
    audit_foreign_mod_ffi, audit_from_request_parts_raw_headers, audit_invariant_zeroize_guard,
    audit_jwt_claims, audit_level11_empty_signer, audit_level11_slsa_gate,
    audit_level11_traceparent, audit_level11_vault_xor, audit_mac_verifier_ct,
    audit_newtype_privacy, audit_parsed_verifiers, audit_primitive_policy_enums, audit_prod_panics,
    audit_provenance_structs, audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline,
    audit_session_auth_drift, audit_stack_buf_zeroize, audit_token_issuer_secret,
    audit_ttl_store_hygiene, audit_typestate, audit_typestate_builder_option,
};

#[test]
fn single_expansion_per_parsed_source_mode() {
    let _guard = COUNT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sample = r#"
        use std::panic::catch_unwind as cu;

        macro_rules! declare_helper {
            ($name:ident) => {
                pub fn $name(v: u32) -> u32 { v.wrapping_add(1) }
            };
        }

        pub mod inner {
            pub struct Token(String);
            pub fn compute(x: u64) -> u64 {
                fn nested(y: u64) -> u64 { y + 1 }
                nested(x)
            }
        }

        declare_helper!(inc_u32);
    "#;
    let parsed = ParsedSource::parse(sample).expect("parse sample");

    let before_false = ExpandedFileIndex::__expansion_count();
    let _ = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    let empty_ts = CrateTypestateContext::default();
    let _ = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed)
            .with_typestate_options(false, false)
            .with_typestate_ctx(&empty_ts),
    );
    let _ =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    let _ = audit_jwt_claims(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_auth_extractor_encapsulation(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_provenance_structs(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_typestate_builder_option(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_primitive_policy_enums(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_prod_panics(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    let _ = audit_stack_buf_zeroize(&ex_guard_audit::AuditContext::new(&parsed));
    let _ =
        audit_newtype_privacy(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    let _ = audit_canonical_ed25519_key(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_safe_unsafe_fn_trampoline(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_contains_key_before_insert(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_api_guard_calls(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_ttl_store_hygiene(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let after_all = ExpandedFileIndex::__expansion_count();

    // At most 2 expansions total across 22+ audits (one for skip_cfg_test=false, one for true).
    let delta = after_all - before_false;
    assert!(
        delta <= 2,
        "expected at most 2 ExpandedFileIndex builds (false + true), got {delta}"
    );

    // Calling the same passes a second time must perform zero additional expansions.
    let before_warm = ExpandedFileIndex::__expansion_count();
    let _ = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    let _ = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_safe_raw_ptr_write(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_invariant_zeroize_guard(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_level11_traceparent(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_level11_empty_signer(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_level11_vault_xor(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let _ = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let after_warm = ExpandedFileIndex::__expansion_count();
    assert_eq!(
        after_warm, before_warm,
        "warm re-runs must reuse cached ExpandedFileIndex with zero new expansions"
    );
}

fn run_batch_stdin(input_json: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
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
        .write_all(input_json.as_bytes())
        .expect("write batch stdin");
    let output = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        output.status.success(),
        "ex-guard-audit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8 stdout")
}

#[test]
fn parse_error_covers_every_registered_audit() {
    let all_finding_checks = [
        "safety",
        "verifier",
        "typestate",
        "token_issuer_secret",
        "invariant_zeroize_guard",
        "jwt",
        "ct_helpers",
        "mac_verifier_ct",
        "ffi_audit",
        "auth_extractor",
        "session_auth",
        "provenance",
        "from_request_parts",
        "blocking_in_async",
        "typestate_builder_option",
        "app_state_and_order_by",
        "primitive_policy_enums",
        "ttl_store_hygiene",
        "prod_panics",
        "stack_buf_zeroize",
        "newtype_privacy",
        "canonical_ed25519_key",
        "level11_traceparent",
        "level11_empty_signer",
        "level11_vault_xor",
        "level11_slsa_gate",
        "safe_raw_ptr_write",
        "discarded_audit_log",
        "safe_unsafe_fn_trampoline",
        "contains_key_before_insert",
        "api_guard_calls",
        "anti_golfing",
    ];
    let checks_json: Vec<String> = all_finding_checks
        .iter()
        .chain(&["exercise_inspect", "symbol_index"])
        .map(|c| format!("\"{c}\""))
        .collect();
    let req = format!(
        r#"{{"requests":[{{"id":"broken.rs","source":"pub fn broken( {{","checks":[{}]}}]}}"#,
        checks_json.join(",")
    );
    let out = run_batch_stdin(&req);
    let line = out.trim();
    assert!(
        line.contains(r#""id":"broken.rs""#),
        "missing id in batch output: {line}"
    );
    assert!(
        line.contains(r#""exercise_inspect":{"#),
        "missing exercise_inspect object on parse error: {line}"
    );
    assert!(
        line.contains(r#""symbol_index":{"#),
        "missing symbol_index object on parse error: {line}"
    );
    let parse_error_count = line.matches(r#""kind":"parse_error""#).count();
    assert_eq!(
        parse_error_count,
        all_finding_checks.len(),
        "expected one parse_error finding per registered audit ({}), got {parse_error_count} in: {line}",
        all_finding_checks.len()
    );
}

#[test]
fn unified_use_alias_resolution() {
    let _guard = COUNT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let src = r#"
        use std::panic::catch_unwind as cu;
        use std::fmt::format_args as fa;

        pub fn demo() {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse alias sample");
    let idx = parsed.expanded_index(false);
    let aliases = idx.root_aliases();
    assert_eq!(
        aliases.renames().get("cu").map(Vec::as_slice),
        Some(&["catch_unwind".to_owned()][..])
    );
    assert_eq!(
        aliases.renames().get("fa").map(Vec::as_slice),
        Some(&["format_args".to_owned()][..])
    );
    assert!(aliases.resolves_to("cu", "catch_unwind"));
    assert!(aliases.resolves_to("fa", "format_args"));

    // Unified use-tree shadow detection catches non-std catch_unwind shadows in ffi_audit.
    let shadowed_ffi = ParsedSource::parse(
        r#"
        use fake_crate::decoy as catch_unwind;

        pub extern "C" fn exported_shadowed(x: i32) -> i32 {
            catch_unwind(|| x + 1).unwrap_or(0)
        }
        "#,
    )
    .expect("parse shadowed ffi");
    let ffi_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&shadowed_ffi).with_skip_cfg_test(true),
    );
    assert!(
        !ffi_findings.is_empty(),
        "non-std `use ... as catch_unwind` shadow must be flagged by ffi_audit"
    );
}

#[test]
fn unified_lexical_scope_shadowing() {
    let _guard = COUNT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut stack: LexicalScopeStack<u32> = LexicalScopeStack::new();
    stack.in_scope(|outer| {
        outer.bind("x".to_owned(), 1);
        assert_eq!(outer.lookup_str_ref("x"), Some(&1));

        outer.in_scope(|inner| {
            inner.bind("x".to_owned(), 2);
            assert_eq!(inner.lookup_str_ref("x"), Some(&2));
        });

        assert_eq!(outer.lookup_str_ref("x"), Some(&1));
    });
    assert_eq!(stack.lookup_str_ref("x"), None);

    // Shadowing a blocking call name in an inner block must not leak to the outer block.
    let async_src = ParsedSource::parse(
        r#"
        pub async fn fetch() {
            {
                let sleep = |_: u64| {};
                sleep(1);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        "#,
    )
    .expect("parse async sample");
    let async_findings = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&async_src).with_skip_cfg_test(true),
    );
    assert!(
        !async_findings.is_empty(),
        "outer std::thread::sleep must still be caught after inner shadow scope exits"
    );

    // Shadowing a tainted pointer variable in an inner block must not clear outer taint.
    let ptr_src = ParsedSource::parse(
        r#"
        pub fn write_ptr(p: *mut u8) {
            {
                let p = 0u8;
                let _ = p;
            }
            unsafe { *p = 1; }
        }
        "#,
    )
    .expect("parse ptr sample");
    let ptr_findings = audit_safe_raw_ptr_write(
        &ex_guard_audit::AuditContext::new(&ptr_src).with_skip_cfg_test(true),
    );
    assert!(
        !ptr_findings.is_empty(),
        "outer raw pointer write must still be flagged after inner let shadow exits"
    );

    // Drop audit should still catch missing zeroize when a local shadows a field-like name.
    let drop_src = ParsedSource::parse(
        r#"
        pub struct SecretKey { secret: String }
        impl Drop for SecretKey {
            fn drop(&mut self) {
                let secret = String::new();
                let _ = secret;
            }
        }
        "#,
    )
    .expect("parse drop sample");
    let drop_findings = audit_parsed_verifiers(&drop_src);
    assert!(
        !drop_findings.is_empty(),
        "Drop impl that only touches a shadowed local must still be flagged"
    );
}

#[test]
fn extracts_public_inherent_methods_fallible_ctors_consts_and_types() {
    let src = r#"
        pub const DEFAULT_MAX_RULES: usize = 1024;
        const INTERNAL_LIMIT: usize = 16;

        pub struct Policy { max: usize }
        pub enum PolicyError { Full }

        impl Policy {
            pub const MIN_RULES: usize = 1;
            pub fn try_with_max(max: usize) -> Result<Self, PolicyError> {
                if max == 0 { return Err(PolicyError::Full); }
                Ok(Self { max })
            }
            pub fn try_register(&mut self, id: usize) -> Result<(), PolicyError> {
                let _ = (self.max, id);
                Ok(())
            }
            fn private_helper(&self) -> usize { self.max }
        }

        impl Default for Policy {
            fn default() -> Self { Self { max: DEFAULT_MAX_RULES } }
        }

        #[cfg(test)]
        mod tests {
            pub const TEST_ONLY: usize = 99;
            pub struct TestHelper;
            impl TestHelper {
                pub fn try_new() -> Option<Self> { Some(Self) }
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("valid Rust source");
    let idx = ex_guard_audit::extract_symbol_index(&parsed, 0);

    let methods: Vec<&str> = idx
        .public_inherent_methods()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(methods, vec!["try_with_max", "try_register"]);

    let ctors: Vec<&str> = idx
        .public_fallible_constructors()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(ctors, vec!["try_with_max"]);

    let consts: Vec<&str> = idx.public_consts().map(|c| c.name.as_str()).collect();
    assert_eq!(consts, vec!["DEFAULT_MAX_RULES", "MIN_RULES"]);

    assert_eq!(idx.public_types(), vec!["Policy", "PolicyError"]);
}
