//! اختبارات النظافة البنيوية والأداء لحزمة `ex-guard-audit`.

use std::fs;
use std::path::{Path, PathBuf};

#[path = "../../../ex-ast-core/tests/common/hygiene_support.rs"]
mod hygiene_support;

use ex_guard_audit::self_audit::{
    ALLOWED_SECURITY_AUDIT_FILE_WALKS, audit_guard_audit_dedup, audit_no_duplicate_ast_walkers,
    audit_no_legacy_rule_or_raw_parse_body, audit_no_parallel_cfg_shadowing_evaluators,
    audit_no_raw_ident_attr_bypasses, collect_shared_pub_fns,
};
use ex_guard_audit::{
    AuditContext, AuditRule, FnAuditRule, ParsedSource, audit_ast_core_pure_kernel,
    audit_no_with_cfg_wrappers,
};
use hygiene_support::{
    assert_forbid_unsafe_code_preserved, assert_no_forbidden_patterns_in_dir,
    assert_no_forbidden_patterns_in_file, assert_src_file_line_budget, assert_visit_impl_budget,
    collect_rs_files,
};

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn ast_core_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ex-ast-core/src")
}

fn assert_self_audit_anti_regression(src_dir: &Path, ast_core_dir: &Path) {
    // 1. Live scan: zero public `*_with_cfg` wrappers across `ex-guard-audit/src` and `ex-ast-core/src`.
    let wrapper_rule = FnAuditRule(audit_no_with_cfg_wrappers);
    let mut all_src_files = Vec::new();
    collect_rs_files(src_dir, &mut all_src_files);
    collect_rs_files(ast_core_dir, &mut all_src_files);
    all_src_files.sort();
    for path in &all_src_files {
        let raw = fs::read_to_string(path).expect("read src file for self-audit");
        let parsed = ParsedSource::parse_preserving_tests(&raw)
            .unwrap_or_else(|e| panic!("parse {} failed: {e}", path.display()));
        let findings = wrapper_rule.run(&AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "forbidden `*_with_cfg` wrapper in {}: {findings:?}",
            path.display()
        );
    }

    // 2. Live scan: `ex-ast-core/src/lib.rs` exports only pure kernel modules (`ast`, `index`, `shared`).
    let kernel_rule = FnAuditRule(audit_ast_core_pure_kernel);
    let ast_lib_path = ast_core_dir.join("lib.rs");
    let ast_lib_raw = fs::read_to_string(&ast_lib_path).expect("read ex-ast-core/src/lib.rs");
    let ast_lib_parsed =
        ParsedSource::parse_preserving_tests(&ast_lib_raw).expect("parse ex-ast-core/src/lib.rs");
    let kernel_findings = kernel_rule.run(&AuditContext::new(&ast_lib_parsed));
    assert!(
        kernel_findings.is_empty(),
        "ex-ast-core/src/lib.rs must contain only pure kernel modules: {kernel_findings:?}"
    );

    // 3. Synthetic regression tests: ensure both guards fail on reintroduced violations.
    let bad_wrapper_src = r#"
        pub fn audit_foo_with_cfg(_parsed: &str, _skip_cfg_test: bool) -> Vec<()> {
            Vec::new()
        }
        pub fn audit_bar(_ctx: &str) -> Vec<()> {
            Vec::new()
        }
    "#;
    let bad_wrapper_parsed =
        ParsedSource::parse_preserving_tests(bad_wrapper_src).expect("parse synthetic wrapper");
    let bad_wrapper_findings = wrapper_rule.run(&AuditContext::new(&bad_wrapper_parsed));
    assert_eq!(
        bad_wrapper_findings.len(),
        1,
        "synthetic `audit_foo_with_cfg` must be caught: {bad_wrapper_findings:?}"
    );
    assert_eq!(bad_wrapper_findings[0].kind, "forbidden_with_cfg_wrapper");
    assert_eq!(bad_wrapper_findings[0].item_name, "audit_foo_with_cfg");

    let bad_kernel_src = r#"
        pub mod ast;
        pub mod index;
        pub mod shared;
        pub mod safety;
        pub mod verifier_audit;
    "#;
    let bad_kernel_parsed =
        ParsedSource::parse_preserving_tests(bad_kernel_src).expect("parse synthetic lib.rs");
    let bad_kernel_findings = kernel_rule.run(&AuditContext::new(&bad_kernel_parsed));
    assert_eq!(
        bad_kernel_findings.len(),
        2,
        "synthetic non-kernel modules in ex-ast-core must be caught: {bad_kernel_findings:?}"
    );
    assert!(
        bad_kernel_findings
            .iter()
            .all(|f| f.kind == "forbidden_ast_core_audit_module")
    );

    assert_self_audit_duplication_gates(src_dir, ast_core_dir);
}

fn assert_self_audit_duplication_gates(src_dir: &Path, ast_core_dir: &Path) {
    let mut ast_core_files = Vec::new();
    collect_rs_files(ast_core_dir, &mut ast_core_files);
    ast_core_files.sort();

    let mut owned_parsed: Vec<(String, ParsedSource)> = Vec::with_capacity(ast_core_files.len());
    for path in &ast_core_files {
        let rel = path
            .strip_prefix(ast_core_dir)
            .expect("strip ast_core_dir prefix")
            .to_string_lossy()
            .replace('\\', "/");
        let raw = fs::read_to_string(path).expect("read ast-core file for duplication gate");
        let parsed = ParsedSource::parse_preserving_tests(&raw)
            .unwrap_or_else(|e| panic!("parse {} failed: {e}", path.display()));
        owned_parsed.push((rel, parsed));
    }
    let refs: Vec<(&str, &ParsedSource)> = owned_parsed
        .iter()
        .map(|(rel, parsed)| (rel.as_str(), parsed))
        .collect();

    let walker_findings = audit_no_duplicate_ast_walkers(&refs);
    assert!(
        walker_findings.is_empty(),
        "ex-ast-core must have at most one canonical `walk_expr_default` dispatcher: {walker_findings:?}"
    );

    let cfg_findings = audit_no_parallel_cfg_shadowing_evaluators(&refs);
    assert!(
        cfg_findings.is_empty(),
        "ex-ast-core must have at most one canonical `#[cfg]` shadowing evaluator: {cfg_findings:?}"
    );

    // Synthetic regression test: duplicate `walk_expr_default` dispatchers must be rejected.
    let dup_walker_a = ParsedSource::parse_preserving_tests(
        r#"
        trait KernelA {
            fn walk_expr_default(&mut self, expr: &syn::Expr) {
                match expr {
                    syn::Expr::Block(_) => {}
                    _ => {}
                }
            }
        }
        "#,
    )
    .expect("parse synthetic walker A");
    let dup_walker_b = ParsedSource::parse_preserving_tests(
        r#"
        trait KernelB {
            fn walk_expr_default(&mut self, expr: &syn::Expr) {
                match expr {
                    syn::Expr::If(_) => {}
                    _ => {}
                }
            }
        }
        "#,
    )
    .expect("parse synthetic walker B");
    let synth_walker_findings = audit_no_duplicate_ast_walkers(&[
        ("ast/walker/a.rs", &dup_walker_a),
        ("ast/walker/b.rs", &dup_walker_b),
    ]);
    assert_eq!(
        synth_walker_findings.len(),
        1,
        "duplicate `walk_expr_default` must be caught: {synth_walker_findings:?}"
    );
    assert_eq!(synth_walker_findings[0].kind, "duplicate_walk_expr_default");

    // Synthetic regression test: parallel `#[cfg]` shadowing evaluators must be rejected.
    let dup_cfg_a = ParsedSource::parse_preserving_tests(
        r#"
        fn eval_a() {
            let _ = check_item_slice_shadowing(&[], &[]);
        }
        "#,
    )
    .expect("parse synthetic cfg A");
    let dup_cfg_b = ParsedSource::parse_preserving_tests(
        r#"
        fn eval_b() {
            let _ = collect_prod_impl_methods(&[], &[]);
        }
        "#,
    )
    .expect("parse synthetic cfg B");
    let synth_cfg_findings = audit_no_parallel_cfg_shadowing_evaluators(&[
        ("ast/cfg/normalizer.rs", &dup_cfg_a),
        ("ast/cfg/validator.rs", &dup_cfg_b),
    ]);
    assert_eq!(
        synth_cfg_findings.len(),
        1,
        "parallel `#[cfg]` shadowing evaluators must be caught: {synth_cfg_findings:?}"
    );
    assert_eq!(
        synth_cfg_findings[0].kind,
        "parallel_cfg_shadowing_evaluator"
    );

    assert_guard_audit_dedup_gates(src_dir, &owned_parsed);
}

fn assert_guard_audit_dedup_gates(src_dir: &Path, owned_parsed: &[(String, ParsedSource)]) {
    // Live scan: dynamic ex_ast_core::shared deduplication + FindingSink + zero to_token_stream().to_string()
    // + single-pass walk_file* guard across ex-guard-audit/src.
    let shared_refs: Vec<(&str, &ParsedSource)> = owned_parsed
        .iter()
        .filter(|(rel, _)| rel == "shared.rs" || rel.starts_with("shared/"))
        .map(|(rel, parsed)| (rel.as_str(), parsed))
        .collect();
    let shared_pub_fns = collect_shared_pub_fns(&shared_refs);
    assert!(
        shared_pub_fns.contains("path_last_ident")
            && shared_pub_fns.contains("type_mentions_ident")
            && shared_pub_fns.contains("unwrap_expr"),
        "expected ex_ast_core::shared pub fns to be dynamically indexed: {shared_pub_fns:?}"
    );

    let mut guard_files = Vec::new();
    collect_rs_files(src_dir, &mut guard_files);
    guard_files.sort();
    let mut guard_owned: Vec<(String, ParsedSource)> = Vec::with_capacity(guard_files.len());
    for path in &guard_files {
        let rel = path
            .strip_prefix(src_dir)
            .expect("strip src_dir prefix")
            .to_string_lossy()
            .replace('\\', "/");
        let raw = fs::read_to_string(path).expect("read guard-audit src file");
        let parsed = ParsedSource::parse_preserving_tests(&raw)
            .unwrap_or_else(|e| panic!("parse {} failed: {e}", path.display()));
        guard_owned.push((rel, parsed));
    }
    let guard_refs: Vec<(&str, &ParsedSource)> = guard_owned
        .iter()
        .map(|(rel, parsed)| (rel.as_str(), parsed))
        .collect();
    let dedup_findings = audit_guard_audit_dedup(&guard_refs, &shared_pub_fns);
    assert!(
        dedup_findings.is_empty(),
        "ex-guard-audit/src must have zero duplicate AST helpers, local finding builders, `.to_token_stream().to_string()`, or unapproved `walk_file*`: {dedup_findings:?}"
    );

    // Negative synthetic tests for all 4 self-audit deduplication invariants.
    let bad_dedup = ParsedSource::parse_preserving_tests(
        r#"
        fn path_last(p: &syn::Path) -> Option<&syn::Ident> { p.segments.last().map(|s| &s.ident) }
        fn push_custom(out: &mut Vec<SecurityAuditFinding>) {
            out.push(SecurityAuditFinding { audit: "x", kind: "y", line: 1, item_name: String::new(), detail: String::new() });
        }
        fn stringify_bad(ty: &syn::Type) -> String { ty.to_token_stream().to_string() }
        fn walk_bad(file: &syn::File) { let _ = walk_file_prunable(file, false, |_, _| WalkAction::Continue); }
        "#,
    )
    .expect("parse synthetic bad dedup");
    let synth_dedup = audit_guard_audit_dedup(
        &[("security_audit/guard_hygiene_extra.rs", &bad_dedup)],
        &shared_pub_fns,
    );
    let kinds: Vec<&str> = synth_dedup.iter().map(|f| f.kind).collect();
    assert!(
        kinds.contains(&"duplicate_shared_ast_helper"),
        "expected duplicate_shared_ast_helper: {synth_dedup:?}"
    );
    assert!(
        kinds.contains(&"duplicate_finding_builder"),
        "expected duplicate_finding_builder: {synth_dedup:?}"
    );
    assert!(
        kinds.contains(&"forbidden_to_token_stream_to_string"),
        "expected forbidden_to_token_stream_to_string: {synth_dedup:?}"
    );
    assert!(
        kinds.contains(&"unapproved_security_audit_file_walk"),
        "expected unapproved_security_audit_file_walk: {synth_dedup:?}"
    );

    // Live scan: zero raw `.is_ident(...)` or direct `.ident == "..."` bypasses on attr/cfg paths.
    let ast_core_refs: Vec<(&str, &ParsedSource)> = owned_parsed
        .iter()
        .map(|(rel, parsed)| (rel.as_str(), parsed))
        .collect();
    let ast_core_raw_ident = audit_no_raw_ident_attr_bypasses(&ast_core_refs);
    assert!(
        ast_core_raw_ident.is_empty(),
        "ex-ast-core/src must not bypass r# normalization on attr/cfg paths: {ast_core_raw_ident:?}"
    );
    let guard_raw_ident = audit_no_raw_ident_attr_bypasses(&guard_refs);
    assert!(
        guard_raw_ident.is_empty(),
        "ex-guard-audit/src must not bypass r# normalization on attr/cfg paths: {guard_raw_ident:?}"
    );

    // Negative synthetic test: injected `.is_ident("cfg")` and `seg.ident == "test"` must fail.
    let bad_raw_ident = ParsedSource::parse_preserving_tests(
        r#"
        fn check_bad(attr: &syn::Attribute, seg: &syn::PathSegment) -> bool {
            attr.path().is_ident("cfg") || seg.ident == "test"
        }
        "#,
    )
    .expect("parse synthetic raw-ident bypass");
    let synth_raw_ident =
        audit_no_raw_ident_attr_bypasses(&[("ast/cfg/synthetic_bad.rs", &bad_raw_ident)]);
    assert_eq!(
        synth_raw_ident.len(),
        2,
        "expected both `.is_ident(\"cfg\")` and `seg.ident == \"test\"` to be caught: {synth_raw_ident:?}"
    );
    assert!(
        synth_raw_ident
            .iter()
            .all(|f| f.kind == "raw_ident_attr_bypass")
    );
    assert_no_legacy_rule_or_raw_parse_body_gates(&guard_refs, &ast_core_refs);
}

fn assert_no_legacy_rule_or_raw_parse_body_gates(
    guard_refs: &[(&str, &ParsedSource)],
    ast_core_refs: &[(&str, &ParsedSource)],
) {
    // Live scan: ALLOWED_SECURITY_AUDIT_FILE_WALKS must remain empty and zero legacy AuditKind::Rule /
    // rule_audit*! macros / raw .parse_body_with( calls may exist outside ast/macros.rs.
    assert!(
        ALLOWED_SECURITY_AUDIT_FILE_WALKS.is_empty(),
        "ALLOWED_SECURITY_AUDIT_FILE_WALKS must stay empty after AstPassRule migration: {ALLOWED_SECURITY_AUDIT_FILE_WALKS:?}"
    );
    let legacy_findings = audit_no_legacy_rule_or_raw_parse_body(guard_refs, ast_core_refs);
    assert!(
        legacy_findings.is_empty(),
        "ex-guard-audit/src and ex-ast-core/src must have zero AuditKind::Rule, rule_audit*!, or raw .parse_body_with( calls: {legacy_findings:?}"
    );

    // Negative synthetic test: reintroduced AuditKind::Rule, rule_audit!, and raw .parse_body_with( must fail.
    let bad_legacy_guard = ParsedSource::parse_preserving_tests(
        r#"
        enum AuditKind { Rule(fn(&str)) }
        macro_rules! rule_audit { () => {} }
        fn bad(mac: &syn::Macro) {
            let _ = AuditKind::Rule;
            rule_audit!();
            let _ = mac.parse_body_with(syn::parse::Parser::parse2);
        }
        "#,
    )
    .expect("parse synthetic legacy guard");
    let bad_raw_parse_core = ParsedSource::parse_preserving_tests(
        r#"
        fn bad_core(mac: &syn::Macro) {
            let _ = mac.parse_body_with(syn::parse::Parser::parse2);
        }
        "#,
    )
    .expect("parse synthetic core parse_body_with");
    let synth_legacy = audit_no_legacy_rule_or_raw_parse_body(
        &[("bin/ex_guard_audit/registry.rs", &bad_legacy_guard)],
        &[("ast/other.rs", &bad_raw_parse_core)],
    );
    let legacy_kinds: Vec<&str> = synth_legacy.iter().map(|f| f.kind).collect();
    assert!(
        legacy_kinds.contains(&"forbidden_legacy_audit_kind_rule"),
        "expected forbidden_legacy_audit_kind_rule: {synth_legacy:?}"
    );
    assert!(
        legacy_kinds.contains(&"forbidden_legacy_rule_audit_macro"),
        "expected forbidden_legacy_rule_audit_macro: {synth_legacy:?}"
    );
    assert_eq!(
        legacy_kinds
            .iter()
            .filter(|&&k| k == "forbidden_raw_parse_body_with")
            .count(),
        2,
        "expected forbidden_raw_parse_body_with from both ex-guard-audit and ex-ast-core: {synth_legacy:?}"
    );
}

fn assert_ast_pass_rule_parity() {
    use ex_guard_audit::{
        APP_STATE_AND_ORDER_BY_RULE, AstPassRule, BLOCKING_IN_ASYNC_RULE,
        CONTAINS_KEY_BEFORE_INSERT_RULE, CfgTestPolicy, DISCARDED_AUDIT_LOG_RULE,
        ExternCCatchUnwindRule, FailClosedClockRule, LevelHygieneRule, MAC_VERIFIER_CT_RULE,
        MonotonicCounterRule, PROD_PANICS_RULE, PoisonedLockGuardRule, SecurityAuditFinding,
        TYPESTATE_RULE, audit_app_state_and_order_by, audit_blocking_in_async,
        audit_contains_key_before_insert, audit_discarded_audit_log,
        audit_extern_c_requires_catch_unwind, audit_fail_closed_clock, audit_level_hygiene,
        audit_mac_verifier_ct, audit_monotonic_counter_arithmetic, audit_poisoned_lock_guard,
        audit_prod_panics, audit_typestate_rule, run_ast_pass_rules,
    };

    let sample_src = r#"
        use std::collections::HashMap;
        use std::sync::Mutex;
        use std::time::{SystemTime, UNIX_EPOCH};

        pub fn prod_violations(m: &mut HashMap<u32, u32>, lock: &Mutex<u32>, seq: u64, col: &str) -> String {
            let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            if m.contains_key(&1) { m.insert(1, 2); }
            let _ = lock.lock().unwrap();
            let _ = seq.wrapping_add(1);
            append_audit_log("evt").unwrap_or_default();
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            sql.push_str(col);
            sql
        }

        pub unsafe extern "C" fn raw_ffi() {
            panic!("boom");
        }

        pub async fn async_block() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        pub fn verify_mac(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
            ct_eq(a, b).then(|| ct_eq(c, d)).unwrap_or(false)
        }

        #[cfg(test)]
        mod tests {
            use super::*;
            #[test]
            fn test_only_panics_and_clock() {
                let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                let mut m = HashMap::new();
                if m.contains_key(&1) { m.insert(1, 2); }
                panic!("test-only");
            }
        }
    "#;
    let parsed = ParsedSource::parse_preserving_tests(sample_src).expect("parse parity sample");

    let normalize = |mut list: Vec<SecurityAuditFinding>| {
        list.sort_by(|a, b| {
            (a.audit, a.kind, a.line, &a.item_name, &a.detail).cmp(&(
                b.audit,
                b.kind,
                b.line,
                &b.item_name,
                &b.detail,
            ))
        });
        list
    };

    const PARITY_RULES: &[&dyn AstPassRule] = &[
        &FailClosedClockRule,
        &LevelHygieneRule,
        &MonotonicCounterRule,
        &PoisonedLockGuardRule,
        &ExternCCatchUnwindRule,
        &CONTAINS_KEY_BEFORE_INSERT_RULE,
        &DISCARDED_AUDIT_LOG_RULE,
        &PROD_PANICS_RULE,
        &BLOCKING_IN_ASYNC_RULE,
        &APP_STATE_AND_ORDER_BY_RULE,
        &MAC_VERIFIER_CT_RULE,
        &TYPESTATE_RULE,
    ];

    let mut include_total = 0usize;
    let mut skip_total = 0usize;
    for policy in [CfgTestPolicy::IncludeTests, CfgTestPolicy::SkipTests] {
        let ctx = AuditContext::with_cfg(&parsed, policy);
        let batched = normalize(run_ast_pass_rules(&ctx, PARITY_RULES));

        let mut standalone = Vec::new();
        standalone.extend(audit_fail_closed_clock(&ctx));
        standalone.extend(audit_level_hygiene(&ctx));
        standalone.extend(audit_monotonic_counter_arithmetic(&ctx));
        standalone.extend(audit_poisoned_lock_guard(&ctx));
        standalone.extend(audit_extern_c_requires_catch_unwind(&ctx));
        standalone.extend(audit_contains_key_before_insert(&ctx));
        standalone.extend(audit_discarded_audit_log(&ctx));
        standalone.extend(audit_prod_panics(&ctx));
        standalone.extend(audit_blocking_in_async(&ctx));
        standalone.extend(audit_app_state_and_order_by(&ctx));
        standalone.extend(audit_mac_verifier_ct(&ctx));
        standalone.extend(audit_typestate_rule(&ctx));
        let standalone = normalize(standalone);

        assert_eq!(
            batched, standalone,
            "batched AstPassRule output must match standalone audit_* output for {policy:?}"
        );
        assert!(
            !batched.is_empty(),
            "parity sample must trigger findings under {policy:?}"
        );
        match policy {
            CfgTestPolicy::IncludeTests => include_total = batched.len(),
            CfgTestPolicy::SkipTests => skip_total = batched.len(),
        }
    }
    assert!(
        include_total > skip_total,
        "IncludeTests ({include_total}) must report strictly more findings than SkipTests ({skip_total}) due to #[cfg(test)] block"
    );
}

pub fn run() {
    let src_dir = crate_src_dir();
    let ast_core_dir = ast_core_src_dir();
    let shared_forbidden_clones = &[
        "parse_terminated.parse2",
        ".tokens.clone()",
        "seen_contains_key.clone()",
        "(*ty_item.ty).clone()",
    ];
    assert_src_file_line_budget(&src_dir, 600);
    assert_src_file_line_budget(&ast_core_dir, 600);
    assert_visit_impl_budget(&src_dir, 10);
    assert_no_forbidden_patterns_in_dir(&src_dir, shared_forbidden_clones);
    assert_no_forbidden_patterns_in_dir(&ast_core_dir, shared_forbidden_clones);
    assert_no_forbidden_patterns_in_dir(&src_dir, &["ts.clone()"]);
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("bin/ex_guard_audit.rs"),
        &["display_path.clone()", "id.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("exercise_inspect.rs"),
        &["mac.tokens.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("security_audit/api_guard_calls.rs"),
        &["name.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("security_audit/map_entry_lookup.rs"),
        &["base.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("self_audit.rs"),
        &[".clone()", "strip_raw_ident("],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("verifier_audit/drop_audit/helpers.rs"),
        &[".clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("security_audit/hygiene_and_primitives.rs"),
        &[".clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("typestate_audit/transport.rs"),
        &[".clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("typestate_audit/transport/body.rs"),
        &[".tokens.clone()", ".into_iter().collect::<Vec<"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("security_audit/level11_guards/slsa_gate.rs"),
        &[".clone()"],
    );
    let guard_kit_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ex-guard-kit/src");
    assert_no_forbidden_patterns_in_file(
        &guard_kit_src.join("contract/security_rules.rs"),
        &[".clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &guard_kit_src.join("contract/security_rules/legacy_guards.rs"),
        &[".clone()"],
    );
    let fuzz_tokens_signing = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/level-09-fuzz/src/tokens/signing_and_encoding.rs");
    assert_no_forbidden_patterns_in_file(
        &fuzz_tokens_signing,
        &[".clone()", "base64url_decode(", "base64url_encode("],
    );
    assert_forbid_unsafe_code_preserved(&[
        src_dir.join("lib.rs"),
        src_dir.join("bin/ex_guard_audit.rs"),
    ]);
    assert_self_audit_anti_regression(&src_dir, &ast_core_dir);
    assert_ast_pass_rule_parity();
}
