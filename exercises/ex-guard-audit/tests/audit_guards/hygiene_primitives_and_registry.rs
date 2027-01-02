//! Integration tests migrated from `ex-guard-audit/src/` (`hygiene_and_primitives`,
//! `safety` trampolines, and `AUDIT_REGISTRY` ordering/lookup) plus regressions for
//! `primitives_boilerplate` `skip_cfg_test` and `impl`/`trait` item coverage.

use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    AuditContext, CfgTestPolicy, ParsedSource, SAFE_UNSAFE_FN_TRAMPOLINE_TAG,
    audit_generic_zeroize_on_drop, audit_primitives_boilerplate,
    audit_safe_unsafe_fn_trampolines_for_parsed, audit_safety_comments_cfg_agnostic,
    check_safe_unsafe_fn_trampolines,
};

#[test]
fn flags_unbounded_generic_zeroize_on_drop_and_accepts_bounded() {
    let bad = r#"
        struct Store<D, V>(D, V);
        impl<D: KeyDomain, V> zeroize::ZeroizeOnDrop for Store<D, V> {}
    "#;
    let parsed = ParsedSource::parse_or_panic(bad);
    let ctx = AuditContext::new(&parsed);
    let findings = audit_generic_zeroize_on_drop(&ctx);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "unbounded_generic_zeroize_on_drop");
    assert!(findings[0].detail.contains("must bound `V: ZeroizeOnDrop`"));

    let good = r#"
        struct Store<D, V>(D, V);
        impl<D: KeyDomain, V> ZeroizeOnDrop for Store<D, V> where V: ZeroizeOnDrop {}
    "#;
    let parsed_good = ParsedSource::parse_or_panic(good);
    let ctx_good = AuditContext::new(&parsed_good);
    assert!(audit_generic_zeroize_on_drop(&ctx_good).is_empty());
}

#[test]
fn flags_hand_rolled_hex_and_raw_global_allocator() {
    let src = r#"
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        fn hex_nibble(b: u8) -> Option<u8> {
            let _ = __ast_fragment_only;
            let _ = b;
            None
        }
        #[global_allocator]
        static ALLOC: CountingAlloc = CountingAlloc;
    "#;
    let parsed = ParsedSource::parse_or_panic(src);
    let ctx = AuditContext::new(&parsed);
    let findings = audit_primitives_boilerplate(&ctx);
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        vec![
            "hand_rolled_hex_table",
            "hand_rolled_hex_nibble",
            "raw_global_allocator",
        ]
    );
}

#[test]
fn primitives_boilerplate_honors_skip_cfg_test_and_checks_impl_and_trait_items() {
    let cfg_test_src = r#"
        #[cfg(test)]
        mod tests {
            const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
            fn hex_nibble(b: u8) -> Option<u8> {
                let _ = __ast_fragment_only;
                let _ = b;
                None
            }
            #[global_allocator]
            static ALLOC: CountingAlloc = CountingAlloc;
        }

        struct Helper;
        impl Helper {
            #[cfg(test)]
            const HEX_IMPL_TEST: &[u8; 16] = b"0123456789abcdef";

            #[cfg(test)]
            fn hex_nibble(b: u8) -> Option<u8> {
                let _ = __ast_fragment_only;
                let _ = b;
                None
            }
        }
    "#;
    let parsed_cfg =
        ParsedSource::parse_preserving_tests(cfg_test_src).expect("parse cfg(test) fixture");

    let prod_findings =
        audit_primitives_boilerplate(&AuditContext::new(&parsed_cfg).with_skip_cfg_test(true));
    assert!(
        prod_findings.is_empty(),
        "skip_cfg_test=true must emit zero findings for #[cfg(test)] items, got: {prod_findings:?}"
    );

    let all_findings =
        audit_primitives_boilerplate(&AuditContext::new(&parsed_cfg).with_skip_cfg_test(false));
    let all_kinds: Vec<&str> = all_findings.iter().map(|f| f.kind).collect();
    assert_eq!(
        all_kinds,
        vec![
            "hand_rolled_hex_table",
            "hand_rolled_hex_nibble",
            "raw_global_allocator",
            "hand_rolled_hex_table",
            "hand_rolled_hex_nibble",
        ]
    );

    let impl_and_trait_src = r#"
        struct H;
        impl H {
            const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
            fn hex_nibble(b: u8) -> Option<u8> {
                let _ = __ast_fragment_only;
                let _ = b;
                None
            }
        }
        trait HexCodec {
            const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
            fn hex_nibble(b: u8) -> Option<u8> {
                let _ = __ast_fragment_only;
                let _ = b;
                None
            }
        }
    "#;
    let parsed_impl =
        ParsedSource::parse_preserving_tests(impl_and_trait_src).expect("parse impl/trait fixture");
    let impl_findings =
        audit_primitives_boilerplate(&AuditContext::new(&parsed_impl).with_skip_cfg_test(true));
    let impl_pairs: Vec<(&str, &str)> = impl_findings
        .iter()
        .map(|f| (f.kind, f.item_name.as_str()))
        .collect();
    assert_eq!(
        impl_pairs,
        vec![
            ("hand_rolled_hex_table", "HEX_LOWER"),
            ("hand_rolled_hex_nibble", "hex_nibble"),
            ("hand_rolled_hex_table", "HEX_UPPER"),
            ("hand_rolled_hex_nibble", "hex_nibble"),
        ]
    );
}

#[test]
fn trampoline_lint_rejects_and_accepts_expected_cases() {
    let free = "pub fn invoke<T, A, R>(t: T, f: unsafe fn(T, A) -> R, a: A) -> R { let _ = __ast_fragment_only;\n // SAFETY: x\n unsafe { f(t, a) } }";
    let err = check_safe_unsafe_fn_trampolines(free).unwrap_err();
    assert!(err.contains(SAFE_UNSAFE_FN_TRAMPOLINE_TAG) && err.contains("invoke"));

    let nested = "pub struct D; impl D { pub fn run(&self, _c: Option<unsafe extern \"C\" fn(u32)>) { let _ = __ast_fragment_only; } }\npub trait R { fn go(&self, _f: &[unsafe fn()]) { let _ = __ast_fragment_only; } }";
    let parsed = ParsedSource::parse(nested).unwrap();
    let found = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::SkipTests);
    assert_eq!(found.len(), 2);
    assert!(found[0].detail.contains("run") && found[1].detail.contains("go"));

    let ok = "pub unsafe fn u(f: unsafe fn(u32) -> u32, x: u32) -> u32 { let _ = __ast_fragment_only;\n // SAFETY: c\n unsafe { f(x) } }\npub fn s(f: fn(u32) -> u32, x: u32) -> u32 { let _ = __ast_fragment_only; f(x) }";
    assert!(check_safe_unsafe_fn_trampolines(ok).is_ok());

    let cfg = "pub fn ok(x: u32) -> u32 { let _ = __ast_fragment_only; x }\n#[cfg(test)] mod t { fn bad(f: unsafe fn()) { let _ = __ast_fragment_only;\n // SAFETY: t\n unsafe { f() } } }";
    assert!(check_safe_unsafe_fn_trampolines(cfg).is_ok());

    let all = audit_safety_comments_cfg_agnostic(cfg).unwrap();
    assert!(all.len() == 1 && all[0].detail.contains(SAFE_UNSAFE_FN_TRAMPOLINE_TAG));
    assert!(all[0].detail.contains("bad"));
}

#[test]
fn audit_registry_is_strictly_sorted_and_searchable_via_cli() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let output = Command::new(bin)
        .arg("--dump-registry")
        .output()
        .expect("run ex-guard-audit --dump-registry");
    assert!(
        output.status.success(),
        "--dump-registry must succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("registry utf8");
    let parsed = parse_json(&stdout).expect("parse --dump-registry JSON");
    let audits = parsed
        .get("audits")
        .and_then(JsonValue::as_array)
        .expect("registry JSON must have top-level `audits` array");
    assert!(!audits.is_empty(), "AUDIT_REGISTRY must not be empty");

    let mut names = Vec::with_capacity(audits.len());
    let mut saw_primitives_boilerplate_sensitive = false;
    for entry in audits {
        let name = entry
            .get("name")
            .and_then(JsonValue::as_str)
            .expect("audit entry must have string `name`");
        if name == "primitives_boilerplate"
            && entry
                .get("skip_cfg_test_sensitive")
                .and_then(JsonValue::as_bool)
                == Some(true)
        {
            saw_primitives_boilerplate_sensitive = true;
        }
        names.push(name.to_owned());
    }
    assert!(
        saw_primitives_boilerplate_sensitive,
        "primitives_boilerplate must remain skip_cfg_test_sensitive=true"
    );

    for pair in names.windows(2) {
        assert!(
            pair[0] < pair[1],
            "AUDIT_REGISTRY must be strictly sorted by name: {:?} >= {:?}",
            pair[0],
            pair[1]
        );
    }

    for name in &names {
        assert!(
            names.binary_search(name).is_ok(),
            "registered audit `{name}` must be searchable via binary search"
        );
    }
    assert!(
        names
            .binary_search(&"__nonexistent_audit__".to_owned())
            .is_err(),
        "unknown audit must not be present in AUDIT_REGISTRY"
    );

    // Verify CLI lookup finds registered audits and ignores unknown ones (`find_audit == None`).
    let mut bad_child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --batch-stdin for unknown audit");
    bad_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(
            br#"{"requests":[{"id":"probe.rs","source":"fn broken( {","checks":["__nonexistent_audit__"]}]}"#,
        )
        .expect("write unknown audit manifest");
    let bad_out = bad_child.wait_with_output().expect("wait unknown audit");
    assert!(
        bad_out.status.success(),
        "batch-stdin must succeed on unknown audit probe, stderr: {}",
        String::from_utf8_lossy(&bad_out.stderr)
    );
    let bad_stdout = String::from_utf8(bad_out.stdout).expect("utf8");
    let bad_json = parse_json(&bad_stdout).expect("parse unknown audit response");
    let bad_findings = bad_json
        .get("results")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(|entry| entry.get("findings"))
        .and_then(JsonValue::as_array)
        .expect("response must contain results[0].findings array");
    assert!(
        bad_findings.is_empty(),
        "unknown audit `__nonexistent_audit__` must not resolve in find_audit, got: {bad_findings:?}"
    );

    let mut parse_err_child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --batch-stdin for registered audit");
    parse_err_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(
            br#"{"requests":[{"id":"probe.rs","source":"fn broken( {","checks":["primitives_boilerplate"]}]}"#,
        )
        .expect("write registered audit manifest");
    let parse_err_out = parse_err_child
        .wait_with_output()
        .expect("wait registered audit");
    assert!(parse_err_out.status.success());
    let parse_err_stdout = String::from_utf8(parse_err_out.stdout).expect("utf8");
    assert!(
        parse_err_stdout.contains(r#""kind":"parse_error""#)
            && parse_err_stdout.contains(r#""audit":"primitives_boilerplate""#),
        "registered audit must resolve in find_audit and emit parse_error, got: {parse_err_stdout}"
    );
}

#[test]
fn dump_registry_emits_declarative_policy_metadata_and_prewarm_contracts() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let output = Command::new(bin)
        .arg("--dump-registry")
        .output()
        .expect("run ex-guard-audit --dump-registry");
    assert!(
        output.status.success(),
        "--dump-registry must succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("registry utf8");
    let parsed = parse_json(&stdout).expect("parse --dump-registry JSON");
    let audits = parsed
        .get("audits")
        .and_then(JsonValue::as_array)
        .expect("registry JSON must have `audits` array");
    let contracts = parsed
        .get("prewarm_contracts")
        .and_then(JsonValue::as_array)
        .expect("registry JSON must have `prewarm_contracts` array");
    assert!(
        contracts.len() >= 14,
        "expected declarative prewarm_contracts from Rust registry, got {}",
        contracts.len()
    );

    let mut saw_poisoned = false;
    let mut saw_csp = false;
    let mut saw_bft = false;
    for entry in audits {
        let name = entry
            .get("name")
            .and_then(JsonValue::as_str)
            .expect("audit name");
        assert!(
            entry
                .get("default_skip_cfg_test")
                .and_then(JsonValue::as_bool)
                .is_some(),
            "audit `{name}` must emit `default_skip_cfg_test`"
        );
        assert!(
            entry
                .get("path_prefixes")
                .and_then(JsonValue::as_array)
                .is_some(),
            "audit `{name}` must emit `path_prefixes`"
        );
        assert!(
            entry
                .get("exclude_path_parts")
                .and_then(JsonValue::as_array)
                .is_some(),
            "audit `{name}` must emit `exclude_path_parts`"
        );
        assert!(
            entry
                .get("level_tags")
                .and_then(JsonValue::as_array)
                .is_some(),
            "audit `{name}` must emit `level_tags`"
        );
        assert!(
            entry
                .get("message_template")
                .and_then(JsonValue::as_str)
                .is_some(),
            "audit `{name}` must emit `message_template`"
        );
        if name == "poisoned_lock_guard" {
            saw_poisoned = entry.get("repo_guard_name").and_then(JsonValue::as_str)
                == Some("verify_poisoned_lock_guard")
                && entry
                    .get("default_skip_cfg_test")
                    .and_then(JsonValue::as_bool)
                    == Some(true);
        } else if name == "csp_policy" {
            saw_csp = entry.get("repo_guard_name").and_then(JsonValue::as_str)
                == Some("verify_csp_policy_guard");
        } else if name == "hardcoded_past_and_router" {
            saw_bft = entry.get("repo_guard_name").and_then(JsonValue::as_str)
                == Some("verify_bft_no_hardcoded_safety_preserved")
                && entry.get("facade_export").and_then(JsonValue::as_bool) == Some(true);
        }
    }
    assert!(
        saw_poisoned,
        "poisoned_lock_guard declarative repo_guard metadata missing"
    );
    assert!(
        saw_csp,
        "csp_policy declarative repo_guard metadata missing"
    );
    assert!(
        saw_bft,
        "hardcoded_past_and_router declarative BFT repo_guard metadata missing"
    );
}
