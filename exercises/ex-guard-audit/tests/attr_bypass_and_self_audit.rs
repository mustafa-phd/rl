#![cfg(test)]
#![cfg(feature = "cli")]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use ex_guard_audit::security_audit::{
    audit_anti_golfing, audit_api_guard_calls, audit_level_hygiene, audit_primitives_boilerplate,
    audit_security_drift,
};
use ex_guard_audit::self_audit::audit_no_raw_ident_attr_bypasses;
use ex_guard_audit::{AuditContext, CfgTestPolicy, ParsedSource};

fn parse_ctx(src: &str) -> ParsedSource {
    ParsedSource::parse(src).expect("synthetic Rust fixture must parse")
}

#[test]
fn api_guard_calls_excludes_raw_ident_and_cfg_attr_ignored_tests() {
    let src = r#"
#[test]
#[r#ignore]
fn ignored_raw_ident_test() {
    p.assert_non_exhaustive("lib.rs", "SkippedRaw");
}

#[test]
#[cfg_attr(all(), ignore)]
fn ignored_cfg_attr_test() {
    p.assert_non_exhaustive("lib.rs", "SkippedCfg");
}

#[test]
#[cfg_attr(all(), r#ignore = "temporarily disabled")]
fn ignored_cfg_attr_raw_nv_test() {
    p.assert_non_exhaustive("lib.rs", "SkippedCfgRawNv");
}

#[test]
#[cfg_attr(any(), ignore)]
fn active_false_cfg_attr_test() {
    p.assert_non_exhaustive("lib.rs", "ActiveFalseCfg");
}
"#;
    let parsed = parse_ctx(src);
    let findings = audit_api_guard_calls(&AuditContext::new(&parsed));
    let names: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(
        !names.contains(&"SkippedRaw"),
        "#[r#ignore] test must be excluded from active guard roots: {findings:?}"
    );
    assert!(
        !names.contains(&"SkippedCfg"),
        "#[cfg_attr(all(), ignore)] test must be excluded from active guard roots: {findings:?}"
    );
    assert!(
        !names.contains(&"SkippedCfgRawNv"),
        "#[cfg_attr(all(), r#ignore = ...)] test must be excluded: {findings:?}"
    );
    assert!(
        names.contains(&"ActiveFalseCfg"),
        "#[cfg_attr(any(), ignore)] must remain an active test root: {findings:?}"
    );
}

#[test]
fn primitives_boilerplate_detects_raw_ident_and_cfg_attr_global_allocator() {
    let src = r#"
#[r#global_allocator]
static RAW_ALLOC: std::alloc::System = std::alloc::System;

#[cfg_attr(all(), global_allocator)]
static CFG_ALLOC: std::alloc::System = std::alloc::System;

#[cfg_attr(all(), r#global_allocator)]
static CFG_RAW_ALLOC: std::alloc::System = std::alloc::System;

#[cfg_attr(any(), global_allocator)]
static FALSE_CFG_ALLOC: std::alloc::System = std::alloc::System;
"#;
    let parsed = parse_ctx(src);
    let findings = audit_primitives_boilerplate(&AuditContext::new(&parsed));
    let flagged: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "raw_global_allocator")
        .map(|f| f.item_name.as_str())
        .collect();
    assert!(
        flagged.contains(&"RAW_ALLOC"),
        "#[r#global_allocator] must be flagged: {findings:?}"
    );
    assert!(
        flagged.contains(&"CFG_ALLOC"),
        "#[cfg_attr(all(), global_allocator)] must be flagged: {findings:?}"
    );
    assert!(
        flagged.contains(&"CFG_RAW_ALLOC"),
        "#[cfg_attr(all(), r#global_allocator)] must be flagged: {findings:?}"
    );
    assert!(
        !flagged.contains(&"FALSE_CFG_ALLOC"),
        "#[cfg_attr(any(), global_allocator)] must not be flagged: {findings:?}"
    );
}

#[test]
fn security_drift_detects_raw_ident_and_cfg_attr_doc_checked_arith_ord() {
    for src in [
        "#[r#doc = \"if x.checked_add(1) <= Some(limit) {}\"]\npub fn sample() {}\n",
        "#[cfg_attr(all(), doc = \"if x.checked_mul(2) < Some(limit) {}\")]\npub fn sample() {}\n",
    ] {
        let parsed = parse_ctx(src);
        let findings =
            audit_security_drift(&AuditContext::with_cfg(&parsed, CfgTestPolicy::SkipTests));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "checked_arith_option_ord"),
            "expected checked_arith_option_ord finding for `{src}`, got: {findings:?}"
        );
    }
}

#[test]
fn level_hygiene_detects_raw_ident_and_cfg_attr_doc_jwt_strict() {
    for src in [
        "#[r#doc = \"Use JwtValidationPolicy::strict() here\"]\npub fn sample() {}\n",
        "#[cfg_attr(all(), doc = \"Use JwtValidationPolicy::strict() here\")]\npub fn sample() {}\n",
    ] {
        let parsed = parse_ctx(src);
        let findings =
            audit_level_hygiene(&AuditContext::with_cfg(&parsed, CfgTestPolicy::SkipTests));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "removed_jwt_policy_strict_doc"),
            "expected removed_jwt_policy_strict_doc finding for `{src}`, got: {findings:?}"
        );
    }
}

#[test]
fn anti_golfing_accepts_raw_ident_doc_without_false_positive() {
    let ok_src = "#[r#doc = \"inline raw doc\"] pub fn documented() {}\n";
    let parsed_ok = parse_ctx(ok_src);
    let ok_findings = audit_anti_golfing(&AuditContext::with_cfg(
        &parsed_ok,
        CfgTestPolicy::SkipTests,
    ));
    assert!(
        !ok_findings
            .iter()
            .any(|f| f.kind == "anti_golfing_inline_attr"),
        "#[r#doc = \"...\"] must not trigger anti_golfing_inline_attr: {ok_findings:?}"
    );

    let bad_src = "#[inline] pub fn compacted() {}\n";
    let parsed_bad = parse_ctx(bad_src);
    let bad_findings = audit_anti_golfing(&AuditContext::with_cfg(
        &parsed_bad,
        CfgTestPolicy::SkipTests,
    ));
    assert!(
        bad_findings
            .iter()
            .any(|f| f.kind == "anti_golfing_inline_attr"),
        "#[inline] on the same line must still trigger anti_golfing_inline_attr: {bad_findings:?}"
    );
}

#[test]
fn self_audit_rejects_synthetic_is_ident_for_ignore_global_allocator_and_doc() {
    for attr_name in ["ignore", "global_allocator", "doc"] {
        let src = format!(
            "fn check(attr: &syn::Attribute) -> bool {{ attr.path().is_ident(\"{attr_name}\") }}\n"
        );
        let parsed = parse_ctx(&src);
        let findings = audit_no_raw_ident_attr_bypasses(&[("synthetic.rs", &parsed)]);
        assert!(
            findings.iter().any(|f| f.kind == "raw_ident_attr_bypass"),
            "self_audit must reject direct `.is_ident(\"{attr_name}\")`: {findings:?}"
        );
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn self_audit_passes_cleanly_on_audit_workspace_crates() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exercises_dir = manifest_dir
        .parent()
        .expect("ex-guard-audit lives under exercises/");

    let mut parsed_files: Vec<(String, ParsedSource)> = Vec::new();
    for crate_name in ["ex-ast-core", "ex-guard-kit", "ex-guard-audit"] {
        let src_dir = exercises_dir.join(crate_name).join("src");
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        files.sort();
        for file in files {
            let rel = file
                .strip_prefix(exercises_dir)
                .expect("under exercises/")
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&file).expect("read audit source");
            let parsed =
                ParsedSource::parse(&text).unwrap_or_else(|e| panic!("failed to parse {rel}: {e}"));
            parsed_files.push((rel, parsed));
        }
    }

    let refs: Vec<(&str, &ParsedSource)> = parsed_files
        .iter()
        .map(|(rel, parsed)| (rel.as_str(), parsed))
        .collect();
    let findings = audit_no_raw_ident_attr_bypasses(&refs);
    assert!(
        findings.is_empty(),
        "audit_no_raw_ident_attr_bypasses must pass cleanly across audit crates: {findings:#?}"
    );
}
