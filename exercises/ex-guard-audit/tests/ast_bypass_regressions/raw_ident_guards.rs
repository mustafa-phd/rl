//! اختبارات تراجع المعرّفات الخام (`r#...`) لمدقّق `ex-guard-audit`
//! (`symbol_index`، `cfg_test_spans`، و`level_hygiene`).

use ex_guard_audit::{
    AuditContext, ParsedSource, audit_level_hygiene, extract_symbol_index, inspect_exercise_ast,
};

#[test]
fn symbol_index_and_cfg_test_spans_normalize_raw_ident_attrs() {
    let src = r#"#![r#forbid(r#unsafe_code)]
#![r#no_std]

#[r#derive(r#Debug)]
#[r#non_exhaustive]
pub struct r#Token {
    pub r#value: u8,
}

#[r#cfg(r#test)]
mod r#tests {
    #[r#test]
    fn r#smoke() {}
}

#[r#cfg_attr(r#all(), r#test)]
fn unconditional_cfg_attr_test() {}

#[r#path = "hidden.rs"]
mod external_submod;
"#;

    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse raw-ident source");
    let sym = extract_symbol_index(&parsed, 0);

    assert!(
        sym.crate_attrs.no_std,
        "#![r#no_std] must set crate_attrs.no_std"
    );
    assert!(
        sym.crate_attrs.forbid_unsafe_code,
        "#![r#forbid(r#unsafe_code)] must set forbid_unsafe_code"
    );
    assert!(
        sym.crate_attrs.forbid.iter().any(|l| l == "unsafe_code"),
        "forbid list must contain stripped `unsafe_code`: {:?}",
        sym.crate_attrs.forbid
    );

    let token = sym
        .structs
        .iter()
        .find(|s| s.name == "Token")
        .expect("struct r#Token must be indexed as `Token`");
    assert!(token.is_non_exhaustive);
    assert!(
        token.derives.iter().any(|d| d == "Debug"),
        "expected stripped Debug derive: {:?}",
        token.derives
    );
    assert_eq!(token.fields[0].name.as_deref(), Some("value"));

    let smoke = sym
        .functions
        .iter()
        .find(|f| f.name == "smoke")
        .expect("fn r#smoke must be indexed as `smoke`");
    assert!(smoke.is_test, "#[r#test] must set FnSymbol::is_test");
    assert!(
        smoke.in_cfg_test,
        "#[r#cfg(r#test)] mod must propagate in_cfg_test"
    );

    let ext_mod = sym
        .mods
        .iter()
        .find(|m| m.name == "external_submod")
        .expect("external_submod must be indexed");
    assert_eq!(ext_mod.path_attr.as_deref(), Some("hidden.rs"));

    let inspect = inspect_exercise_ast(src, &parsed);
    assert!(
        inspect.has_test_attr,
        "#[r#cfg(r#test)] / #[r#test] must set has_test_attr"
    );
    assert!(
        !inspect.cfg_test_spans.is_empty(),
        "#[r#cfg(r#test)] and #[r#cfg_attr(r#all(), r#test)] must produce cfg_test_spans"
    );
    assert!(inspect.inline_cfg_test_lines >= 4);
}

#[test]
fn level_hygiene_catches_raw_ident_allow_unsafe_code_and_u8_8() {
    let src = r#"#![r#allow(r#unsafe_code)]

pub fn nonce_array(buf: [r#u8; 8]) -> [r#u8; 8] {
    buf
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse level hygiene sample");
    let findings = audit_level_hygiene(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "level12_slot_pool_regression" && f.detail == "module_allow_unsafe"),
        "#![r#allow(r#unsafe_code)] must be caught by audit_level_hygiene: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == "u8_array_len_8"),
        "[r#u8; 8] must be caught by audit_level_hygiene: {findings:?}"
    );
}
