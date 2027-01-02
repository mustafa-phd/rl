#![cfg(test)]
#![forbid(unsafe_code)]

use ex_guard_audit::{AuditContext, CfgTestPolicy, ParsedSource, audit_panic_lint_suppression};

fn audit(src: &str, policy: CfgTestPolicy) -> Vec<ex_guard_audit::SecurityAuditFinding> {
    let parsed = ParsedSource::parse(src).expect("valid Rust fixture");
    let ctx = AuditContext::with_cfg(&parsed, policy);
    audit_panic_lint_suppression(&ctx)
}

#[test]
fn rejects_blanket_allow_for_all_four_panic_and_indexing_lints() {
    let src = r#"
#![allow(clippy::indexing_slicing)]

#[allow(clippy::unwrap_used)]
pub fn a(v: Option<u8>) -> u8 {
    v.unwrap()
}

pub fn b(v: Option<u8>) -> u8 {
    #[allow(clippy::expect_used, clippy::panic)]
    {
        if v.is_none() {
            panic!("missing");
        }
        v.expect("present")
    }
}
"#;
    let findings = audit(src, CfgTestPolicy::SkipTests);
    assert_eq!(findings.len(), 4, "findings: {findings:?}");
    assert!(
        findings
            .iter()
            .all(|f| f.kind == "blanket_panic_lint_allow")
    );
    let items: Vec<&str> = findings.iter().map(|f| f.item_name.as_str()).collect();
    assert!(items.contains(&"clippy::indexing_slicing"));
    assert!(items.contains(&"clippy::unwrap_used"));
    assert!(items.contains(&"clippy::expect_used"));
    assert!(items.contains(&"clippy::panic"));
}

#[test]
fn rejects_reasonless_or_blank_reason_expect_in_production() {
    let src = r#"
#[expect(clippy::indexing_slicing)]
pub fn bad_no_reason(xs: &[u8; 4]) -> u8 {
    xs[0]
}

#[expect(clippy::unwrap_used, reason = "   ")]
pub fn bad_blank_reason(v: Option<u8>) -> u8 {
    v.unwrap()
}
"#;
    let findings = audit(src, CfgTestPolicy::SkipTests);
    assert_eq!(findings.len(), 2, "findings: {findings:?}");
    assert!(
        findings
            .iter()
            .all(|f| f.kind == "reasonless_panic_lint_expect")
    );
}

#[test]
fn accepts_expect_with_non_empty_reason_and_exempts_cfg_test() {
    let src = r#"
#[expect(clippy::indexing_slicing, reason = "index masked to 0..256 for [u32; 256] LUT")]
pub fn good_lut(lut: &[u32; 256], b: u8) -> u32 {
    lut[usize::from(b)]
}

#[cfg(test)]
mod tests {
    #[allow(clippy::unwrap_used)]
    #[test]
    fn test_only_allow_is_ignored() {
        assert_eq!(Some(1u8).unwrap(), 1);
    }
}
"#;
    let findings = audit(src, CfgTestPolicy::SkipTests);
    assert!(
        findings.is_empty(),
        "expected no findings, got: {findings:?}"
    );
}

#[test]
fn skips_entire_file_when_crate_root_is_cfg_test() {
    let src = r#"
#![cfg(test)]
#![allow(clippy::unwrap_used)]

pub fn helper() -> u8 {
    Some(7).unwrap()
}
"#;
    let findings = audit(src, CfgTestPolicy::SkipTests);
    assert!(
        findings.is_empty(),
        "expected no findings, got: {findings:?}"
    );
}
