//! اختبارات تراجع المعرّفات الخام (`r#...`) لمدقّق `ex-guard-audit`
//! (`symbol_index`، `cfg_test_spans`، و`level_hygiene`).

use ex_guard_audit::{
    AuditContext, ParsedSource, VerifierAuditKind, audit_blocking_in_async, audit_foreign_mod_ffi,
    audit_guard_hygiene_extra, audit_hardcoded_past_and_router, audit_level_hygiene,
    audit_missing_safety_docs_for_parsed, audit_parsed_verifiers, audit_primitive_policy_enums,
    audit_safety_comments_for_parsed, audit_ttl_and_cookie_extra, extract_symbol_index,
    inspect_exercise_ast,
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

#[test]
fn safety_catches_raw_ident_unsafe_attr_and_recognizes_raw_doc_attr() {
    let bad_attr_src = r#"#[r#unsafe(no_mangle)]
pub extern "C" fn exported_symbol() {}
"#;
    let parsed_bad = ParsedSource::parse(bad_attr_src).expect("parse raw unsafe attr");
    let comment_findings = audit_safety_comments_for_parsed(bad_attr_src, &parsed_bad);
    assert!(
        !comment_findings.is_empty(),
        "#[r#unsafe(no_mangle)] without // SAFETY: must be caught: {comment_findings:?}"
    );

    let hygiene_findings = audit_guard_hygiene_extra(&AuditContext::new(&parsed_bad));
    assert!(
        hygiene_findings
            .iter()
            .any(|f| f.kind == "production_unsafe"),
        "#[r#unsafe(no_mangle)] must be caught by audit_guard_hygiene_extra: {hygiene_findings:?}"
    );

    let raw_doc_src = r##"#[r#doc = "# Safety\nCaller must guarantee pointer validity."]
pub unsafe fn documented_raw(_p: *const u8) {}
"##;
    let parsed_doc = ParsedSource::parse(raw_doc_src).expect("parse raw doc attr");
    let doc_findings = audit_missing_safety_docs_for_parsed(&parsed_doc);
    assert!(
        doc_findings.is_empty(),
        "#[r#doc = \"# Safety...\"] must satisfy safety doc requirement: {doc_findings:?}"
    );
}

#[test]
fn async_blocking_normalizes_raw_ident_cfg_test_attrs() {
    let src = r#"#[r#cfg(r#test)]
async fn test_only_blocking() {
    let _ = std::fs::read("a.txt");
}

#[r#cfg(r#all(r#test))]
async fn all_test_only_blocking() {
    let _ = std::fs::read("b.txt");
}

pub async fn prod_ok() {}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse async_blocking sample");
    let findings = audit_blocking_in_async(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.is_empty(),
        "#[r#cfg(r#test)] and #[r#cfg(r#all(r#test))] must be skipped in prod async_blocking audit: {findings:?}"
    );
}

#[test]
fn extra_guards_rules_recognizes_raw_ident_non_exhaustive() {
    let src = r#"#[r#non_exhaustive]
pub enum TokenPolicy {
    Strict,
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse policy enum");
    let findings = audit_primitive_policy_enums(&AuditContext::new(&parsed));
    assert!(
        findings.is_empty(),
        "#[r#non_exhaustive] must satisfy policy enum check: {findings:?}"
    );
}

#[test]
fn ffi_audit_catches_raw_ident_no_mangle_and_recognizes_raw_doc() {
    let src = r##"#[r#no_mangle]
pub fn raw_no_mangle_panics() {
    panic!("boom");
}

#[r#unsafe(r#no_mangle)]
pub fn raw_unsafe_no_mangle_panics() {
    panic!("boom");
}

#[r#doc = "# Safety\nCaller upholds ABI."]
pub unsafe extern "C" fn safe_doc_extern() {}
"##;
    let parsed = ParsedSource::parse(src).expect("parse ffi raw ident sample");
    let findings = audit_foreign_mod_ffi(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "ffi_missing_catch_unwind" && f.item_name == "raw_no_mangle_panics"),
        "#[r#no_mangle] must trigger ffi_missing_catch_unwind: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.kind == "ffi_missing_catch_unwind" && f.item_name == "raw_unsafe_no_mangle_panics"
        }),
        "#[r#unsafe(r#no_mangle)] must trigger ffi_missing_catch_unwind: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| {
            f.kind == "ffi_unsafe_fn_missing_safety_doc" && f.item_name == "safe_doc_extern"
        }),
        "#[r#doc = \"# Safety...\"] must satisfy ffi_unsafe_fn_missing_safety_doc: {findings:?}"
    );
}

#[test]
fn verifier_audit_recognizes_raw_ident_derive_zeroize_on_drop_and_fn_zeroize() {
    let derive_src = r#"#[r#derive(r#ZeroizeOnDrop)]
pub struct DerivedSecret {
    secret_key: [u8; 32],
}
"#;
    let parsed_derive = ParsedSource::parse(derive_src).expect("parse raw derive ZeroizeOnDrop");
    let derive_findings = audit_parsed_verifiers(&parsed_derive);
    assert!(
        !derive_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
        "#[r#derive(r#ZeroizeOnDrop)] must satisfy secret drop scrubbing: {derive_findings:?}"
    );

    let custom_zeroize_src = r#"pub trait Zeroize {
    fn zeroize(&mut self);
}

pub struct InnerBuf([u8; 32]);

impl Zeroize for InnerBuf {
    fn r#zeroize(&mut self) {
        for b in &mut self.0 {
            unsafe { core::ptr::write_volatile(b, 0); }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

pub struct OuterSecret {
    secret_key: InnerBuf,
}

impl Drop for OuterSecret {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}
"#;
    let parsed_custom = ParsedSource::parse(custom_zeroize_src).expect("parse raw fn r#zeroize");
    let custom_findings = audit_parsed_verifiers(&parsed_custom);
    assert!(
        !custom_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
        "impl Zeroize with fn r#zeroize must be recognized by drop_audit: {custom_findings:?}"
    );
}

#[test]
fn past_and_hygiene_catches_raw_ident_router_service_builder_bft_and_binary_heap() {
    let past_src = r#"#[r#test]
fn dummy_test() {}

pub fn build_app() {
    let _app = r#Router::r#new()
        .r#route("/a", get_a)
        .r#route("/b", get_b)
        .r#layer(r#ConcurrencyLimitLayer::new(10));
    let _svc = r#ServiceBuilder::r#new()
        .r#layer(r#ConcurrencyLimitLayer::new(10))
        .r#service(svc);
    let r#safety_preserved = true;
    let _s = BftState { r#safety_preserved: true };
}
"#;
    let parsed_past =
        ParsedSource::parse_preserving_tests(past_src).expect("parse past_and_hygiene sample");
    let past_findings = audit_hardcoded_past_and_router(&AuditContext::new(&parsed_past));
    assert!(
        past_findings.iter().any(|f| f.kind == "has_test_attr"),
        "#[r#test] must set has_test_attr: {past_findings:?}"
    );
    assert!(
        past_findings
            .iter()
            .any(|f| f.kind == "per_route_concurrency_limit"),
        "r#Router::r#new()...r#layer(r#ConcurrencyLimitLayer) must be caught: {past_findings:?}"
    );
    assert!(
        past_findings
            .iter()
            .any(|f| f.kind == "server_wide_service_builder_concurrency_limit"),
        "r#ServiceBuilder::r#new()...r#layer(r#ConcurrencyLimitLayer).r#service must be caught: {past_findings:?}"
    );
    let bft_count = past_findings
        .iter()
        .filter(|f| f.kind == "bft_hardcoded_safety_preserved")
        .count();
    assert_eq!(
        bft_count, 2,
        "both let r#safety_preserved = true and struct field r#safety_preserved: true must be caught: {past_findings:?}"
    );

    let ttl_src = r#"pub struct Cache {
    expiry_heap: r#BinaryHeap<u64>,
}
"#;
    let parsed_ttl = ParsedSource::parse(ttl_src).expect("parse ttl raw ident sample");
    let ttl_findings = audit_ttl_and_cookie_extra(&AuditContext::new(&parsed_ttl));
    assert!(
        ttl_findings
            .iter()
            .any(|f| f.kind == "hand_rolled_expiry_heap"),
        "r#BinaryHeap in expiry_heap field must be caught: {ttl_findings:?}"
    );
}
