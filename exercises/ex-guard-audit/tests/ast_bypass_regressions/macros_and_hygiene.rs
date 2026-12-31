use ex_guard_audit::{
    AuditContext, FilteredAstView, ParsedSource, VerifierAuditKind, audit_filtered_verifiers,
    audit_generic_zeroize_on_drop, audit_newtype_privacy, audit_prod_panics,
};

#[test]
fn verifier_audit_expands_macro_generated_traits_and_secret_structs() {
    let macro_unsealed = r#"
macro_rules! gen_verifier {
    ($name:ident) => {
        pub trait $name {
            fn verify(&self, msg: &[u8]) -> bool;
        }
    };
}
gen_verifier!(TokenVerifier);
"#;
    let parsed = ParsedSource::parse(macro_unsealed).expect("parse macro verifier");
    let view = FilteredAstView::from_normalized(&parsed);
    let findings = audit_filtered_verifiers(&view);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "macro-generated unsealed *Verifier trait must be flagged: {findings:?}"
    );

    let macro_secret = r#"
macro_rules! gen_secret {
    ($name:ident) => {
        #[derive(Debug)]
        pub struct $name([u8; 32]);
    };
}
gen_secret!(SecretKey);
"#;
    let parsed_sec = ParsedSource::parse(macro_secret).expect("parse macro secret");
    let view_sec = FilteredAstView::from_normalized(&parsed_sec);
    let sec_findings = audit_filtered_verifiers(&view_sec);
    assert!(
        sec_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "macro-generated secret struct deriving Debug must be flagged: {sec_findings:?}"
    );

    // Positive control: sealed macro-generated verifier must pass.
    let valid = r#"
mod sealed {
    pub trait Sealed {}
}
macro_rules! gen_sealed {
    ($name:ident) => {
        pub trait $name: sealed::Sealed {
            fn verify(&self, msg: &[u8]) -> bool;
        }
    };
}
gen_sealed!(TokenVerifier);
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid sealed verifier");
    let view_valid = FilteredAstView::from_normalized(&parsed_valid);
    let valid_findings = audit_filtered_verifiers(&view_valid);
    assert!(
        valid_findings.is_empty(),
        "macro-generated sealed verifier must pass: {valid_findings:?}"
    );
}

#[test]
fn prod_panics_expands_macro_generated_items_exprs_and_stmts() {
    let bypasses = [
        (
            "macro-generated expression unwrap",
            r#"
macro_rules! grab { ($x:expr) => { $x.unwrap() }; }
pub fn run(v: Option<u8>) -> u8 { grab!(v) }
"#,
            "prod_unwrap",
        ),
        (
            "macro-generated statement panic",
            r#"
macro_rules! fail_now { () => { panic!("boom"); }; }
pub fn run() { fail_now!(); }
"#,
            "prod_panic_macro",
        ),
        (
            "macro-generated item with expect",
            r#"
macro_rules! mk_fn {
    ($name:ident) => {
        pub fn $name(v: Option<u8>) -> u8 { v.expect("missing") }
    };
}
mk_fn!(parse_hdr);
"#,
            "prod_expect",
        ),
    ];

    for (label, src, expected_kind) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse macro panic");
        let findings = audit_prod_panics(&AuditContext::new(&parsed).with_skip_cfg_test(true));
        assert!(
            findings.iter().any(|f| f.kind == expected_kind),
            "{label} must report `{expected_kind}`: {findings:?}"
        );
    }

    // Positive control: panic-free macro must pass.
    let valid = r#"
macro_rules! ok_or_zero { ($x:expr) => { $x.unwrap_or(0) }; }
pub fn run(v: Option<u8>) -> u8 { ok_or_zero!(v) }
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse clean macro");
    let valid_findings =
        audit_prod_panics(&AuditContext::new(&parsed_valid).with_skip_cfg_test(true));
    assert!(
        valid_findings.is_empty(),
        "panic-free macro must pass: {valid_findings:?}"
    );
}

#[test]
fn generic_zeroize_on_drop_resolves_use_aliases() {
    let bypass = r#"
use zeroize::ZeroizeOnDrop as Zod;
pub struct SecretBox<T>(T);
impl<T> Zod for SecretBox<T> {}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse aliased ZeroizeOnDrop");
    let findings =
        audit_generic_zeroize_on_drop(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "unbounded_generic_zeroize_on_drop"),
        "aliased `ZeroizeOnDrop as Zod` impl without T bound must be flagged: {findings:?}"
    );

    let valid = r#"
use zeroize::ZeroizeOnDrop as Zod;
pub struct SecretBox<T: Zod>(T);
impl<T: Zod> Zod for SecretBox<T> {}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse bounded aliased ZeroizeOnDrop");
    let valid_findings =
        audit_generic_zeroize_on_drop(&AuditContext::new(&parsed_valid).with_skip_cfg_test(true));
    assert!(
        valid_findings.is_empty(),
        "bounded `impl<T: Zod> Zod` must pass: {valid_findings:?}"
    );
}

#[test]
fn newtype_privacy_flags_single_field_named_and_phantom_data_structs() {
    let bypass = r#"
use core::marker::PhantomData;
pub struct ApiKey {
    pub raw: String,
}
pub struct TaggedToken<T>(pub String, PhantomData<T>);
pub struct NamedWithPhantom<T> {
    pub inner: Vec<u8>,
    _marker: PhantomData<T>,
}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse newtype bypasses");
    let findings = audit_newtype_privacy(&AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert_eq!(
        findings.len(),
        3,
        "all 3 single-field named / PhantomData-marker structs must be flagged: {findings:?}"
    );
    assert!(findings.iter().all(|f| f.kind == "public_newtype_field"));

    let valid = r#"
use core::marker::PhantomData;
pub struct SafeNamed {
    raw: String,
}
pub struct SafeTagged<T>(String, PhantomData<T>);
pub struct MultiFieldData {
    pub host: String,
    pub port: u16,
}
pub struct MultiFieldTuple(pub String, pub u16);
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid structs");
    let valid_findings =
        audit_newtype_privacy(&AuditContext::new(&parsed_valid).with_skip_cfg_test(true));
    assert!(
        valid_findings.is_empty(),
        "private newtypes and multi-field non-ZST structs must pass: {valid_findings:?}"
    );
}

#[test]
fn cfg_test_spans_and_has_test_attr_cover_file_attrs_trait_items_and_stmt_items() {
    use ex_guard_audit::inspect_exercise_ast;

    let inspect = |src: &str| {
        let parsed = ParsedSource::parse_preserving_tests(src).expect("parse sample");
        inspect_exercise_ast(src, &parsed)
    };

    let inner_src = "#![cfg(test)]\npub fn only_in_test() { let _ = 1; }\n";
    let insp_inner = inspect(inner_src);
    assert!(insp_inner.has_test_attr);
    assert_eq!(insp_inner.cfg_test_spans, vec![(0, inner_src.len())]);
    assert_eq!(insp_inner.inline_cfg_test_lines, 2);

    let insp_spaced = inspect("#[ cfg(test) ]\nmod t {}\n");
    assert!(insp_spaced.has_test_attr);
    assert!(!insp_spaced.cfg_test_spans.is_empty());

    let insp_trait = inspect(
        r#"
pub trait Demo {
    #[cfg(test)]
    fn test_only_default(&self) {}
    fn prod_method(&self);
}
"#,
    );
    assert!(insp_trait.has_test_attr);
    assert!(!insp_trait.cfg_test_spans.is_empty());

    let insp_stmt = inspect(
        r#"
pub fn prod_fn() {
    #[cfg(test)]
    fn inner_test_helper() {}
    let _ = 1;
}
"#,
    );
    assert!(insp_stmt.has_test_attr);
    assert!(!insp_stmt.cfg_test_spans.is_empty());

    let insp_clean = inspect(
        r##"
// cfg(test) and #[test] in comments or strings are not test attributes.
pub fn prod_fn() -> &'static str { "#[cfg(test)] #[test]" }
"##,
    );
    assert!(!insp_clean.has_test_attr);
    assert!(insp_clean.cfg_test_spans.is_empty());
}
