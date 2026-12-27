//! اختبارات الانحدار للموجة 11: المحلّل المشترك للأنواع، تدقيق الأسرار الخام، وبوابات `unsafe fn`.

use std::collections::HashSet;

use ex_guard_kit::ast::ParsedSource;
use ex_guard_kit::shared::{LocalTypeResolver, strip_raw_ident_str};
use ex_guard_kit::{VerifierAuditKind, audit_safety_comments_for_parsed, audit_verifier_sealing};

#[test]
fn shared_resolver_handles_chained_aliases_and_cycles() {
    let src = r#"
        type Inner = u8;
        type Outer = Inner;
        type SelfLoop = SelfLoop;
        type MutualA = MutualB;
        type MutualB = MutualA;

        pub struct Node {
            next: Option<Box<Node>>,
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(parsed.file());

    let outer_ty: syn::Type = syn::parse_str("Outer").expect("ty");
    assert!(resolver.type_is_ident_resolved(&outer_ty, "u8", &mut HashSet::new()));

    let loop_ty: syn::Type = syn::parse_str("SelfLoop").expect("ty");
    assert!(!resolver.type_is_ident_resolved(&loop_ty, "u8", &mut HashSet::new()));

    let mutual_ty: syn::Type = syn::parse_str("MutualA").expect("ty");
    assert!(!resolver.type_is_ident_resolved(&mutual_ty, "u8", &mut HashSet::new()));

    let mut visiting = HashSet::new();
    let cyclic = resolver.all_fields_satisfy("Node", &mut visiting, &mut |ft, v| {
        if let syn::Type::Path(tp) = ft
            && let Some(last) = tp.path.segments.last()
            && last.ident == "Option"
        {
            return resolver
                .all_fields_satisfy("Node", v, &mut |_, _| true)
                .unwrap_or(false);
        }
        false
    });
    assert_eq!(cyclic, Some(false));
    assert_eq!(strip_raw_ident_str("r#raw_key"), "raw_key");
    assert_eq!(strip_raw_ident_str("raw_key"), "raw_key");
}

#[test]
fn verifier_audit_flags_raw_ident_tuple_vec_string_alias_and_empty_drop() {
    let src = r#"
        type RawBuf = Vec<u8>;
        type RawText = String;

        #[derive(Debug, Clone)]
        pub struct RawIdentSecret {
            r#raw_key: String,
        }

        #[derive(Debug)]
        pub struct TupleSecret {
            secret: (u32, String),
        }

        #[derive(Clone)]
        pub struct VecStringSecret {
            api_key: Vec<String>,
        }

        #[derive(Debug)]
        pub struct AliasedSecret {
            hmac_key: RawBuf,
            password: RawText,
        }

        pub struct EmptyDropSecret {
            raw_key: String,
        }
        impl Drop for EmptyDropSecret {
            fn drop(&mut self) {}
        }
    "#;
    let findings = audit_verifier_sealing(src).expect("parse");
    let has = |name: &str, kind: VerifierAuditKind| {
        findings
            .iter()
            .any(|f| f.item_name == name && f.kind == kind)
    };

    assert!(has(
        "RawIdentSecret",
        VerifierAuditKind::ForbiddenSecretDerive
    ));
    assert!(has(
        "RawIdentSecret",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
    assert!(has("TupleSecret", VerifierAuditKind::ForbiddenSecretDerive));
    assert!(has(
        "TupleSecret",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
    assert!(has(
        "VecStringSecret",
        VerifierAuditKind::ForbiddenSecretDerive
    ));
    assert!(has(
        "VecStringSecret",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
    assert!(has(
        "AliasedSecret",
        VerifierAuditKind::ForbiddenSecretDerive
    ));
    assert!(has(
        "AliasedSecret",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
    assert!(has(
        "EmptyDropSecret",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
}

#[test]
fn verifier_audit_accepts_wrapped_aliases_non_secret_tuples_and_real_drop() {
    let src = r#"
        type WrappedSecret = SecretString;

        pub struct SafeAliased {
            r#raw_key: WrappedSecret,
        }

        #[derive(Debug, Clone)]
        pub struct NonSecretTuple {
            secret: (u32, u64),
            api_key: Vec<u32>,
        }

        pub struct RealDropSecret {
            raw_key: String,
        }
        impl Drop for RealDropSecret {
            fn drop(&mut self) {
                self.raw_key.clear();
            }
        }
    "#;
    let findings = audit_verifier_sealing(src).expect("parse");
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn safety_trampoline_flags_aliased_impl_trait_and_dyn_trait_unsafe_fn() {
    let cases = [
        r#"
            type DangerCb = unsafe fn();
            pub fn run_alias(cb: DangerCb) { let _ = cb; }
        "#,
        r#"
            type Inner = unsafe fn(*const u8);
            type Outer = Option<Inner>;
            pub fn run_chained(cb: Outer) { let _ = cb; }
        "#,
        r#"
            pub fn run_impl_trait(f: impl Fn(unsafe fn())) { let _ = f; }
        "#,
        r#"
            pub fn run_dyn_trait(f: &dyn Fn(unsafe fn()) -> u8) { let _ = f; }
        "#,
        r#"
            type DangerCb = unsafe fn();
            pub fn run_dyn_aliased(f: Box<dyn FnMut(DangerCb)>) { let _ = f; }
        "#,
    ];
    for src in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_safety_comments_for_parsed(src, &parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.detail.contains("[safe-unsafe-fn-trampoline]")),
            "expected trampoline finding for:\n{src}\ngot: {findings:?}"
        );
    }
}

#[test]
fn safety_trampoline_allows_safe_fn_pointers_and_unsafe_fns() {
    let src = r#"
        type SafeCb = fn(u32) -> u32;
        type Cyclic = Cyclic;
        type DangerCb = unsafe fn();

        pub fn ok_safe_alias(cb: SafeCb) { let _ = cb; }
        pub fn ok_impl_safe(f: impl Fn(fn(u8) -> u8)) { let _ = f; }
        pub fn ok_dyn_safe(f: &dyn Fn(u32) -> bool) { let _ = f; }
        pub fn ok_cyclic(x: Cyclic) { let _ = x; }
        pub unsafe fn ok_unsafe_fn(cb: DangerCb) { let _ = cb; }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_safety_comments_for_parsed(src, &parsed);
    assert!(
        findings.is_empty(),
        "unexpected trampoline finding: {findings:?}"
    );
}
