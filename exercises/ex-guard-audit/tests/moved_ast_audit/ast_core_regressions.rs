//! Wave 33A regression tests for `ex-ast-core` (Workstreams 1, 2, and 3).

use std::collections::HashMap;

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_guard_audit::security::{SecretTypeClassifier, TypeCapabilityScanner, TypeResolutionCtx};
use ex_guard_audit::{VerifierAuditKind, audit_parsed_verifiers};
use syn::Item;

// ---------------------------------------------------------------------------
// Workstream 1: ModId-scoped local items, TypeResolutionCtx & Self, SecretTypeClassifier
// ---------------------------------------------------------------------------

#[test]
fn mod_id_scopes_same_named_structs_and_isolates_child_mod_aliases() {
    let src = r#"
use std::ptr::null_mut as MyAlias;

mod a {
    pub struct Boxed {
        pub ptr: *mut u8,
    }
    pub fn takes_a(_b: Boxed) {}
}

mod b {
    pub struct Boxed {
        pub val: u32,
    }
    pub fn takes_b(_b: Boxed) {}
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let resolver = parsed.local_type_resolver();
    let scanner = TypeCapabilityScanner::new(resolver);

    let ty_boxed: syn::Type = syn::parse_str("Boxed").expect("parse type");
    let mod_a = vec!["a".to_owned()];
    let mod_b = vec!["b".to_owned()];
    assert!(
        scanner.type_contains_raw_ptr_in_ctx(&ty_boxed, TypeResolutionCtx::new(&mod_a, None)),
        "Boxed in mod a holds *mut u8"
    );
    assert!(
        !scanner.type_contains_raw_ptr_in_ctx(&ty_boxed, TypeResolutionCtx::new(&mod_b, None)),
        "Boxed in mod b holds only u32 and must not collide with mod a"
    );

    // Top-level `use ... as MyAlias` must NOT leak into child `mod b`.
    let mut leaked = false;
    walk_expanded_items(
        &parsed,
        ItemWalkOptions::default().with_skip_cfg_test(false),
        &mut |item, ctx| {
            if let Item::Fn(f) = item
                && f.sig.ident == "takes_b"
                && ctx.aliases.contains_key("MyAlias")
            {
                leaked = true;
            }
        },
    );
    assert!(
        !leaked,
        "parent module use-alias must not leak into child mod b"
    );
}

#[test]
fn type_capability_scanner_resolves_self_with_cycle_guard() {
    let src = r#"
pub struct RawHolder {
    pub ptr: *mut u8,
}

pub struct CyclicSelf {
    pub next: *mut CyclicSelf,
}

pub struct SafeHolder {
    pub count: usize,
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let scanner = TypeCapabilityScanner::new(parsed.local_type_resolver());

    let self_ref: syn::Type = syn::parse_str("&mut Self").expect("parse &mut Self");
    let raw_holder: syn::Type = syn::parse_str("RawHolder").expect("parse RawHolder");
    let cyclic: syn::Type = syn::parse_str("CyclicSelf").expect("parse CyclicSelf");
    let safe_holder: syn::Type = syn::parse_str("SafeHolder").expect("parse SafeHolder");

    assert!(
        scanner.type_contains_raw_ptr_in_ctx(
            &self_ref,
            TypeResolutionCtx::new(&[], Some(&raw_holder))
        )
    );
    assert!(
        scanner.type_contains_raw_ptr_in_ctx(&self_ref, TypeResolutionCtx::new(&[], Some(&cyclic)))
    );
    assert!(
        !scanner.type_contains_raw_ptr_in_ctx(
            &self_ref,
            TypeResolutionCtx::new(&[], Some(&safe_holder))
        )
    );
}

#[test]
fn secret_type_classifier_resolves_cross_mod_fields_and_ptr_barefn_paren() {
    let src = r#"
mod inner {
    pub type SecretStrAlias = String;
    pub struct InnerWrap {
        pub payload: SecretStrAlias,
    }
}

pub fn f1(_w: inner::InnerWrap) {}
pub fn f2(_p: *const String) {}
pub fn f3(_cb: fn(String) -> usize) {}
pub fn f4<F: Fn(String) -> usize>(_cb: F) {}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let classifier = SecretTypeClassifier::new(parsed.local_type_resolver());

    let ty_wrap: syn::Type = syn::parse_str("inner::InnerWrap").expect("parse");
    let ty_ptr: syn::Type = syn::parse_str("*const String").expect("parse");
    let ty_bare_fn: syn::Type = syn::parse_str("fn(String) -> usize").expect("parse");
    let ty_fn_trait: syn::Type = syn::parse_str("dyn Fn(String) -> usize").expect("parse");

    let empty_aliases: HashMap<String, Vec<String>> = HashMap::new();
    assert!(
        classifier.type_contains_raw_secret(&ty_wrap, &empty_aliases, &[]),
        "cross-module struct field alias must resolve in its defining module"
    );
    assert!(
        classifier.type_contains_raw_secret(&ty_ptr, &empty_aliases, &[]),
        "*const String must be classified as raw secret"
    );
    assert!(
        classifier.type_contains_raw_secret(&ty_bare_fn, &empty_aliases, &[]),
        "fn(String) -> usize must be classified as raw secret"
    );
    assert!(
        classifier.type_contains_raw_secret(&ty_fn_trait, &empty_aliases, &[]),
        "dyn Fn(String) -> usize must be classified as raw secret"
    );
}

// ---------------------------------------------------------------------------
// Workstream 2: Secret field & zeroize precision
// ---------------------------------------------------------------------------

#[test]
fn secret_struct_named_fields_inherit_context_and_exclude_metadata() {
    let src = r#"
#[derive(Debug)]
pub struct SecretKey {
    key: [u8; 32],
    key_id: String,
    public_key: [u8; 32],
    issuer: String,
    alg: String,
    created_at: String,
}

impl Drop for SecretKey {
    fn drop(&mut self) {}
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_parsed_verifiers(&parsed);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "SecretKey with named raw `key` field and #[derive(Debug)] must trigger ForbiddenSecretDerive, got: {findings:?}"
    );
    let drop_finding = findings
        .iter()
        .find(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing)
        .expect("must trigger MissingSecretDropScrubbing");
    assert!(
        drop_finding.detail.contains("key"),
        "drop finding must mention `key`, got: {}",
        drop_finding.detail
    );
    for meta in ["key_id", "public_key", "issuer", "alg", "created_at"] {
        assert!(
            !drop_finding.detail.contains(meta),
            "non-secret metadata field `{meta}` must not be flagged as unscrubbed secret: {}",
            drop_finding.detail
        );
    }
}

#[test]
fn drop_audit_rejects_noop_zeroize_stub_and_unlooped_or_fixed_volatile_writes() {
    let cases = [
        (
            "empty inherent zeroize stub",
            r#"
pub struct SecretKey {
    key: [u8; 32],
}
impl SecretKey {
    fn zeroize(&mut self) {}
}
impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
"#,
        ),
        (
            "empty local free zeroize_slice stub",
            r#"
pub struct SecretKey([u8; 32]);
fn zeroize_slice(_buf: &mut [u8]) {}
impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}
"#,
        ),
        (
            "unlooped single-byte ptr write_volatile",
            r#"
use std::sync::atomic::{Ordering, compiler_fence};
pub struct SecretKey([u8; 32]);
impl Drop for SecretKey {
    fn drop(&mut self) {
        unsafe { self.0.as_mut_ptr().write_volatile(0); }
        compiler_fence(Ordering::SeqCst);
    }
}
"#,
        ),
        (
            "unlooped indexed element write_volatile",
            r#"
use std::sync::atomic::{Ordering, compiler_fence};
pub struct SecretKey([u8; 32]);
impl Drop for SecretKey {
    fn drop(&mut self) {
        unsafe { std::ptr::write_volatile(&mut self.0[0], 0); }
        compiler_fence(Ordering::SeqCst);
    }
}
"#,
        ),
        (
            "fixed-offset write_volatile inside loop",
            r#"
use std::sync::atomic::{Ordering, compiler_fence};
pub struct SecretKey([u8; 32]);
impl Drop for SecretKey {
    fn drop(&mut self) {
        for _i in 0..self.0.len() {
            unsafe { self.0.as_mut_ptr().write_volatile(0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}
"#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "case `{label}` must trigger MissingSecretDropScrubbing, got: {findings:?}"
        );
    }
}

#[test]
fn drop_audit_accepts_valid_loop_and_honest_local_zeroize() {
    let valid_cases = [
        r#"
use std::sync::atomic::{Ordering, compiler_fence};
pub struct SecretKey {
    key: [u8; 32],
    key_id: String,
}
impl Drop for SecretKey {
    fn drop(&mut self) {
        for i in 0..self.key.len() {
            unsafe { self.key.as_mut_ptr().add(i).write_volatile(0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}
"#,
        r#"
use std::sync::atomic::{Ordering, compiler_fence};
pub struct SecretKey {
    key: [u8; 32],
}
impl SecretKey {
    fn zeroize(&mut self) {
        for byte in &mut self.key {
            unsafe { std::ptr::write_volatile(byte, 0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}
impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
"#,
        r#"
#[derive(Zeroize)]
pub struct SecretKey {
    key: [u8; 32],
}
impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
"#,
    ];

    for (idx, src) in valid_cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "valid control case {idx} must pass with 0 findings, got: {findings:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Workstream 3: Expression descent in ExpandedFileIndex
// ---------------------------------------------------------------------------

#[test]
fn expanded_file_index_descends_into_const_static_and_nested_expr_blocks() {
    let src = r#"
const _: () = {
    pub fn in_const() {}
};

static S: () = {
    pub fn in_static() {}
};

struct Host;
impl Host {
    const C: () = {
        pub fn in_impl_const() {}
    };
}

pub fn outer(flag: bool) {
    fn direct_local() {}
    if flag {
        fn in_if() {}
    }
    let _ = {
        fn in_let_block() {}
    };
    let _c = || {
        fn in_closure() {}
    };
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let mut fn_names = Vec::new();
    walk_expanded_items(
        &parsed,
        ItemWalkOptions::default()
            .with_fn_blocks(true)
            .with_skip_cfg_test(false),
        &mut |item, _| {
            if let Item::Fn(f) = item {
                fn_names.push(f.sig.ident.to_string());
            }
        },
    );
    for expected in [
        "in_const",
        "in_static",
        "in_impl_const",
        "outer",
        "direct_local",
        "in_if",
        "in_let_block",
        "in_closure",
    ] {
        let count = fn_names.iter().filter(|n| n.as_str() == expected).count();
        assert_eq!(
            count, 1,
            "expected `{expected}` to be visited exactly once, got {count} in {fn_names:?}"
        );
    }
}

#[test]
fn word_boundary_secret_taxonomy_exempts_non_secret_domain_types_and_fields() {
    let non_secret_src = r#"
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token<'a> { pub raw: &'a str }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreToken<'a> { pub lexeme: &'a str }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlToken<'a> { pub text: &'a str }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierUseScan { pub source: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKeyRequest<'a> { pub path: &'a str }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedIdempotencyKey { pub joined: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey(pub String);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRecord { pub body: Vec<u8> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyConfig { pub prefix: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyStore { pub name: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyLease { pub scoped_key: ScopedIdempotencyKey }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims { pub sub: String, pub iss: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken { pub claims: TokenClaims }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnVerifier {
    pub expected_origin: String,
    pub expected_rp_id_hash: [u8; 32],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey([u8; 32]);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalEd25519Key { pub bytes: [u8; 32] }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUrlHost { Dns { buf: [u8; 64], len: u8 } }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUrlProvenance { pub host: KeyUrlHost }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedJwtHeader<'a> { pub header_b64: &'a str, pub jku: Option<KeyUrlProvenance> }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroTrustAccessToken<'a> {
    pub principal: &'a str,
    pub cert_sha256: [u8; 32],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKeyBinding<'a> {
    Suite { transcript_context: &'a [u8] },
}
"#;
    let parsed = ParsedSource::parse(non_secret_src).expect("parse");
    let findings = audit_parsed_verifiers(&parsed);
    assert!(
        findings.is_empty(),
        "non-secret domain types/fields must produce 0 findings, got: {findings:?}"
    );
}

#[test]
fn word_boundary_secret_taxonomy_still_flags_genuine_secret_types_and_fields() {
    let cases = [
        (
            "SigningKey",
            "#[derive(Debug)] pub struct SigningKey([u8; 32]);",
        ),
        (
            "PrivateKey",
            "#[derive(Debug)] pub struct PrivateKey { bytes: [u8; 32] }",
        ),
        (
            "BearerToken",
            "#[derive(Debug)] pub struct BearerToken(String);",
        ),
        (
            "PasswordHolder",
            "#[derive(Debug)] pub struct LoginReq { password: String }",
        ),
        ("HmacKey", "#[derive(Debug)] pub struct HmacKey([u8; 32]);"),
        (
            "SessionSecret",
            "#[derive(Debug)] pub struct SessionSecret { value: Vec<u8> }",
        ),
        (
            "OAuthState",
            "#[derive(Debug)] pub struct PendingOAuthState { session_id: String }",
        ),
        (
            "OtpVerifier",
            "#[derive(Debug)] pub struct OtpVerifier { expected_code: String }",
        ),
    ];
    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive),
            "genuine secret `{label}` must trigger ForbiddenSecretDerive, got: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "genuine secret `{label}` must trigger MissingSecretDropScrubbing, got: {findings:?}"
        );
    }
}
