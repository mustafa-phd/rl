use ex_guard_audit::{
    AuditContext, FilteredAstView, ParsedSource, VerifierAuditKind, audit_filtered_verifiers,
    audit_unbounded_capacity, audit_verifier_sealing,
    secret_taxonomy::is_sealed_security_trait_name,
};

#[test]
fn unbounded_capacity_flags_unguarded_reserve_reserve_exact_and_raw_usize() {
    let cases = [
        (
            "reserve with direct slice len",
            r#"
pub fn append_bytes(bytes: &[u8], out: &mut Vec<u8>) -> Option<()> {
    out.reserve(bytes.len());
    out.extend_from_slice(bytes);
    Some(())
}
"#,
        ),
        (
            "reserve with local as_bytes alias",
            r#"
pub fn decode_percent_append_vec(input: &str, out: &mut Vec<u8>) -> Option<()> {
    let bytes = input.as_bytes();
    out.reserve(bytes.len());
    out.extend_from_slice(bytes);
    Some(())
}
"#,
        ),
        (
            "reserve_exact with raw usize param",
            r#"
pub fn grow_exact(buf: &mut Vec<u8>, n: usize) {
    buf.reserve_exact(n);
}
"#,
        ),
        (
            "Vec::with_capacity with raw usize param",
            r#"
pub struct Acc { buf: Vec<u8> }
impl Acc {
    pub fn new(frame_len: usize) -> Self {
        if frame_len == 0 {
            panic!("zero");
        }
        Self { buf: Vec::with_capacity(frame_len) }
    }
}
"#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse case");
        let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "unbounded_with_capacity"),
            "case `{label}` must emit unbounded_with_capacity, got: {findings:?}"
        );
    }
}

#[test]
fn unbounded_capacity_accepts_upper_bound_if_assert_clamp_and_try_validators() {
    let cases = [
        (
            "if n > MAX return Err before with_capacity",
            r#"
const MAX_FRAME_LEN: usize = 65_536;
pub struct Acc { buf: Vec<u8> }
impl Acc {
    pub fn try_new(frame_len: usize) -> Result<Self, ()> {
        if frame_len == 0 || frame_len > MAX_FRAME_LEN {
            return Err(());
        }
        Ok(Self { buf: Vec::with_capacity(frame_len) })
    }
}
"#,
        ),
        (
            "assert!(n <= MAX) before reserve_exact",
            r#"
const MAX_N: usize = 4096;
pub fn grow_checked(buf: &mut Vec<u8>, n: usize) {
    assert!(n <= MAX_N);
    buf.reserve_exact(n);
}
"#,
        ),
        (
            "min(MAX) clamp on reserve and with_capacity",
            r#"
const MAX_CAP: usize = 1024;
pub fn grow_clamped(bytes: &[u8], n: usize, out: &mut Vec<u8>) -> Vec<u8> {
    out.reserve(bytes.len().min(MAX_CAP));
    out.reserve_exact(n.clamp(0, MAX_CAP));
    Vec::with_capacity(n.min(MAX_CAP))
}
"#,
        ),
        (
            "try-validated helper on numeric capacity and len receiver",
            r#"
const MAX_CAP: usize = 4096;
fn validate_len(n: usize, max: usize) -> Result<(), ()> {
    if n > max { return Err(()); }
    Ok(())
}
pub fn grow_validated(input: &str, n: usize, out: &mut Vec<u8>) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    validate_len(bytes.len(), MAX_CAP)?;
    validate_len(n, MAX_CAP)?;
    out.reserve(bytes.len());
    out.reserve_exact(n);
    Ok(Vec::with_capacity(n))
}
"#,
        ),
        (
            "if !(MIN..=MAX).contains(&n) before with_capacity",
            r#"
const MIN_NODES: usize = 3;
const MAX_NODES: usize = 64;
pub fn build_nodes(node_count: usize) -> Result<Vec<usize>, ()> {
    if !(MIN_NODES..=MAX_NODES).contains(&node_count) {
        return Err(());
    }
    Ok(Vec::with_capacity(node_count))
}
"#,
        ),
        (
            "if bytes.len() > MAX before out.reserve(bytes.len())",
            r#"
const MAX_INPUT: usize = 65_536;
pub fn decode_bounded(input: &str, out: &mut Vec<u8>) -> Option<()> {
    let bytes = input.as_bytes();
    if bytes.len() > MAX_INPUT {
        return None;
    }
    out.reserve(bytes.len());
    Some(())
}
"#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse valid case");
        let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
        let cap_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.kind == "unbounded_with_capacity")
            .collect();
        assert!(
            cap_findings.is_empty(),
            "case `{label}` should pass without unbounded_with_capacity, got: {cap_findings:?}"
        );
    }
}

#[test]
fn live_bypasses_in_encoding_and_async_locks_pass_unbounded_capacity_audit() {
    let encoding_src =
        include_str!("../../../../examples/level-06-web-security/src/protocol/encoding.rs");
    let parsed_encoding = ParsedSource::parse(encoding_src).expect("parse encoding.rs");
    let enc_findings = audit_unbounded_capacity(&AuditContext::new(&parsed_encoding));
    assert!(
        enc_findings.is_empty(),
        "encoding.rs should pass audit_unbounded_capacity cleanly, got: {enc_findings:?}"
    );

    let async_locks_src = include_str!("../../../ex-04-atomics/src/async_locks.rs");
    let parsed_locks = ParsedSource::parse(async_locks_src).expect("parse async_locks.rs");
    let lock_findings = audit_unbounded_capacity(&AuditContext::new(&parsed_locks));
    let cap_findings: Vec<_> = lock_findings
        .iter()
        .filter(|f| f.kind == "unbounded_with_capacity")
        .collect();
    assert!(
        cap_findings.is_empty(),
        "async_locks.rs CancelSafeFrameAccumulator::try_new should pass cleanly, got: {cap_findings:?}"
    );
}

#[test]
fn security_trait_taxonomy_and_role_based_sealing_audit() {
    let expected_roles = [
        "TokenVerifier",
        "JwtSigner",
        "SessionAuthenticator",
        "JwtTokenIssuer",
        "PolicyAuthorizer",
        "HsmKeyStore",
        "CsrfGuard",
    ];
    for role in expected_roles {
        assert!(
            is_sealed_security_trait_name(role),
            "{role} must classify as a sealed security trait"
        );
        let unsealed = format!("pub trait {role} {{ fn check(&self); }}");
        let findings = audit_verifier_sealing(&unsealed).expect("parse unsealed trait");
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait && f.item_name == role),
            "unsealed `pub trait {role}` must be flagged, got: {findings:?}"
        );
    }

    let extensible_traits = ["ContentHook", "KekProvider", "AuditSink", "DataLoaderCache"];
    for tr in extensible_traits {
        assert!(
            !is_sealed_security_trait_name(tr),
            "{tr} must NOT be classified as a sealed security trait"
        );
        let src = format!("pub trait {tr} {{ fn run(&self); }}");
        let findings = audit_verifier_sealing(&src).expect("parse extensible trait");
        assert!(
            findings.is_empty(),
            "extensible trait `{tr}` must not trigger false positive, got: {findings:?}"
        );
    }
}

#[test]
fn verifier_audit_accepts_private_sealed_star_supertraits_and_rejects_reexports() {
    let valid_cases = [
        (
            "qualified sealed::SealedKeyDomain",
            r#"
mod sealed {
    pub trait SealedKeyDomain {}
}
pub trait HsmKeyStore: sealed::SealedKeyDomain {
    fn key_id(&self) -> &str;
}
"#,
        ),
        (
            "qualified sealed::SealedSessionState in where clause",
            r#"
mod sealed {
    pub trait SealedSessionState {}
}
pub trait SessionAuthenticator
where
    Self: sealed::SealedSessionState,
{
    fn authenticate(&self) -> bool;
}
"#,
        ),
        (
            "bare imported SealedKeyDomain from private mod",
            r#"
mod sealed {
    pub trait SealedKeyDomain {}
}
use sealed::SealedKeyDomain;
pub trait TokenSigner: SealedKeyDomain {
    fn sign(&self) -> Vec<u8>;
}
"#,
        ),
    ];

    for (label, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid sealed trait");
        let findings = audit_filtered_verifiers(&FilteredAstView::from_normalized(&parsed));
        assert!(
            findings.is_empty(),
            "valid sealed case `{label}` must pass, got: {findings:?}"
        );
    }

    let leak_cases = [
        (
            "pub use sealed::SealedKeyDomain re-export",
            r#"
mod sealed {
    pub trait SealedKeyDomain {}
}
pub use sealed::SealedKeyDomain;
pub trait HsmKeyStore: sealed::SealedKeyDomain {}
"#,
        ),
        (
            "pub use sealed::* glob re-export",
            r#"
mod sealed {
    pub trait SealedSessionState {}
}
pub use sealed::*;
pub trait SessionAuthenticator: sealed::SealedSessionState {}
"#,
        ),
        (
            "pub mod sealed exposing SealedKeyDomain",
            r#"
pub mod sealed {
    pub trait SealedKeyDomain {}
}
pub trait PolicyAuthorizer: sealed::SealedKeyDomain {}
"#,
        ),
    ];

    for (label, src) in leak_cases {
        let parsed = ParsedSource::parse(src).expect("parse leaked sealed trait");
        let findings = audit_filtered_verifiers(&FilteredAstView::from_normalized(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
            "leaked sealed case `{label}` must be rejected, got: {findings:?}"
        );
    }
}

#[test]
fn non_verifier_security_trait_impl_structs_get_secret_derive_auditing() {
    let src = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait JwtSigner: sealed::Sealed {
    fn sign(&self) -> Vec<u8>;
}
#[derive(Debug, Clone)]
pub struct Hs256Signer {
    signing_key: [u8; 32],
}
impl sealed::Sealed for Hs256Signer {}
impl JwtSigner for Hs256Signer {
    fn sign(&self) -> Vec<u8> {
        Vec::new()
    }
}
"#;
    let findings = audit_verifier_sealing(src).expect("parse signer impl");
    assert!(
        findings.iter().any(|f| {
            f.kind == VerifierAuditKind::ForbiddenSecretDerive && f.item_name == "Hs256Signer"
        }),
        "struct implementing JwtSigner with #[derive(Debug, Clone)] must be audited, got: {findings:?}"
    );
}
