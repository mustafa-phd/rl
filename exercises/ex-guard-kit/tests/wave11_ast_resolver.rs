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
                self.raw_key.zeroize();
            }
        }
    "#;
    let findings = audit_verifier_sealing(src).expect("parse");
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn verifier_audit_rejects_noop_clear_fill_and_panicking_drop_bypasses() {
    let src = r#"
        pub struct NoopDrop { secret: String }
        impl Drop for NoopDrop { fn drop(&mut self) { let _ = 1; } }

        pub struct ClearDrop { secret: String }
        impl Drop for ClearDrop { fn drop(&mut self) { self.secret.clear(); } }

        pub struct TruncateDrop { raw_key: Vec<u8> }
        impl Drop for TruncateDrop { fn drop(&mut self) { self.raw_key.truncate(0); } }

        pub struct BareFillDrop { hmac_key: [u8; 32] }
        impl Drop for BareFillDrop {
            fn drop(&mut self) {
                self.hmac_key.fill(0);
                std::hint::black_box(&self.hmac_key);
            }
        }

        pub struct PanickingGatedDrop { password: String }
        impl Drop for PanickingGatedDrop {
            fn drop(&mut self) {
                if !std::thread::panicking() {
                    self.password.zeroize();
                }
            }
        }

        pub struct PartialScrubDrop { api_key: String, api_secret: String }
        impl Drop for PartialScrubDrop {
            fn drop(&mut self) {
                self.api_key.zeroize();
            }
        }

        pub struct VolatileNoFenceDrop { raw_key: [u8; 32] }
        impl Drop for VolatileNoFenceDrop {
            fn drop(&mut self) {
                for b in self.raw_key.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
            }
        }
    "#;
    let findings = audit_verifier_sealing(src).expect("parse");
    for name in [
        "NoopDrop",
        "ClearDrop",
        "TruncateDrop",
        "BareFillDrop",
        "PanickingGatedDrop",
        "PartialScrubDrop",
        "VolatileNoFenceDrop",
    ] {
        assert!(
            findings.iter().any(|f| {
                f.item_name == name && f.kind == VerifierAuditKind::MissingSecretDropScrubbing
            }),
            "expected MissingSecretDropScrubbing for {name}, got: {findings:?}"
        );
    }
}

#[test]
fn verifier_audit_accepts_dse_resistant_drop_sinks_and_redacted_traits() {
    let src = r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        use std::fmt;

        pub struct ZeroizeDrop { raw_key: String, hmac_key: [u8; 32] }
        impl Drop for ZeroizeDrop {
            fn drop(&mut self) {
                self.raw_key.zeroize();
                zeroize_slice(&mut self.hmac_key);
            }
        }

        pub struct VolatileFenceDrop { secret_bytes: [u8; 32] }
        impl Drop for VolatileFenceDrop {
            fn drop(&mut self) {
                for b in self.secret_bytes.iter_mut() {
                    unsafe { core::ptr::write_volatile(b, 0); }
                }
                compiler_fence(Ordering::SeqCst);
            }
        }

        pub struct RedactedManualTraits { id: u64, secret: SecretString }
        impl fmt::Display for RedactedManualTraits {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "RedactedManualTraits(id={}, secret=[REDACTED])", self.id)
            }
        }
        impl Serialize for RedactedManualTraits {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str("[REDACTED]")
            }
        }
        impl std::hash::Hash for RedactedManualTraits {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.id.hash(state);
            }
        }
    "#;
    let findings = audit_verifier_sealing(src).expect("parse");
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn verifier_audit_rejects_serialize_hash_derives_and_secret_reading_manual_traits() {
    let src = r#"
        use serde::Serialize as Ser;
        use std::fmt::Display as Disp;
        use std::hash::Hash as Hsh;

        #[derive(Ser, Hsh, ZeroizeOnDrop)]
        pub struct DerivedLeakySecret { raw_key: String }

        #[derive(ZeroizeOnDrop)]
        pub struct BorrowedLeakySecret<'a> { raw_key: &'a str }

        #[cfg_attr(feature = "serde", derive(Serialize, Hash))]
        pub struct CfgAttrLeakySecret { api_key: String }
        impl ZeroizeOnDrop for CfgAttrLeakySecret {}

        #[derive(ZeroizeOnDrop)]
        pub struct ManualLeakySecret { password: String }
        impl Disp for ManualLeakySecret {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.password)
            }
        }
        impl Ser for ManualLeakySecret {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.password)
            }
        }
        impl Hsh for ManualLeakySecret {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.password.hash(state);
            }
        }
    "#;
    let findings = audit_verifier_sealing(src).expect("parse");
    let derive_finding = findings
        .iter()
        .find(|f| {
            f.item_name == "DerivedLeakySecret"
                && f.kind == VerifierAuditKind::ForbiddenSecretDerive
        })
        .expect("DerivedLeakySecret ForbiddenSecretDerive");
    assert!(
        derive_finding
            .forbidden_derives
            .contains(&"Serialize".to_owned())
    );
    assert!(
        derive_finding
            .forbidden_derives
            .contains(&"Hash".to_owned())
    );

    assert!(findings.iter().any(|f| {
        f.item_name == "CfgAttrLeakySecret"
            && f.kind == VerifierAuditKind::ForbiddenSecretDerive
            && f.forbidden_derives.contains(&"Serialize".to_owned())
            && f.forbidden_derives.contains(&"Hash".to_owned())
    }));

    for tr in ["Display", "Serialize", "Hash"] {
        assert!(
            findings.iter().any(|f| {
                f.item_name == "ManualLeakySecret"
                    && f.kind == VerifierAuditKind::ForbiddenSecretTraitImpl
                    && f.forbidden_derives == vec![tr.to_owned()]
            }),
            "expected manual {tr} finding for ManualLeakySecret, got: {findings:?}"
        );
    }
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
