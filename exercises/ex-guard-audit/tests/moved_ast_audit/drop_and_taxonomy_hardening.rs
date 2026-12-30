//! Regression tests for Copy vs move-only Drop audit, drop-suppressing bypasses,
//! canonical path shadowing, and secret container taxonomy precedence.

use ex_guard_audit::secret_taxonomy::{is_non_secret_type_name, is_secret_type_name};
use ex_guard_audit::{ParsedSource, VerifierAuditKind, audit_parsed_verifiers};

pub fn run() {
    drop_audit_rejects_copy_mem_take_and_accepts_move_only_heap();
    drop_audit_rejects_drop_suppressing_wrappers();
    drop_audit_rejects_shadowed_zeroizing_and_take_paths();
    taxonomy_precedence_classifies_secret_containers_and_excludes_non_secrets();
}

fn drop_audit_rejects_copy_mem_take_and_accepts_move_only_heap() {
    let rejected_cases = [
        (
            "Zeroizing::new(std::mem::take) on Copy [u8; 32]",
            r#"
            pub struct InlineKey { key: [u8; 32] }
            impl Drop for InlineKey {
                fn drop(&mut self) {
                    let _ = zeroize::Zeroizing::new(std::mem::take(&mut self.key));
                }
            }
            "#,
        ),
        (
            "Zeroizing::new(mem::take) on Option<[u8; 32]>",
            r#"
            use std::mem;
            use zeroize::Zeroizing;
            pub struct OptInlineKey { key: Option<[u8; 32]> }
            impl Drop for OptInlineKey {
                fn drop(&mut self) {
                    let _ = Zeroizing::new(mem::take(&mut self.key));
                }
            }
            "#,
        ),
        (
            "Zeroizing::new(mem::take) on aliased Copy [u8; 32]",
            r#"
            type RawKey = [u8; 32];
            pub struct AliasedInlineKey { key: RawKey }
            impl Drop for AliasedInlineKey {
                fn drop(&mut self) {
                    let _ = Zeroizing::new(std::mem::take(&mut self.key));
                }
            }
            "#,
        ),
        (
            "SecretBuffer::new(mem::take) on mixed tuple (Vec<u8>, [u8; 32])",
            r#"
            pub struct MixedKey { key: (Vec<u8>, [u8; 32]) }
            impl Drop for MixedKey {
                fn drop(&mut self) {
                    let _ = SecretBuffer::new(std::mem::take(&mut self.key));
                }
            }
            "#,
        ),
    ];

    for (desc, src) in rejected_cases {
        let parsed = ParsedSource::parse(src).expect("parse rejected case");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }

    let accepted_cases = [
        (
            "Zeroizing::new(std::mem::take) on Vec<u8>",
            r#"
            pub struct HeapKey { buf: Vec<u8> }
            impl Drop for HeapKey {
                fn drop(&mut self) {
                    let _ = zeroize::Zeroizing::new(std::mem::take(&mut self.buf));
                }
            }
            "#,
        ),
        (
            "Zeroizing::new(core::mem::take) on String",
            r#"
            pub struct HeapPassword { password: String }
            impl Drop for HeapPassword {
                fn drop(&mut self) {
                    let z = Zeroizing::new(core::mem::take(&mut self.password));
                    drop(z);
                }
            }
            "#,
        ),
        (
            "Zeroizing::new(std::mem::take) on Option<Vec<u8>>",
            r#"
            pub struct OptHeapKey { secret_buf: Option<Vec<u8>> }
            impl Drop for OptHeapKey {
                fn drop(&mut self) {
                    let _ = Zeroizing::new(std::mem::take(&mut self.secret_buf));
                }
            }
            "#,
        ),
        (
            "SecretBuffer::new(std::mem::take) on Box<[u8]>",
            r#"
            pub struct BoxedKey { raw_key: Box<[u8]> }
            impl Drop for BoxedKey {
                fn drop(&mut self) {
                    let _ = secret_primitives::SecretBuffer::new(std::mem::take(&mut self.raw_key));
                }
            }
            "#,
        ),
    ];

    for (desc, src) in accepted_cases {
        let parsed = ParsedSource::parse(src).expect("parse accepted case");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "drop_audit must accept ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_rejects_drop_suppressing_wrappers() {
    let bypasses = [
        (
            "direct std::mem::forget(Zeroizing::new(mem::take))",
            r#"
            pub struct SecretLeakyBuf { buf: Vec<u8> }
            impl Drop for SecretLeakyBuf {
                fn drop(&mut self) {
                    std::mem::forget(Zeroizing::new(std::mem::take(&mut self.buf)));
                }
            }
            "#,
        ),
        (
            "local binding passed to std::mem::forget",
            r#"
            pub struct SecretLeakyLocal { buf: Vec<u8> }
            impl Drop for SecretLeakyLocal {
                fn drop(&mut self) {
                    let z = Zeroizing::new(std::mem::take(&mut self.buf));
                    std::mem::forget(z);
                }
            }
            "#,
        ),
        (
            "rebound local passed to aliased forget",
            r#"
            use std::mem::forget as drop_silently;
            pub struct SecretLeakyAlias { buf: String }
            impl Drop for SecretLeakyAlias {
                fn drop(&mut self) {
                    let z = Zeroizing::new(std::mem::take(&mut self.buf));
                    let y = z;
                    drop_silently(y);
                }
            }
            "#,
        ),
        (
            "conditional std::mem::forget on local Zeroizing wrapper",
            r#"
            pub struct CondSecretLeaky { buf: Vec<u8>, flag: bool }
            impl Drop for CondSecretLeaky {
                fn drop(&mut self) {
                    let z = Zeroizing::new(std::mem::take(&mut self.buf));
                    if self.flag {
                        std::mem::forget(z);
                    }
                }
            }
            "#,
        ),
        (
            "ManuallyDrop::new direct wrapper",
            r#"
            pub struct ManualDropSecret { buf: Vec<u8> }
            impl Drop for ManualDropSecret {
                fn drop(&mut self) {
                    let _ = std::mem::ManuallyDrop::new(Zeroizing::new(std::mem::take(&mut self.buf)));
                }
            }
            "#,
        ),
        (
            "ManuallyDrop::new via local binding",
            r#"
            use std::mem::ManuallyDrop;
            pub struct ManualDropSecretLocal { buf: Vec<u8> }
            impl Drop for ManualDropSecretLocal {
                fn drop(&mut self) {
                    let z = Zeroizing::new(std::mem::take(&mut self.buf));
                    let _ = ManuallyDrop::new(z);
                }
            }
            "#,
        ),
        (
            "Box::leak direct wrapper",
            r#"
            pub struct BoxLeakSecretDirect { buf: Vec<u8> }
            impl Drop for BoxLeakSecretDirect {
                fn drop(&mut self) {
                    let _ = Box::leak(Box::new(Zeroizing::new(std::mem::take(&mut self.buf))));
                }
            }
            "#,
        ),
        (
            "Box::leak via local Box binding",
            r#"
            pub struct BoxLeakSecretLocal { buf: Vec<u8> }
            impl Drop for BoxLeakSecretLocal {
                fn drop(&mut self) {
                    let b = Box::new(Zeroizing::new(std::mem::take(&mut self.buf)));
                    let _ = std::boxed::Box::leak(b);
                }
            }
            "#,
        ),
        (
            "tuple-wrapped mem::forget on local binding",
            r#"
            pub struct TupleLeakSecret { buf: Vec<u8> }
            impl Drop for TupleLeakSecret {
                fn drop(&mut self) {
                    let z = Zeroizing::new(std::mem::take(&mut self.buf));
                    let _ = (std::mem::forget(z), 0u8);
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse leak bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_rejects_shadowed_zeroizing_and_take_paths() {
    let bypasses = [
        (
            "local struct Zeroizing shadows zeroize::Zeroizing",
            r#"
            struct Zeroizing<T>(T);
            impl<T> Zeroizing<T> { fn new(v: T) -> Self { Self(v) } }
            pub struct ShadowedZeroizingSecret { buf: Vec<u8> }
            impl Drop for ShadowedZeroizingSecret {
                fn drop(&mut self) {
                    let _ = Zeroizing::new(std::mem::take(&mut self.buf));
                }
            }
            "#,
        ),
        (
            "local fn take shadows std::mem::take",
            r#"
            fn take<T>(_: &mut T) -> Vec<u8> { Vec::new() }
            pub struct ShadowedTakeFnSecret { buf: Vec<u8> }
            impl Drop for ShadowedTakeFnSecret {
                fn drop(&mut self) {
                    let _ = zeroize::Zeroizing::new(take(&mut self.buf));
                }
            }
            "#,
        ),
        (
            "local closure binding shadows take",
            r#"
            pub struct ShadowedTakeLocalSecret { buf: Vec<u8> }
            impl Drop for ShadowedTakeLocalSecret {
                fn drop(&mut self) {
                    let take = |_: &mut Vec<u8>| Vec::<u8>::new();
                    let _ = zeroize::Zeroizing::new(take(&mut self.buf));
                }
            }
            "#,
        ),
        (
            "misleading use alias for take",
            r#"
            use fake_crate::noop as take;
            pub struct AliasedFakeTakeSecret { buf: Vec<u8> }
            impl Drop for AliasedFakeTakeSecret {
                fn drop(&mut self) {
                    let _ = zeroize::Zeroizing::new(take(&mut self.buf));
                }
            }
            "#,
        ),
        (
            "non-canonical fake::Zeroizing::new path",
            r#"
            pub struct FakePathZeroizingSecret { buf: Vec<u8> }
            impl Drop for FakePathZeroizingSecret {
                fn drop(&mut self) {
                    let _ = fake::Zeroizing::new(std::mem::take(&mut self.buf));
                }
            }
            "#,
        ),
        (
            "local mod mem shadows std::mem",
            r#"
            mod mem { pub fn take<T>(_: &mut T) -> Vec<u8> { Vec::new() } }
            pub struct ShadowedMemModSecret { buf: Vec<u8> }
            impl Drop for ShadowedMemModSecret {
                fn drop(&mut self) {
                    let _ = zeroize::Zeroizing::new(mem::take(&mut self.buf));
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse shadow bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn taxonomy_precedence_classifies_secret_containers_and_excludes_non_secrets() {
    for secret_container in [
        "SecretConfig",
        "HmacGuard",
        "PasswordStore",
        "CredentialRecord",
        "SecretHeader",
        "PasswordRequest",
        "CredentialInfo",
        "VerifiedSecretKey",
        "ValidatedSecretConfig",
        "CacheSecretKey",
        "FuzzSecretKey",
        "ScratchSecretKey",
        "SecretKeyStatus",
    ] {
        assert!(
            is_secret_type_name(secret_container),
            "{secret_container} must be classified as a secret container"
        );
        assert!(
            !is_non_secret_type_name(secret_container),
            "{secret_container} must not be excluded as non-secret"
        );
    }

    for non_secret in [
        "SecretError",
        "PublicKeyConfig",
        "VerifyingKeyConfig",
        "VerifiedTokenInfo",
        "PasswordPolicy",
        "HmacFinding",
        "SecretKind",
        "SecretMetadata",
        "KeyConfig",
        "TokenRequest",
    ] {
        assert!(
            !is_secret_type_name(non_secret),
            "{non_secret} must remain excluded from secret classification"
        );
        assert!(
            is_non_secret_type_name(non_secret),
            "{non_secret} must be recognized as non-secret"
        );
    }

    let src = r#"
        #[derive(Debug, Clone)]
        pub struct SecretConfig([u8; 32]);

        #[derive(Debug)]
        pub struct HmacGuard {
            data: [u8; 32],
        }

        #[derive(Debug, Clone)]
        pub struct VerifiedSecretKey([u8; 32]);
        impl Drop for VerifiedSecretKey { fn drop(&mut self) {} }

        #[derive(Debug, Clone)]
        pub struct CacheSecretKey([u8; 32]);
        impl Drop for CacheSecretKey { fn drop(&mut self) {} }

        #[derive(Debug, Clone)]
        pub struct SecretKeyStatus([u8; 32]);
        impl Drop for SecretKeyStatus { fn drop(&mut self) {} }

        #[derive(Debug, Clone)]
        pub enum OuterStatus {
            Empty,
            SecretKey([u8; 32]),
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum CredentialStatus {
            Active,
            Revoked,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct SecretError {
            pub msg: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct PublicKeyConfig {
            pub bytes: [u8; 32],
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct VerifyingKeyConfig {
            pub bytes: [u8; 32],
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct VerifiedTokenInfo {
            pub subject: String,
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse taxonomy sample");
    let findings = audit_parsed_verifiers(&parsed);
    let has = |name: &str, kind: VerifierAuditKind| {
        findings
            .iter()
            .any(|f| f.item_name == name && f.kind == kind)
    };
    for name in [
        "SecretConfig",
        "HmacGuard",
        "VerifiedSecretKey",
        "CacheSecretKey",
        "SecretKeyStatus",
        "OuterStatus",
    ] {
        assert!(
            has(name, VerifierAuditKind::ForbiddenSecretDerive),
            "{name} must trigger ForbiddenSecretDerive, got: {findings:?}"
        );
        assert!(
            has(name, VerifierAuditKind::MissingSecretDropScrubbing),
            "{name} must trigger MissingSecretDropScrubbing, got: {findings:?}"
        );
    }
    for safe in [
        "CredentialStatus",
        "SecretError",
        "PublicKeyConfig",
        "VerifyingKeyConfig",
        "VerifiedTokenInfo",
    ] {
        assert!(
            !findings.iter().any(|f| f.item_name == safe),
            "{safe} must not be flagged, got: {findings:?}"
        );
    }
}
