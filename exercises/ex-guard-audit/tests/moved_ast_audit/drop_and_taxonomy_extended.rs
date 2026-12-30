//! Regression tests for fail-closed Drop auditor loop exits, while induction,
//! unverified helper/default resolution, wrapper leak suppression, and secret taxonomy hardening.

use ex_guard_audit::secret_taxonomy::{is_non_secret_type_name, is_secret_type_name};
use ex_guard_audit::{ParsedSource, VerifierAuditKind, audit_parsed_verifiers};

pub fn run() {
    drop_audit_rejects_loop_exit_and_induction_bypasses();
    drop_audit_rejects_unverified_helpers_and_leaks();
    drop_audit_accepts_valid_while_loops();
    taxonomy_error_enum_non_secret_controls();
}

fn assert_drop_rejected(cases: &[(&str, &str)]) {
    for (desc, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse drop bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_rejects_loop_exit_and_induction_bypasses() {
    assert_drop_rejected(&[
        (
            "for loop with unconditional break after 1 byte",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct BreakForKey { key: [u8; 32] }
            impl Drop for BreakForKey {
                fn drop(&mut self) {
                    for b in &mut self.key {
                        unsafe { write_volatile(b, 0); }
                        break;
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "for loop with conditional break",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct CondBreakForKey { key: [u8; 32], flag: bool }
            impl Drop for CondBreakForKey {
                fn drop(&mut self) {
                    for b in &mut self.key {
                        if self.flag { break; }
                        unsafe { write_volatile(b, 0); }
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "for loop with conditional continue",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct CondContinueForKey { key: [u8; 32], flag: bool }
            impl Drop for CondContinueForKey {
                fn drop(&mut self) {
                    for b in &mut self.key {
                        if self.flag { continue; }
                        unsafe { write_volatile(b, 0); }
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "while loop missing index advancement",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct StalledWhileKey { key: [u8; 32] }
            impl Drop for StalledWhileKey {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.key.len() {
                        unsafe { write_volatile(&mut self.key[i], 0); }
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "while loop with step 2 skipping elements",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct StepTwoWhileKey { key: [u8; 32] }
            impl Drop for StepTwoWhileKey {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.key.len() {
                        unsafe { write_volatile(&mut self.key[i], 0); }
                        i += 2;
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "while loop with early break",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct BreakWhileKey { key: [u8; 32] }
            impl Drop for BreakWhileKey {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.key.len() {
                        unsafe { write_volatile(&mut self.key[i], 0); }
                        i += 1;
                        break;
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
    ]);
}

fn drop_audit_rejects_unverified_helpers_and_leaks() {
    assert_drop_rejected(&[
        (
            "local no-op zeroize trait on [u8; 32]",
            r#"
            trait FakeZeroize { fn zeroize(&mut self); }
            impl FakeZeroize for [u8; 32] { fn zeroize(&mut self) {} }
            pub struct FakeZeroizeKey { key: [u8; 32] }
            impl Drop for FakeZeroizeKey {
                fn drop(&mut self) {
                    self.key.zeroize();
                }
            }
            "#,
        ),
        (
            "local non-zero default() function in write_volatile",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            fn default() -> [u8; 32] { [0xAA; 32] }
            pub struct FakeDefaultKey { key: [u8; 32] }
            impl Drop for FakeDefaultKey {
                fn drop(&mut self) {
                    unsafe { write_volatile(&mut self.key, default()); }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "custom impl Default in file invalidates Default::default() zero proof",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            struct CustomDefault([u8; 32]);
            impl Default for CustomDefault {
                fn default() -> Self { Self([0xFF; 32]) }
            }
            pub struct CustomDefaultKey { key: [u8; 32] }
            impl Drop for CustomDefaultKey {
                fn drop(&mut self) {
                    unsafe { write_volatile(&mut self.key, Default::default()); }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "Box::into_raw leaks Zeroizing wrapper",
            r#"
            pub struct BoxIntoRawSecret { buf: Vec<u8> }
            impl Drop for BoxIntoRawSecret {
                fn drop(&mut self) {
                    let b = Box::new(zeroize::Zeroizing::new(std::mem::take(&mut self.buf)));
                    let _ = Box::into_raw(b);
                }
            }
            "#,
        ),
        (
            "Arc::into_raw leaks Zeroizing wrapper",
            r#"
            use std::sync::Arc;
            pub struct ArcIntoRawSecret { buf: Vec<u8> }
            impl Drop for ArcIntoRawSecret {
                fn drop(&mut self) {
                    let a = Arc::new(zeroize::Zeroizing::new(std::mem::take(&mut self.buf)));
                    let _ = Arc::into_raw(a);
                }
            }
            "#,
        ),
        (
            "Rc::into_raw leaks Zeroizing wrapper",
            r#"
            use std::rc::Rc;
            pub struct RcIntoRawSecret { buf: Vec<u8> }
            impl Drop for RcIntoRawSecret {
                fn drop(&mut self) {
                    let r = Rc::new(zeroize::Zeroizing::new(std::mem::take(&mut self.buf)));
                    let _ = Rc::into_raw(r);
                }
            }
            "#,
        ),
        (
            "Weak::into_raw leaks Zeroizing wrapper",
            r#"
            use std::sync::{Arc, Weak};
            pub struct WeakIntoRawSecret { buf: Vec<u8> }
            impl Drop for WeakIntoRawSecret {
                fn drop(&mut self) {
                    let a = Arc::new(zeroize::Zeroizing::new(std::mem::take(&mut self.buf)));
                    let w = Arc::downgrade(&a);
                    let _ = Weak::into_raw(w);
                }
            }
            "#,
        ),
        (
            "MaybeUninit::new leaks Zeroizing wrapper",
            r#"
            use core::mem::MaybeUninit;
            pub struct MaybeUninitSecret { buf: Vec<u8> }
            impl Drop for MaybeUninitSecret {
                fn drop(&mut self) {
                    let z = zeroize::Zeroizing::new(std::mem::take(&mut self.buf));
                    let _ = MaybeUninit::new(z);
                }
            }
            "#,
        ),
    ]);
}

fn drop_audit_accepts_valid_while_loops() {
    let accepted_cases = [
        (
            "valid while loop with i += 1 and compiler_fence",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct ValidWhileKey { key: [u8; 32] }
            impl Drop for ValidWhileKey {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.key.len() {
                        unsafe { write_volatile(&mut self.key[i], 0); }
                        i += 1;
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "valid while loop with i = i + 1 and Default::default()",
            r#"
            use core::ptr::write_volatile;
            use core::sync::atomic::{Ordering, compiler_fence};
            pub struct ValidWhileDefaultKey { key: [u8; 32] }
            impl Drop for ValidWhileDefaultKey {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.key.len() {
                        unsafe { write_volatile(&mut self.key[i], Default::default()); }
                        i = i + 1;
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            "#,
        ),
    ];

    for (desc, src) in accepted_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid drop case");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "drop_audit must accept ({desc}), got: {findings:?}"
        );
    }
}

fn taxonomy_error_enum_non_secret_controls() {
    assert!(is_non_secret_type_name("ConfigLoadError"));
    assert!(!is_secret_type_name("DbTxError"));
    let src = r#"
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum ConfigLoadError {
            MissingKey { key: String },
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum DbTxError {
            DuplicateKey(String),
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum GrpcWebError {
            InvalidTrailerKey(String),
        }

        #[derive(Debug, Clone)]
        pub enum AuthError {
            RawSecret(String),
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse error enums");
    let findings = audit_parsed_verifiers(&parsed);
    for safe in ["ConfigLoadError", "DbTxError", "GrpcWebError"] {
        assert!(
            !findings.iter().any(|f| f.item_name == safe),
            "{safe} must not trigger secret findings on non-cryptographic key variants, got: {findings:?}"
        );
    }
    assert!(
        findings
            .iter()
            .any(|f| f.item_name == "AuthError"
                && f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "AuthError with explicit RawSecret variant must still be flagged, got: {findings:?}"
    );
}
