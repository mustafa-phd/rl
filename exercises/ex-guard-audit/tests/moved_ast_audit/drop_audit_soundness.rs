//! اختبارات الانحدار لسلامة تدقيق `Drop::drop` (عودة مبكرة، مفاتيح تعداد لكل متغير، وإبطال `ZeroInit` مع زيادة أحادية الخطوة).

use ex_guard_audit::{VerifierAuditKind, audit_verifier_sealing};

fn assert_flagged(label: &str, src: &str, item: &str, detail_substr: Option<&str>) {
    let findings = audit_verifier_sealing(src).expect("parse negative drop case");
    let hit = findings.iter().find(|f| {
        f.item_name == item
            && f.kind == VerifierAuditKind::MissingSecretDropScrubbing
            && detail_substr.is_none_or(|sub| f.detail.contains(sub))
    });
    assert!(
        hit.is_some(),
        "{label}: expected MissingSecretDropScrubbing for `{item}` (substr={detail_substr:?}), got {findings:?}"
    );
}

fn assert_clean(label: &str, src: &str) {
    let findings = audit_verifier_sealing(src).expect("parse positive drop case");
    assert!(
        findings.is_empty(),
        "{label}: expected 0 findings, got {findings:?}"
    );
}

fn test_early_return_lattice() {
    assert_flagged(
        "if without else early return before zeroize",
        r#"
            pub struct EarlyRetIf { raw_key: [u8; 32], skip: bool }
            impl Drop for EarlyRetIf {
                fn drop(&mut self) {
                    if self.skip { return; }
                    self.raw_key.zeroize();
                }
            }
        "#,
        "EarlyRetIf",
        Some("raw_key"),
    );
    assert_flagged(
        "if-else early return without scrubbing",
        r#"
            pub struct EarlyRetIfElse { raw_key: [u8; 32], skip: bool }
            impl Drop for EarlyRetIfElse {
                fn drop(&mut self) {
                    if self.skip {
                        return;
                    } else {
                        self.raw_key.zeroize();
                    }
                }
            }
        "#,
        "EarlyRetIfElse",
        Some("raw_key"),
    );
    assert_flagged(
        "match arm early return without scrubbing",
        r#"
            pub struct EarlyRetMatch { raw_key: [u8; 32], mode: u8 }
            impl Drop for EarlyRetMatch {
                fn drop(&mut self) {
                    match self.mode {
                        0 => return,
                        _ => self.raw_key.zeroize(),
                    }
                }
            }
        "#,
        "EarlyRetMatch",
        Some("raw_key"),
    );
    assert_flagged(
        "early return after write_volatile but before compiler_fence",
        r#"
            pub struct EarlyRetNoFence { raw_key: [u8; 32], skip: bool }
            impl Drop for EarlyRetNoFence {
                fn drop(&mut self) {
                    unsafe { core::ptr::write_volatile(&mut self.raw_key, [0u8; 32]); }
                    if self.skip { return; }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
        "EarlyRetNoFence",
        Some("raw_key"),
    );
    assert_clean(
        "early return after zeroize",
        r#"
            pub struct SafeEarlyRet { raw_key: [u8; 32], skip: bool }
            impl Drop for SafeEarlyRet {
                fn drop(&mut self) {
                    self.raw_key.zeroize();
                    if self.skip { return; }
                }
            }
        "#,
    );
    assert_clean(
        "both if early return and fallthrough scrub",
        r#"
            pub struct SafeEarlyRetBoth { raw_key: [u8; 32], skip: bool }
            impl Drop for SafeEarlyRetBoth {
                fn drop(&mut self) {
                    if self.skip {
                        self.raw_key.zeroize();
                        return;
                    }
                    self.raw_key.zeroize();
                }
            }
        "#,
    );
}

fn test_variant_scoped_enum_keys() {
    assert_flagged(
        "enum scrubs VariantA::raw_key but leaves VariantB::raw_key unscrubbed",
        r#"
            pub enum PartialSecretEnum {
                VariantA { raw_key: String },
                VariantB { raw_key: String },
            }
            impl Drop for PartialSecretEnum {
                fn drop(&mut self) {
                    match self {
                        Self::VariantA { raw_key } => raw_key.zeroize(),
                        Self::VariantB { .. } => {}
                    }
                }
            }
        "#,
        "PartialSecretEnum",
        Some("VariantB::raw_key"),
    );
    assert_flagged(
        "tuple enum scrubs VariantA::0 but leaves VariantB::0 unscrubbed",
        r#"
            pub enum PartialTupleSecret {
                VariantA(String),
                VariantB(String),
            }
            impl Drop for PartialTupleSecret {
                fn drop(&mut self) {
                    match self {
                        Self::VariantA(k) => k.zeroize(),
                        Self::VariantB(_) => {}
                    }
                }
            }
        "#,
        "PartialTupleSecret",
        Some("VariantB::0"),
    );
    assert_flagged(
        "enum arm early returns before scrubbing variant secret",
        r#"
            pub enum EarlyRetEnum {
                VariantA { raw_key: String },
                VariantB { raw_key: String },
            }
            impl Drop for EarlyRetEnum {
                fn drop(&mut self) {
                    match self {
                        Self::VariantA { raw_key } => {
                            if raw_key.is_empty() { return; }
                            raw_key.zeroize();
                        }
                        Self::VariantB { raw_key } => raw_key.zeroize(),
                    }
                }
            }
        "#,
        "EarlyRetEnum",
        Some("VariantA::raw_key"),
    );
    assert_clean(
        "enum scrubs both variants sharing raw_key",
        r#"
            pub enum FullSecretEnum {
                VariantA { raw_key: String },
                VariantB { raw_key: String },
            }
            impl Drop for FullSecretEnum {
                fn drop(&mut self) {
                    match self {
                        Self::VariantA { raw_key } => raw_key.zeroize(),
                        Self::VariantB { raw_key } => raw_key.zeroize(),
                    }
                }
            }
        "#,
    );
    assert_clean(
        "enum scrubs both variants via Pat::Or",
        r#"
            pub enum OrPatSecretEnum {
                VariantA { raw_key: String },
                VariantB { raw_key: String },
            }
            impl Drop for OrPatSecretEnum {
                fn drop(&mut self) {
                    match self {
                        Self::VariantA { raw_key } | Self::VariantB { raw_key } => {
                            raw_key.zeroize();
                        }
                    }
                }
            }
        "#,
    );
}

fn test_zero_init_and_while_single_step() {
    assert_flagged(
        "ZeroInit index reassigned before while loop",
        r#"
            pub struct ReassignedIdx { raw_key: [u8; 32] }
            impl Drop for ReassignedIdx {
                fn drop(&mut self) {
                    let mut i = 0;
                    i = self.raw_key.len();
                    while i < self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr().add(i), 0); }
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
        "ReassignedIdx",
        Some("raw_key"),
    );
    assert_flagged(
        "ZeroInit index mutated inside if block before while loop",
        r#"
            pub struct IfMutatedIdx { raw_key: [u8; 32], skip: bool }
            impl Drop for IfMutatedIdx {
                fn drop(&mut self) {
                    let mut i = 0;
                    if self.skip {
                        i += 1;
                    }
                    while i < self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr().add(i), 0); }
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
        "IfMutatedIdx",
        Some("raw_key"),
    );
    assert_flagged(
        "ZeroInit index mutably borrowed before while loop",
        r#"
            fn bump(x: &mut usize) { *x += 4; }
            pub struct MutBorrowIdx { raw_key: [u8; 32] }
            impl Drop for MutBorrowIdx {
                fn drop(&mut self) {
                    let mut i = 0;
                    bump(&mut i);
                    while i < self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr().add(i), 0); }
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
        "MutBorrowIdx",
        Some("raw_key"),
    );
    assert_flagged(
        "while loop increments index twice per iteration",
        r#"
            pub struct DoubleIncWhile { raw_key: [u8; 32] }
            impl Drop for DoubleIncWhile {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr().add(i), 0); }
                        i += 1;
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
        "DoubleIncWhile",
        Some("raw_key"),
    );
    assert_flagged(
        "while loop conditionally increments index a second time",
        r#"
            pub struct CondDoubleIncWhile { raw_key: [u8; 32], skip: bool }
            impl Drop for CondDoubleIncWhile {
                fn drop(&mut self) {
                    let mut i = 0;
                    while i < self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr().add(i), 0); }
                        if self.skip {
                            i += 1;
                        }
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
        "CondDoubleIncWhile",
        Some("raw_key"),
    );
    assert_clean(
        "valid single-step zero-initialized while loop",
        r#"
            pub struct ValidWhile { raw_key: [u8; 32] }
            impl Drop for ValidWhile {
                fn drop(&mut self) {
                    let mut i = 0;
                    {
                        let mut i = 99;
                        i += 1;
                        let _ = i;
                    }
                    while i < self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr().add(i), 0); }
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
        "#,
    );
}

pub fn run() {
    test_early_return_lattice();
    test_variant_scoped_enum_keys();
    test_zero_init_and_while_single_step();
}
