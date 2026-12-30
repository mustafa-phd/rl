//! Wave 21 regression tests for `drop_audit` match-guard and `Option` wildcard bypasses.

use ex_guard_audit::{ParsedSource, VerifierAuditKind, audit_parsed_verifiers};

pub fn run() {
    drop_audit_rejects_guarded_match_arms_and_non_option_wildcard_bypasses();
    drop_audit_accepts_honest_option_secret_scrubbing();
    drop_audit_rejects_ordered_state_machine_bypasses();
    drop_audit_accepts_ordered_volatile_and_full_loop_controls();
    drop_audit_rejects_partial_slices_and_block_local_zeroize_stubs();
    drop_audit_accepts_full_range_slice_and_valid_block_use();
}

fn drop_audit_rejects_guarded_match_arms_and_non_option_wildcard_bypasses() {
    let bypasses = [
        (
            "non-Option secret with guarded arm and wildcard fallback",
            r#"
            pub struct SecretKey {
                raw_key: [u8; 32],
            }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    match &mut self.raw_key {
                        s if false => s.zeroize(),
                        _ => {}
                    }
                }
            }
            "#,
        ),
        (
            "Option secret with guarded Some arm and wildcard fallback",
            r#"
            pub struct OptSecret {
                raw_key: Option<[u8; 32]>,
            }
            impl Drop for OptSecret {
                fn drop(&mut self) {
                    match &mut self.raw_key {
                        Some(s) if false => s.zeroize(),
                        _ => {}
                    }
                }
            }
            "#,
        ),
        (
            "enum match self with guarded arm",
            r#"
            pub enum SecretEnum {
                Active { raw_key: [u8; 32] },
                Empty,
            }
            impl Drop for SecretEnum {
                fn drop(&mut self) {
                    match self {
                        SecretEnum::Active { raw_key } if false => raw_key.zeroize(),
                        _ => {}
                    }
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_accepts_honest_option_secret_scrubbing() {
    let valid_cases = [
        (
            "if let Some on Option secret field",
            r#"
            pub struct OptSecret {
                raw_key: Option<[u8; 32]>,
            }
            impl Drop for OptSecret {
                fn drop(&mut self) {
                    if let Some(s) = &mut self.raw_key {
                        s.zeroize();
                    }
                }
            }
            "#,
        ),
        (
            "unguarded match Some/None on Option secret field",
            r#"
            pub struct OptSecret {
                raw_key: Option<[u8; 32]>,
            }
            impl Drop for OptSecret {
                fn drop(&mut self) {
                    match &mut self.raw_key {
                        Some(s) => s.zeroize(),
                        None => {}
                    }
                }
            }
            "#,
        ),
    ];

    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "drop_audit must accept ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_rejects_ordered_state_machine_bypasses() {
    let bypasses = [
        (
            "manual impl ZeroizeOnDrop paired with empty impl Drop",
            r#"
            pub struct FakeZeroize { raw_key: [u8; 32] }
            impl ZeroizeOnDrop for FakeZeroize {}
            impl Drop for FakeZeroize { fn drop(&mut self) {} }
            "#,
        ),
        (
            "manual impl ZeroizeOnDrop without impl Drop",
            r#"
            pub struct NoDropZeroize { raw_key: [u8; 32] }
            impl ZeroizeOnDrop for NoDropZeroize {}
            "#,
        ),
        (
            "while false loop wrapping write_volatile",
            r#"
            pub struct DeadWhile { raw_key: [u8; 32] }
            impl Drop for DeadWhile {
                fn drop(&mut self) {
                    while false {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr(), 0u8); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "empty range 0..0 for loop",
            r#"
            pub struct EmptyRange { raw_key: [u8; 32] }
            impl Drop for EmptyRange {
                fn drop(&mut self) {
                    for _ in 0..0 {
                        unsafe { core::ptr::write_volatile(self.raw_key.as_mut_ptr(), 0u8); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "non-zero write_volatile value",
            r#"
            pub struct NonZeroWrite { raw_key: [u8; 32] }
            impl Drop for NonZeroWrite {
                fn drop(&mut self) {
                    for b in &mut self.raw_key {
                        unsafe { core::ptr::write_volatile(b, 0xFFu8); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "compiler_fence before write_volatile",
            r#"
            pub struct PreFence { raw_key: [u8; 32] }
            impl Drop for PreFence {
                fn drop(&mut self) {
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                    for b in &mut self.raw_key {
                        unsafe { core::ptr::write_volatile(b, 0u8); }
                    }
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_accepts_ordered_volatile_and_full_loop_controls() {
    let valid_cases = [
        (
            "for slice zero write_volatile followed by compiler_fence",
            r#"
            pub struct GoodSlice { raw_key: [u8; 32] }
            impl Drop for GoodSlice {
                fn drop(&mut self) {
                    for b in &mut self.raw_key {
                        unsafe { core::ptr::write_volatile(b, 0u8); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "for 0..self.raw_key.len() write_volatile Default::default + post-fence",
            r#"
            pub struct GoodRange { raw_key: [u8; 32] }
            impl Drop for GoodRange {
                fn drop(&mut self) {
                    for i in 0..self.raw_key.len() {
                        unsafe { core::ptr::write_volatile(&mut self.raw_key[i], Default::default()); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "while i < self.raw_key.len() with zero-init i + post-fence",
            r#"
            pub struct GoodWhile { raw_key: [u8; 32] }
            impl Drop for GoodWhile {
                fn drop(&mut self) {
                    let mut i = 0usize;
                    while i < self.raw_key.len() {
                        unsafe { self.raw_key.as_mut_ptr().add(i).write_volatile(0); }
                        i += 1;
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "manual impl ZeroizeOnDrop paired with valid scrubbing impl Drop",
            r#"
            pub struct GoodManualZod { raw_key: [u8; 32] }
            impl ZeroizeOnDrop for GoodManualZod {}
            impl Drop for GoodManualZod {
                fn drop(&mut self) {
                    self.raw_key.zeroize();
                }
            }
            "#,
        ),
    ];

    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "drop_audit must accept ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_rejects_partial_slices_and_block_local_zeroize_stubs() {
    let bypasses = [
        (
            "single-element index self.key[0].zeroize()",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    self.key[0].zeroize();
                }
            }
            "#,
        ),
        (
            "zero-length slice self.key[0..0].zeroize()",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    self.key[0..0].zeroize();
                }
            }
            "#,
        ),
        (
            "partial slice free call zeroize(&mut self.key[0..1])",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    zeroize(&mut self.key[0..1]);
                }
            }
            "#,
        ),
        (
            "partial slice for loop for b in &mut self.key[0..1]",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    for b in &mut self.key[0..1] {
                        unsafe { core::ptr::write_volatile(b, 0); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
        (
            "block-local no-op fn zeroize before call",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    fn zeroize(_: &mut [u8]) {}
                    zeroize(&mut self.key);
                }
            }
            "#,
        ),
        (
            "block-local no-op fn zeroize declared after call",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    zeroize(&mut self.key);
                    fn zeroize(_: &mut [u8]) {}
                }
            }
            "#,
        ),
        (
            "block-local trait Zeroize no-op stub",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    trait Zeroize { fn zeroize(&mut self) {} }
                    impl Zeroize for [u8; 32] {}
                    self.key.zeroize();
                }
            }
            "#,
        ),
        (
            "block-local custom trait with no-op .zeroize() method",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    trait FakeScrub { fn zeroize(&mut self); }
                    impl FakeScrub for [u8; 32] {
                        fn zeroize(&mut self) {}
                    }
                    self.key.zeroize();
                }
            }
            "#,
        ),
        (
            "block-local use alias shadowing zeroize",
            r#"
            mod fake { pub fn nop(_: &mut [u8]) {} }
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    use fake::nop as zeroize;
                    zeroize(&mut self.key);
                }
            }
            "#,
        ),
        (
            "block-local mod std shadowing write_volatile",
            r#"
            pub struct SecretKey { key: [u8; 32] }
            impl Drop for SecretKey {
                fn drop(&mut self) {
                    mod std {
                        pub mod ptr { pub unsafe fn write_volatile<T>(_: *mut T, _: T) {} }
                    }
                    for b in &mut self.key {
                        unsafe { std::ptr::write_volatile(b, 0); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
    ];

    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing),
            "drop_audit must reject ({desc}), got: {findings:?}"
        );
    }
}

fn drop_audit_accepts_full_range_slice_and_valid_block_use() {
    let valid_cases = [
        (
            "full range slice self.key[..].zeroize()",
            r#"
            pub struct GoodSlice { key: [u8; 32] }
            impl Drop for GoodSlice {
                fn drop(&mut self) {
                    self.key[..].zeroize();
                }
            }
            "#,
        ),
        (
            "as_mut_slice().zeroize()",
            r#"
            pub struct GoodMutSlice { key: Vec<u8> }
            impl Drop for GoodMutSlice {
                fn drop(&mut self) {
                    self.key.as_mut_slice().zeroize();
                }
            }
            "#,
        ),
        (
            "block-local canonical use zeroize::Zeroize",
            r#"
            pub struct GoodBlockUse { key: [u8; 32] }
            impl Drop for GoodBlockUse {
                fn drop(&mut self) {
                    use zeroize::Zeroize;
                    self.key.zeroize();
                }
            }
            "#,
        ),
        (
            "block-local helper fn that genuinely scrubs full slice",
            r#"
            pub struct GoodBlockHelper { key: [u8; 32] }
            impl Drop for GoodBlockHelper {
                fn drop(&mut self) {
                    fn zeroize_buf(buf: &mut [u8]) {
                        buf.zeroize();
                    }
                    zeroize_buf(&mut self.key[..]);
                }
            }
            "#,
        ),
        (
            "loop-indexed write_volatile with compiler_fence",
            r#"
            pub struct GoodLoopVolatile { key: [u8; 32] }
            impl Drop for GoodLoopVolatile {
                fn drop(&mut self) {
                    for i in 0..self.key.len() {
                        unsafe { core::ptr::write_volatile(&mut self.key[i], 0); }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
            }
            "#,
        ),
    ];

    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(src).expect("parse valid");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.is_empty(),
            "drop_audit must accept ({desc}), got: {findings:?}"
        );
    }
}
