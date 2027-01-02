use ex_guard_kit::{
    DrillContract, DrillSuite, MISSING_SAFETY_DOC_TAG, ParsedSource,
    audit_missing_safety_docs_for_parsed, check_missing_safety_docs,
    check_safety_comments_for_unsafe_blocks,
};
use std::fs;

fn test_safety_comments_and_cfg_test_spoofing() {
    let valid = r#"
pub unsafe fn read_word(p: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى وفق عقد المتصل.
    unsafe { core::ptr::read_volatile(p) }
}

#[cfg(test)]
mod tests {
    fn test_only_helper(p: *const u32) -> u32 {
        unsafe { core::ptr::read_volatile(p) }
    }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(valid).is_ok(),
        "valid SAFETY comment + cfg(test) block must pass"
    );

    let comment_bypass = r#"
// #[cfg(test)]
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(comment_bypass).is_err(),
        "comment containing #[cfg(test)] must not hide undocumented unsafe block"
    );

    let string_bypass = r#"
const DECOY: &str = "
#[cfg(test)]
";
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(string_bypass).is_err(),
        "multiline string containing #[cfg(test)] must not hide undocumented unsafe block"
    );

    let c_string_bypass = r##"
const DECOY: &core::ffi::CStr = c"#[cfg(test)]";
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"##;
    assert!(
        check_safety_comments_for_unsafe_blocks(c_string_bypass).is_err(),
        "c-string containing #[cfg(test)] must not hide undocumented unsafe block"
    );
}

fn test_lexical_safety_comment_bypasses() {
    // 1) تجاوزات مرفوضة: "// SAFETY:" داخل سلاسل نصية عادية أو خام أو بايتية أو C أو متعددة الأسطر
    let bypasses = [
        (
            "same-line string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = "// SAFETY: fake"; unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "preceding-line string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = "// SAFETY: fake";
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "multiline string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = "
// SAFETY: fake
";
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "raw multiline string literal",
            r##"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = r#"
// SAFETY: fake
"#;
    unsafe { core::ptr::read_volatile(p) }
}
"##,
        ),
        (
            "c-string literal",
            r##"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = c"// SAFETY: fake"; unsafe { core::ptr::read_volatile(p) }
}
"##,
        ),
        (
            "byte-string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = b"// SAFETY: fake"; unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "blank line breaks contiguity",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    // SAFETY: stale

    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
    ];
    for (label, src) in bypasses {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_err(),
            "safety bypass `{label}` must be rejected"
        );
    }

    // 2) حالات مشروعة مقبولة
    let valid_cases = [
        (
            "block comment inline",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    /* SAFETY: valid block comment */ unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "multiline block comment above",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    /*
     * SAFETY: valid multiline block comment
     */
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "intervening attribute",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    // SAFETY: valid with attribute
    #[allow(unused_unsafe)]
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "let binding with preceding safety comment",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    // SAFETY: valid let binding
    let v = unsafe { core::ptr::read_volatile(p) };
    v
}
"#,
        ),
        (
            "if condition with preceding multiline safety comment",
            r#"
pub unsafe fn f(p: *const u32) -> bool {
    // SAFETY: pointer is valid and aligned for reading a u32,
    // and we only compare the read value against zero.
    if unsafe { core::ptr::read_volatile(p) } != 0 {
        return true;
    }
    false
}
"#,
        ),
    ];
    for (label, src) in valid_cases {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_ok(),
            "valid safety comment `{label}` must be accepted"
        );
    }
}

fn test_part2_cfg_spoofing_and_use_aliases() {
    // 1) #[cfg(not(test))] rejected in ParsedSource::parse
    let cfg_not_test = r#"
#[cfg(not(test))]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}
pub fn ok() -> u8 { 1 }
"#;
    assert!(
        ParsedSource::parse(cfg_not_test).is_err(),
        "#[cfg(not(test))] item must be rejected by ParsedSource::parse"
    );

    // 2) #[cfg(test)] shadowing a production symbol rejected
    let cfg_test_shadow_fn = r#"
pub fn verify(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
}
#[cfg(test)]
pub fn verify(a: &[u8], b: &[u8]) -> bool {
    a == b
}
"#;
    assert!(
        ParsedSource::parse(cfg_test_shadow_fn).is_err(),
        "#[cfg(test)] fn shadowing production fn must be rejected"
    );

    let cfg_test_shadow_struct = r#"
pub struct Secret(u8);
#[cfg(test)]
pub struct Secret(pub u8);
"#;
    assert!(
        ParsedSource::parse(cfg_test_shadow_struct).is_err(),
        "#[cfg(test)] struct shadowing production struct must be rejected"
    );

    // 3) Legitimate #[cfg(test)] mod tests { ... } and #![cfg_attr(not(test), no_std)] accepted
    let legit_cfg = r#"
#![cfg_attr(not(test), no_std)]
pub fn add(a: u32, b: u32) -> u32 { a + b }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn works() { assert_eq!(add(1, 2), 3); }
}
"#;
    let parsed_legit =
        ParsedSource::parse(legit_cfg).expect("legitimate cfg(test) mod tests must parse");
    assert!(parsed_legit.fn_body("add").is_some());
    assert!(parsed_legit.fn_body("works").is_none());

    // 4) Trait `use ... as Alias` resolution (direct and chained)
    let aliased_derive = r#"
use core::marker::Copy as K;
use core::clone::Clone as C;
#[derive(K, C)]
pub struct OneShotNonce([u8; 12]);
"#;
    let parsed_alias_derive = ParsedSource::parse(aliased_derive).unwrap();
    assert!(parsed_alias_derive.struct_has_derive("OneShotNonce", "Copy"));
    assert!(parsed_alias_derive.struct_has_derive("OneShotNonce", "Clone"));
    assert!(parsed_alias_derive.type_implements_or_derives("OneShotNonce", "Copy"));
    assert!(
        DrillContract::new("alias_derive.rs")
            .forbid_trait_on_type("OneShotNonce", "Copy")
            .verify(aliased_derive)
            .is_err()
    );

    let aliased_impl_chained = r#"
use core::marker::Copy as FirstCopy;
use FirstCopy as SecondCopy;
use core::clone::Clone as MyClone;
pub struct WritePermit(());
impl MyClone for WritePermit {
    fn clone(&self) -> Self { Self(()) }
}
impl SecondCopy for WritePermit {}
"#;
    let parsed_alias_impl = ParsedSource::parse(aliased_impl_chained).unwrap();
    assert!(parsed_alias_impl.has_trait_impl_for("Copy", "WritePermit"));
    assert!(parsed_alias_impl.has_trait_impl_for("Clone", "WritePermit"));
    assert!(parsed_alias_impl.type_implements_or_derives("WritePermit", "Copy"));
    assert!(
        DrillContract::new("alias_impl.rs")
            .forbid_trait_on_type("WritePermit", "Copy")
            .verify(aliased_impl_chained)
            .is_err()
    );
}

fn test_part2_negative_trait_proof() {
    // 5) Compiler-enforced negative trait proof via DrillSuite::forbid_trait_compile_fail
    let scratch = ex_guard_kit::drills::TempDirGuard::new("part2_neg_trait");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    let non_copy_drill = r#"
pub mod audit {
    pub struct WritePermit(());
    impl WritePermit {
        pub fn new() -> Self { Self(()) }
    }
}
"#;
    fs::write(drills_dir.join("good_linear.rs"), non_copy_drill).unwrap();
    let good_failures = DrillSuite::new("part2_good_linear", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "good_linear.rs",
            "good_linear_lib",
            false,
            "fn main() { let _p = good_linear_lib::audit::WritePermit::new(); }",
        )
        .forbid_trait_compile_fail("good_linear.rs", "audit::WritePermit", "Copy")
        .forbid_trait_compile_fail("good_linear.rs", "audit::WritePermit", "Clone")
        .run_collecting_errors();
    assert!(
        good_failures.is_empty(),
        "non-Copy/non-Clone type must pass negative trait proof: {good_failures:?}"
    );

    // Even if Copy is added via a macro (bypassing pure AST struct_has_derive), rustc catches it!
    let macro_copy_drill = r#"
macro_rules! sneaky_copy {
    ($t:ty) => {
        impl Clone for $t {
            fn clone(&self) -> Self { *self }
        }
        impl Copy for $t {}
    };
}
pub mod audit {
    pub struct WritePermit(());
    sneaky_copy!(WritePermit);
    impl WritePermit {
        pub fn new() -> Self { Self(()) }
    }
}
"#;
    fs::write(drills_dir.join("sneaky_copy.rs"), macro_copy_drill).unwrap();
    let sneaky_failures = DrillSuite::new("part2_sneaky_copy", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "sneaky_copy.rs",
            "sneaky_copy_lib",
            false,
            "fn main() { let p = sneaky_copy_lib::audit::WritePermit::new(); let _p2 = p; let _p3 = p; }",
        )
        .forbid_trait_compile_fail("sneaky_copy.rs", "audit::WritePermit", "Copy")
        .run_collecting_errors();
    assert_eq!(
        sneaky_failures.len(),
        1,
        "negative trait proof must reject macro-emitted Copy impl"
    );
    assert!(
        sneaky_failures[0].contains("انتهاك إثبات المترجم"),
        "expected Arabic negative trait proof failure, got: {}",
        sneaky_failures[0]
    );
}

fn test_missing_safety_docs_api_and_contract_opt_in() {
    let comment_only = r#"
pub unsafe fn read_word(p: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى وفق عقد المتصل.
    unsafe { core::ptr::read_volatile(p) }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(comment_only).is_ok(),
        "check_safety_comments_for_unsafe_blocks must accept pub unsafe fn with // SAFETY: and no # Safety doc"
    );
    let doc_err = check_missing_safety_docs(comment_only)
        .expect_err("check_missing_safety_docs must reject pub unsafe fn without # Safety doc");
    assert!(
        doc_err.contains(MISSING_SAFETY_DOC_TAG) && doc_err.contains("read_word"),
        "expected MISSING_SAFETY_DOC_TAG for read_word, got: {doc_err}"
    );

    let undoc_items = r#"
pub unsafe fn free_undoc() {}
pub struct S;
impl S { pub unsafe fn method_undoc(&self) {} }
pub unsafe trait TraitUndoc { unsafe fn trait_fn_undoc(&self); }
unsafe extern "C" {
    pub fn extern_undoc();
}
"#;
    let parsed_undoc = ParsedSource::parse(undoc_items).expect("parse undoc items");
    let findings = audit_missing_safety_docs_for_parsed(&parsed_undoc);
    assert_eq!(
        findings.len(),
        5,
        "expected 5 missing_safety_doc findings, got: {findings:?}"
    );
    for expected in [
        "free_undoc",
        "method_undoc",
        "TraitUndoc",
        "TraitUndoc::trait_fn_undoc",
        "extern_undoc",
    ] {
        assert!(
            findings
                .iter()
                .any(|f| f.detail.contains(MISSING_SAFETY_DOC_TAG) && f.detail.contains(expected)),
            "expected finding for `{expected}`, got: {findings:?}"
        );
    }

    let doc_valid = r#"
/// # Safety
/// `p` must be valid and aligned.
pub unsafe fn read_word(p: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى وفق عقد المتصل.
    unsafe { core::ptr::read_volatile(p) }
}
unsafe fn private_helper() {}
pub(crate) unsafe fn crate_helper() {}
/// ## Safety
/// Implementors must uphold layout invariants.
pub unsafe trait SafeLayout {
    /// # Safety
    /// Caller must ensure pointer validity.
    unsafe fn as_raw(&self) -> *const u8;
}
// SAFETY: C ABI symbols match the linked header.
unsafe extern "C" {
    pub safe fn safe_extern() -> usize;
    /// # Safety
    /// C symbol must be valid.
    pub unsafe fn unsafe_extern();
}
#[cfg(test)]
mod tests {
    pub unsafe fn test_only_undoc() {}
}
"#;
    check_missing_safety_docs(doc_valid)
        .expect("documented public unsafe items, private/safe items, and cfg(test) must pass");

    let comments_only_contract =
        DrillContract::new("comments_only.rs").require_unsafe_safety_comments();
    comments_only_contract
        .verify(comment_only)
        .expect("require_unsafe_safety_comments alone must not enforce # Safety docs");

    let docs_contract = DrillContract::new("docs_opt_in.rs").require_unsafe_safety_docs();
    docs_contract
        .verify(doc_valid)
        .expect("require_unsafe_safety_docs must accept documented public unsafe items");
    let contract_err = docs_contract
        .verify(comment_only)
        .expect_err("require_unsafe_safety_docs must reject undocumented pub unsafe fn");
    assert!(
        contract_err.contains(MISSING_SAFETY_DOC_TAG),
        "expected MISSING_SAFETY_DOC_TAG from DrillContract, got: {contract_err}"
    );

    let both_contract = DrillContract::new("both.rs")
        .require_unsafe_safety_comments()
        .require_unsafe_safety_docs();
    both_contract
        .verify(doc_valid)
        .expect("combined safety comments + docs contract must accept fully documented source");
    let missing_block_comment = r#"
/// # Safety
/// `p` must be valid and aligned.
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
    both_contract.assert_rejects_bypasses(&[
        ("missing # Safety doc", comment_only),
        ("missing // SAFETY: block comment", missing_block_comment),
    ]);
}

pub(super) fn run() {
    test_safety_comments_and_cfg_test_spoofing();
    test_lexical_safety_comment_bypasses();
    test_missing_safety_docs_api_and_contract_opt_in();
    test_part2_cfg_spoofing_and_use_aliases();
    test_part2_negative_trait_proof();
}
