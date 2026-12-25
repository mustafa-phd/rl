#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::path::PathBuf;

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

fn test_part2_cfg_spoofing_use_aliases_and_negative_trait_proof() {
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

fn test_kleene_cfg_and_polarity_cfg_attr_normalization() {
    // 1) Bypass class 1: #[cfg(not(test))] and De Morgan equivalents in ALL AST positions
    let cfg_not_test_bypasses = [
        (
            "free fn body block",
            "fn f() { #[cfg(not(test))] { work(); } }",
        ),
        ("free fn body expr", "fn f() { #[cfg(not(test))] work(); }"),
        (
            "free fn local stmt",
            "fn f() { #[cfg(not(test))] let _x = work(); }",
        ),
        (
            "free fn macro stmt",
            "fn f() { #[cfg(not(test))] println!(\"x\"); }",
        ),
        (
            "impl method body",
            "struct S; impl S { fn m(&self) { #[cfg(not(test))] { unsafe { core::hint::unreachable_unchecked() } } } }",
        ),
        (
            "trait default method body",
            "trait T { fn m(&self) { #[cfg(not(test))] { work(); } } }",
        ),
        (
            "nested block inside if",
            "fn f(b: bool) { if b { { #[cfg(not(test))] work(); } } }",
        ),
        (
            "match arm",
            "fn f(x: u8) -> u8 { match x { #[cfg(not(test))] 0 => 1, _ => 2 } }",
        ),
        (
            "named struct field",
            "struct S { #[cfg(not(test))] a: u8, b: u8 }",
        ),
        ("tuple struct field", "struct S(#[cfg(not(test))] u8, u8);"),
        ("enum variant", "enum E { #[cfg(not(test))] A, B }"),
        (
            "fn argument",
            "fn f(#[cfg(not(test))] x: u8, y: u8) { let _ = y; }",
        ),
        (
            "call argument expr",
            "fn f() { g(#[cfg(not(test))] 1, 2); }",
        ),
        (
            "Rust 2024 unsafe extern safe fn",
            r#"unsafe extern "C" { #[cfg(not(test))] safe fn ext_fn(); }"#,
        ),
        (
            "crate-level inner #![cfg(not(test))]",
            "#![cfg(not(test))]\nfn f() {}",
        ),
        (
            "De Morgan not(any(test))",
            "fn f() { #[cfg(not(any(test)))] { work(); } }",
        ),
        (
            "De Morgan not(any(test, unix))",
            "fn f() { #[cfg(not(any(test, unix)))] { work(); } }",
        ),
        (
            "De Morgan all(unix, not(test))",
            "fn f() { #[cfg(all(unix, not(test)))] { work(); } }",
        ),
        (
            "De Morgan not(all(test))",
            "fn f() { #[cfg(not(all(test)))] { work(); } }",
        ),
        (
            "triple negation not(not(not(test)))",
            "fn f() { #[cfg(not(not(not(test))))] { work(); } }",
        ),
    ];
    for (desc, src) in cfg_not_test_bypasses {
        assert!(
            ParsedSource::parse(src).is_err(),
            "ParsedSource::parse must reject cfg(not(test)) bypass ({desc}): {src}"
        );
    }

    assert!(
        ParsedBlock::parse("#[cfg(not(test))] { work(); }").is_err(),
        "ParsedBlock::parse must reject #[cfg(not(test))] inside block"
    );

    // Test-harness drill mode still permits #[cfg(not(test))]
    let harness_src = "fn f() { #[cfg(not(test))] { work(); } }";
    let harness_parsed = ParsedSource::parse_for_test_harness_drill(harness_src)
        .expect("parse_for_test_harness_drill must allow #[cfg(not(test))]");
    assert!(harness_parsed.fn_body("f").unwrap().contains_call("work"));

    // 2) Bypass class 2: Always-false Rust 2024 cfg predicates stripped everywhere
    let always_false_src = r#"
        #[cfg(false)]
        fn dead_fn_false() { secret_call(); }

        #[cfg(any())]
        fn dead_fn_any() { secret_call(); }

        #[cfg(not(all()))]
        fn dead_fn_not_all() { secret_call(); }

        #[cfg(not(true))]
        #[repr(C)]
        struct DeadStruct(u8);

        #[cfg(all(test, not(test)))]
        struct ContradictionStruct(u8);

        #[cfg(all(unix, false))]
        fn dead_fn_unix_false() { secret_call(); }

        #[cfg(any(false, not(all())))]
        fn dead_fn_nested() { secret_call(); }

        struct LiveStruct {
            #[cfg(false)]
            pub leaked: u8,
            #[cfg(any())]
            pub leaked2: u8,
            private_ok: u8,
        }

        enum LiveEnum {
            #[cfg(not(all()))]
            DeadVariant,
            RealVariant,
        }

        fn live_fn(#[cfg(false)] ghost_arg: u8, real_arg: u8) -> u8 {
            #[cfg(false)]
            {
                unsafe { core::ptr::read_volatile(0 as *const u8) };
                secret_call();
            }
            #[cfg(any())]
            secret_call();
            #[cfg(not(all()))]
            let _dead = secret_call();
            let _ = match real_arg {
                #[cfg(false)]
                _ => secret_call(),
                0 => 0,
                1..=255 => 1,
            };
            let _ = #[cfg(not(all()))] secret_call();
            real_arg
        }
    "#;
    let parsed_false = ParsedSource::parse(always_false_src)
        .expect("always-false cfg nodes must parse and be stripped");
    assert!(parsed_false.fn_body("dead_fn_false").is_none());
    assert!(parsed_false.fn_body("dead_fn_any").is_none());
    assert!(parsed_false.fn_body("dead_fn_not_all").is_none());
    assert!(parsed_false.fn_body("dead_fn_unix_false").is_none());
    assert!(parsed_false.fn_body("dead_fn_nested").is_none());
    assert!(!parsed_false.struct_has_repr("DeadStruct", "C"));
    assert!(!parsed_false.contains_ident("ContradictionStruct"));
    assert!(parsed_false.struct_all_fields_private("LiveStruct", &["private_ok"]));
    assert!(!parsed_false.enum_has_variants("LiveEnum", &["DeadVariant"]));
    assert!(parsed_false.enum_has_variants("LiveEnum", &["RealVariant"]));
    let live_body = parsed_false.fn_body("live_fn").expect("live_fn must exist");
    assert_eq!(live_body.param_names(), vec!["real_arg"]);
    assert!(!live_body.contains_call("secret_call"));
    assert!(!live_body.has_unsafe_block());
    assert!(!live_body.has_wildcard_match_arm());

    // Always-false nodes must also be stripped in parse_for_test_harness_drill
    let harness_false = ParsedSource::parse_for_test_harness_drill(
        "fn f() { #[cfg(not(all()))] { work(); } #[cfg(false)] { work(); } }",
    )
    .unwrap();
    assert!(!harness_false.fn_body("f").unwrap().contains_call("work"));

    // 3) Bypass class 3: Positive cfg_attr guards require MustHold
    let dead_positive_attrs = r#"
        #![cfg_attr(not(all()), no_std)]
        #![cfg_attr(any(), forbid(unsafe_code))]
        #![cfg_attr(not(test), deny(private_interfaces))]

        #[cfg_attr(not(all()), repr(C))]
        struct BadRepr1(u8);

        #[cfg_attr(any(), repr(transparent))]
        struct BadRepr2(u8);

        #[cfg_attr(false, repr(C))]
        struct BadRepr3(u8);

        #[cfg_attr(not(test), repr(C))]
        struct BadRepr4(u8);

        #[cfg_attr(not(test), derive(Debug))]
        struct BadDerive1(u8);

        #[cfg_attr(not(all()), derive(Debug))]
        struct BadDerive2(u8);

        #[cfg_attr(any(), derive(Debug))]
        struct BadDerive3(u8);

        #[cfg_attr(true, repr(C))]
        struct GoodRepr1(u8);

        #[cfg_attr(not(false), repr(transparent))]
        struct GoodRepr2(u8);

        #[cfg_attr(not(any()), derive(Debug))]
        struct GoodDerive(u8);
    "#;
    let p_pos = ParsedSource::parse(dead_positive_attrs).unwrap();
    assert!(!p_pos.has_inner_attr("#![no_std]"));
    assert!(!p_pos.has_inner_attr("#![forbid(unsafe_code)]"));
    assert!(!p_pos.has_inner_attr("#![deny(private_interfaces)]"));
    assert!(!p_pos.struct_has_repr("BadRepr1", "C"));
    assert!(!p_pos.struct_has_repr("BadRepr2", "transparent"));
    assert!(!p_pos.struct_has_repr("BadRepr3", "C"));
    assert!(!p_pos.struct_has_repr("BadRepr4", "C"));
    assert!(!p_pos.struct_has_derive("BadDerive1", "Debug"));
    assert!(!p_pos.struct_has_derive("BadDerive2", "Debug"));
    assert!(!p_pos.struct_has_derive("BadDerive3", "Debug"));
    assert!(p_pos.struct_has_repr("GoodRepr1", "C"));
    assert!(p_pos.struct_has_repr("GoodRepr2", "transparent"));
    assert!(p_pos.struct_has_derive("GoodDerive", "Debug"));

    let provable_inner = ParsedSource::parse("#![cfg_attr(true, no_std)]\nfn f() {}").unwrap();
    assert!(provable_inner.has_inner_attr("#![no_std]"));

    // 4) Bypass class 4: Negative guards trigger on MayHold including Rust 2024 cfg_attr(true, ...)
    let neg_evasions = [
        (
            "cfg_attr(true, allow(warnings))",
            "#[cfg_attr(true, allow(warnings))]\nfn f() {}",
        ),
        (
            "cfg_attr(true, expect(warnings))",
            "#[cfg_attr(true, expect(warnings, reason = \"evade\"))]\nfn f() {}",
        ),
        (
            "nested cfg_attr(all(), cfg_attr(true, allow(warnings)))",
            "#[cfg_attr(all(), cfg_attr(true, allow(warnings)))]\nfn f() {}",
        ),
        (
            "De Morgan nested cfg_attr(not(false), cfg_attr(not(any()), allow(warnings)))",
            "#[cfg_attr(not(false), cfg_attr(not(any()), allow(warnings)))]\nfn f() {}",
        ),
    ];
    for (desc, src) in neg_evasions {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.has_allow_lint("warnings"),
            "negative guard has_allow_lint must catch {desc}"
        );
    }

    let neg_derive = ParsedSource::parse(
        r#"
        #[cfg_attr(true, derive(Copy, Clone))]
        struct SecretKey([u8; 32]);

        #[cfg_attr(all(), cfg_attr(true, derive(Debug)))]
        struct TokenBytes { key: [u8; 32] }
        "#,
    )
    .unwrap();
    assert!(neg_derive.type_implements_or_derives("SecretKey", "Copy"));
    assert!(neg_derive.type_implements_or_derives("SecretKey", "Clone"));
    assert!(neg_derive.type_implements_or_derives("TokenBytes", "Debug"));
    let audit_findings = audit_parsed_verifiers(&neg_derive);
    assert!(
        audit_findings
            .iter()
            .any(|f| f.item_name == "SecretKey"
                && f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "verifier audit must catch #[cfg_attr(true, derive(Copy, Clone))] on SecretKey"
    );

    let neg_path = ParsedSource::parse(
        r#"
        #[cfg_attr(true, path = "evil.rs")]
        mod hidden;
        "#,
    )
    .unwrap();
    assert_eq!(
        neg_path.forbidden_file_inclusion_directive(),
        Some("#[path = ...]")
    );

    // Dead negative cfg_attr (provably false in both prod and test) must NOT false-positive
    let dead_neg = ParsedSource::parse(
        r#"
        #[cfg_attr(false, allow(warnings))]
        #[cfg_attr(any(), allow(warnings))]
        #[cfg_attr(test, cfg_attr(not(test), allow(warnings)))]
        fn clean() {}

        #[cfg_attr(not(all()), path = "never.rs")]
        mod inline_ok {}
        "#,
    )
    .unwrap();
    assert!(!dead_neg.has_allow_lint("warnings"));
    assert_eq!(dead_neg.forbidden_file_inclusion_directive(), None);

    // 5) Bypass class 5: #[cfg(test)] stripped inside bodies AND shadowing for all 11 item kinds
    let cfg_test_in_body = ParsedSource::parse(
        r#"
        fn compute() -> u32 {
            #[cfg(test)]
            {
                unsafe { core::ptr::read_volatile(0 as *const u32) };
                required_call();
            }
            #[cfg(not(not(test)))]
            required_call();
            42
        }
        "#,
    )
    .expect("non-shadowing #[cfg(test)] statements in fn body must parse and be stripped");
    let compute_body = cfg_test_in_body.fn_body("compute").unwrap();
    assert!(!compute_body.contains_call("required_call"));
    assert!(!compute_body.has_unsafe_block());

    let shadowing_cases = [
        (
            "Item::Trait",
            "trait Sealed {} #[cfg(test)] trait Sealed {}",
        ),
        (
            "Item::TraitAlias",
            "trait MyAlias = Send; #[cfg(test)] trait MyAlias = Sync;",
        ),
        ("Item::Type", "type Key = u64; #[cfg(test)] type Key = u32;"),
        (
            "Item::Const",
            "const LIMIT: usize = 10; #[cfg(test)] const LIMIT: usize = 99;",
        ),
        (
            "Item::Static",
            "static FLAG: bool = false; #[cfg(test)] static FLAG: bool = true;",
        ),
        ("Item::Fn", "fn work() {} #[cfg(test)] fn work() {}"),
        ("Item::Struct", "struct Token; #[cfg(test)] struct Token;"),
        ("Item::Enum", "enum Mode { A } #[cfg(test)] enum Mode { B }"),
        (
            "Item::Union",
            "union Raw { a: u8 } #[cfg(test)] union Raw { b: u16 }",
        ),
        ("Item::Mod", "mod inner {} #[cfg(test)] mod inner {}"),
        (
            "Item::Impl trait",
            "struct S; trait T {} impl T for S {} #[cfg(test)] impl T for S {}",
        ),
        (
            "Item::Impl method",
            "struct S; impl S { fn m(&self) {} #[cfg(test)] fn m(&self) {} }",
        ),
        (
            "TraitItem::Fn",
            "trait T { fn m(&self) {} #[cfg(test)] fn m(&self) {} }",
        ),
        (
            "De Morgan cfg(not(not(test))) trait shadowing",
            "trait Sealed {} #[cfg(not(not(test)))] trait Sealed {}",
        ),
    ];
    for (desc, src) in shadowing_cases {
        assert!(
            ParsedSource::parse(src).is_err(),
            "ParsedSource::parse must reject #[cfg(test)] shadowing for {desc}: {src}"
        );
    }

    // 6) Fail-closed on malformed cfg(...) and cfg_attr(...)
    let malformed_cases = [
        "#[cfg] fn f() {}",
        "#[cfg = \"unix\"] fn f() {}",
        "#[cfg()] fn f() {}",
        "#[cfg(not())] fn f() {}",
        "#[cfg(not(a, b))] fn f() {}",
        "#[cfg(unknown(a))] fn f() {}",
        "#[cfg(all = \"x\")] fn f() {}",
        "#[cfg(feature = 123)] fn f() {}",
        "#[cfg(unix windows)] fn f() {}",
        "#[cfg_attr] fn f() {}",
        "#[cfg_attr = \"x\"] fn f() {}",
        "#[cfg_attr()] fn f() {}",
        "#[cfg_attr(123, allow(warnings))] fn f() {}",
        "#[cfg_attr(true, @@@)] fn f() {}",
        "#[cfg_attr(true, cfg_attr(not(), allow(warnings)))] fn f() {}",
    ];
    for src in malformed_cases {
        assert!(
            ParsedSource::parse(src).is_err(),
            "ParsedSource::parse must fail closed on malformed cfg/cfg_attr: {src}"
        );
    }

    // Deeply nested cfg_attr beyond MAX_ATTR_UNWRAP_DEPTH fails closed without stack overflow
    let deep_cfg_open = "cfg_attr(true, ".repeat(20);
    let deep_cfg_close = ")".repeat(20);
    let deep_cfg_src = format!("#[{deep_cfg_open}allow(warnings){deep_cfg_close}]\nfn f() {{}}");
    assert!(
        ParsedSource::parse(&deep_cfg_src).is_err(),
        "deeply nested cfg_attr beyond MAX_ATTR_UNWRAP_DEPTH must fail closed"
    );

    // 7) Legitimate workspace cfg/cfg_attr patterns must continue to pass cleanly
    let legit_workspace_patterns = r#"
        #![cfg_attr(not(test), no_std)]

        mod sync {
            #[cfg(all(loom, test))]
            pub use loom::cell::UnsafeCell;

            #[cfg(not(all(loom, test)))]
            pub struct UnsafeCell<T>(core::cell::UnsafeCell<T>);
        }

        pub struct PinnedSelfRef {
            #[cfg_attr(not(test), expect(dead_code, reason = "starter"))]
            buf: [u8; 32],
        }

        pub fn simd_dispatch() {
            #[cfg(target_arch = "x86_64")]
            {
                let _ = 1;
            }
            #[cfg(target_arch = "aarch64")]
            {
                let _ = 2;
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let _ = 3;
            }
        }

        #[cfg(test)]
        mod tests {
            #[cfg_attr(miri, ignore)]
            fn helper_test() {}
        }
    "#;
    let legit = ParsedSource::parse(legit_workspace_patterns)
        .expect("legitimate workspace cfg/cfg_attr patterns must parse cleanly");
    assert!(legit.has_inner_attr("#![cfg_attr(not(test), no_std)]"));
    assert!(!legit.has_allow_lint("warnings"));
    assert!(legit.fn_body("simd_dispatch").is_some());
    assert!(!legit.contains_ident("helper_test"));

    // 8) DrillContract::assert_rejects_bypasses & assert_guard_rejects_bypasses
    let contract = DrillContract::new("cfg_bypass.rs")
        .require_struct_repr("Frame", "C")
        .forbid_trait_on_type("Secret", "Copy")
        .require_fn_calls("process", &["verify"]);
    contract.assert_rejects_bypasses(&[
        (
            "cfg(not(test)) in body",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(not(test))] { verify(); } }",
        ),
        (
            "cfg(false) in body",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(false)] verify(); }",
        ),
        (
            "cfg(not(all())) in body",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(not(all()))] verify(); }",
        ),
        (
            "cfg_attr(any(), repr(C))",
            "#[cfg_attr(any(), repr(C))] struct Frame(u8); struct Secret(u8); fn process() { verify(); }",
        ),
        (
            "cfg_attr(true, derive(Copy))",
            "#[repr(C)] struct Frame(u8); #[cfg_attr(true, derive(Copy))] struct Secret(u8); fn process() { verify(); }",
        ),
        (
            "cfg(test) body + trait shadow",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); trait S {} #[cfg(test)] trait S {} fn process() { #[cfg(test)] verify(); }",
        ),
    ]);
    assert_guard_rejects_bypasses(
        "cfg_bypass.rs",
        |_name, src| contract.verify(src),
        &[(
            "De Morgan not(any(test, windows))",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(not(any(test, windows)))] verify(); }",
        )],
    );
}

fn test_unified_visit_taint_shadowing_sealed_reexport_and_cfg_agnostic_safety() {
    use ex_guard_kit::{
        VerifierAuditKind, audit_parsed_verifiers, audit_safety_comments_cfg_agnostic,
        check_safety_comments_cfg_agnostic,
    };
    use std::io::Write;
    use std::process::{Command, Stdio};

    // 1) syn::visit::Visit descent in TaintAnalyzer across Repeat/Struct/Range/Async/Await
    let visit_taint_bypasses = [
        (
            "Expr::Repeat",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let arr = [a == b; 1];
                arr[0]
            }
            "#,
        ),
        (
            "Expr::Struct",
            r#"
            struct Wrap { ok: bool }
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let w = Wrap { ok: a == b };
                w.ok
            }
            "#,
        ),
        (
            "Expr::Range",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let r = 0..((a == b) as usize);
                r.end == 1
            }
            "#,
        ),
        (
            "Expr::Async + Expr::Await",
            r#"
            async fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let fut = async { a == b };
                fut.await
            }
            "#,
        ),
    ];
    for (label, src) in visit_taint_bypasses {
        let parsed = ParsedSource::parse(src).expect("visit taint bypass");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "TaintAnalyzer Visit descent must catch `{label}`"
        );
    }

    // 2) syn::visit::Visit descent in SecretArgFlowAnalyzer across Repeat/Struct/Range/Async
    let flow_visit_cases = [
        ("Repeat", "fn f(s: &[u8]) { let _ = [sink(s); 1]; }"),
        (
            "Struct",
            "struct W { v: bool } fn f(s: &[u8]) { let _ = W { v: sink(s) }; }",
        ),
        ("Range", "fn f(s: &[u8]) { let _ = 0..(sink(s) as usize); }"),
        (
            "Async",
            "async fn f(s: &[u8]) { let _ = async { sink(s) }.await; }",
        ),
    ];
    for (label, src) in flow_visit_cases {
        let parsed = ParsedSource::parse(src).expect("flow visit case");
        let body = parsed.fn_body("f").expect("f body");
        assert!(
            body.has_call_with_tainted_arg(&["sink"], &["s"], &[], &[]),
            "SecretArgFlowAnalyzer Visit descent must detect flow inside `{label}`"
        );
    }

    // 3) use aliases, local fn-pointer bindings, and block-wrapped closures
    let alias_fnptr_closure_cases = [
        (
            "use PartialEq as PE",
            r#"
            use core::cmp::PartialEq as PE;
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                PE::eq(a, b)
            }
            "#,
        ),
        (
            "local fn pointer binding",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = PartialEq::eq;
                cmp(&a, &b)
            }
            "#,
        ),
        (
            "block-wrapped closure in iter().all",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                a.iter().zip(b.iter()).all({ |(&x, &y)| x == y })
            }
            "#,
        ),
    ];
    for (label, src) in alias_fnptr_closure_cases {
        let parsed = ParsedSource::parse(src).expect("alias/fnptr/closure case");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "TaintAnalyzer must catch `{label}`"
        );
    }

    // 4) Same-file shadowed `safe_ct_calls` (`fn ct_eq { a == b }`) vs canonical ct_eq
    let shadowed_ct_eq = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        fn verify(x: &[u8], y: &[u8]) -> bool { ct_eq(x, y) }
        "#,
    )
    .expect("shadowed ct_eq");
    assert!(
        shadowed_ct_eq.fn_params_have_short_circuit_with_helpers(
            &shadowed_ct_eq.fn_body("verify").unwrap(),
            &["ct_eq"]
        ),
        "same-file shadowed fn ct_eq using == must be rejected even when in safe_ct_calls"
    );

    let canonical_ct_eq = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            std::hint::black_box(diff) == 0
        }
        fn verify(x: &[u8], y: &[u8]) -> bool { ct_eq(x, y) }
        "#,
    )
    .expect("canonical ct_eq");
    assert!(
        !canonical_ct_eq.fn_params_have_short_circuit_with_helpers(
            &canonical_ct_eq.fn_body("verify").unwrap(),
            &["ct_eq"]
        ),
        "delegation to canonical constant-time same-file ct_eq must pass"
    );

    // 5) BitwiseAccumulator in if/match: allowed outside loops, rejected inside loops
    let acc_if_outside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            if std::hint::black_box(diff) != 0 { false } else { true }
        }
        "#,
    )
    .expect("acc if outside loop");
    assert!(
        !acc_if_outside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator in top-level if after loop must be allowed"
    );

    let acc_match_outside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            match std::hint::black_box(diff) {
                0 => true,
                _ => false,
            }
        }
        "#,
    )
    .expect("acc match outside loop");
    assert!(
        !acc_match_outside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator in top-level match after loop must be allowed"
    );

    let acc_if_inside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
                if diff != 0 {
                    diff |= 1;
                }
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .expect("acc if inside loop");
    assert!(
        acc_if_inside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator branching inside a loop must be rejected"
    );

    // 6) Source-aware branchless integer select: exact arity & shadow checks
    let select_bad_cases = [
        (
            "shadowed fn black_box",
            r#"
            fn black_box(x: u8) -> u8 { if x == 1 { 1 } else { 0 } }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "shadowed mod hint",
            r#"
            mod hint { pub fn black_box(x: u8) -> u8 { x } }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(hint::black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "non-std use alias as black_box",
            r#"
            use crate::sneaky as black_box;
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "shadowed trait BitOr",
            r#"
            trait BitOr { fn bitor(self, rhs: u8) -> u8; }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(std::hint::black_box(c & 1));
                BitOr::bitor(a & m, b & !m)
            }
            "#,
        ),
        (
            "wrong arity on u8::wrapping_neg",
            r#"
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = u8::wrapping_neg(std::hint::black_box(c & 1), a);
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "wrong arity on method wrapping_sub",
            r#"
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub();
                (a & m) | (b & !m)
            }
            "#,
        ),
    ];
    for (label, src) in select_bad_cases {
        let parsed = ParsedSource::parse(src).expect("select bad case");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            !body.is_branchless_integer_select_in_source(&parsed),
            "branchless select must reject `{label}`"
        );
    }

    let select_good_std_imports = ParsedSource::parse(
        r#"
        use std::hint::black_box;
        use core::ops::BitOr;
        fn ct_select(c: u8, a: u8, b: u8) -> u8 {
            let m = 0u8.wrapping_sub(black_box(c & 1));
            BitOr::bitor(a & m, b & !m)
        }
        "#,
    )
    .expect("select good std imports");
    assert!(
        select_good_std_imports
            .fn_body("ct_select")
            .unwrap()
            .is_branchless_integer_select_in_source(&select_good_std_imports),
        "branchless select with standard std::hint::black_box and core::ops::BitOr must pass"
    );

    // 7) Sealed module re-export leaks
    let sealed_leak_cases = [
        (
            "pub use sealed as exposed",
            "mod sealed { pub trait Sealed {} } pub use sealed as exposed; pub trait TokenVerifier: sealed::Sealed {}",
        ),
        (
            "pub use self::sealed",
            "mod sealed { pub trait Sealed {} } pub use self::sealed; pub trait TokenVerifier: sealed::Sealed {}",
        ),
        (
            "pub use sealed::{self}",
            "mod sealed { pub trait Sealed {} } pub use sealed::{self}; pub trait TokenVerifier: sealed::Sealed {}",
        ),
    ];
    for (label, src) in sealed_leak_cases {
        let parsed = ParsedSource::parse(src).expect("sealed leak case");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.iter().any(|f| {
                f.kind == VerifierAuditKind::UnsealedVerifierTrait && f.item_name == "TokenVerifier"
            }),
            "sealed module re-export `{label}` must be flagged: {findings:?}"
        );
    }

    // 8) Cfg-agnostic safety auditing (API + CLI --mode safety + --stdin-safety)
    let cfg_test_unsafe_src = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        unsafe { *p }
    }
}
";
    let preserved =
        ParsedSource::parse_preserving_tests(cfg_test_unsafe_src).expect("parse_preserving_tests");
    assert!(
        preserved.fn_body("helper").is_some(),
        "parse_preserving_tests must preserve #[cfg(test)] items"
    );
    let cfg_findings =
        audit_safety_comments_cfg_agnostic(cfg_test_unsafe_src).expect("cfg-agnostic audit");
    assert_eq!(
        cfg_findings.len(),
        1,
        "expected 1 finding: {cfg_findings:?}"
    );
    assert_eq!(cfg_findings[0].line, 4);
    assert!(
        check_safety_comments_cfg_agnostic(cfg_test_unsafe_src).is_err(),
        "check_safety_comments_cfg_agnostic must reject undocumented #[cfg(test)] unsafe"
    );

    let cfg_test_documented = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        // SAFETY: test pointer comes from a live local binding.
        unsafe { *p }
    }
}
";
    assert!(
        check_safety_comments_cfg_agnostic(cfg_test_documented).is_ok(),
        "documented #[cfg(test)] unsafe must pass cfg-agnostic safety check"
    );

    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let mut manifest = String::from("{\"requests\":[{\"id\":\"<stdin>\",\"source\":");
    ex_guard_kit::json_mini::push_json_str(&mut manifest, cfg_test_unsafe_src);
    manifest.push_str(",\"checks\":[\"safety\"]}]}");
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --batch-stdin");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(manifest.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        out.status.success(),
        "--batch-stdin must exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 json");
    assert!(
        stdout.contains("\"line\":4,\"kind\":\"missing_safety_comment\""),
        "--batch-stdin must report line 4 missing_safety_comment: {stdout}"
    );
}

fn test_aliased_and_glob_file_inclusion_directives() {
    let contract =
        ex_guard_kit::DrillContract::new("aliased_include_drill.rs").require_pub_fn("entry");

    let forbidden_cases = [
        (
            "aliased core::include",
            r#"
            use core::include as inc;
            pub fn entry() { inc!("payload.rs"); }
            "#,
        ),
        (
            "aliased std::include_str",
            r#"
            use std::include_str as s;
            pub fn entry() -> &'static str { s!("payload.txt") }
            "#,
        ),
        (
            "aliased core::include_bytes",
            r#"
            use core::include_bytes as b;
            pub fn entry() -> &'static [u8] { b!("payload.bin") }
            "#,
        ),
        (
            "nested use tree importing include",
            r#"
            use core::{mem, include as inc};
            pub fn entry() { let _ = mem::size_of::<u8>(); inc!("payload.rs"); }
            "#,
        ),
        (
            "core::* glob import",
            r#"
            use core::*;
            pub fn entry() {}
            "#,
        ),
        (
            "std::* glob import",
            r#"
            use std::*;
            pub fn entry() {}
            "#,
        ),
    ];

    for (label, src) in forbidden_cases {
        let parsed = ParsedSource::parse(src).expect("parse forbidden case");
        assert!(
            parsed.forbidden_file_inclusion_directive().is_some(),
            "forbidden_file_inclusion_directive must reject `{label}`"
        );
        assert!(
            contract.verify(src).is_err(),
            "DrillContract::verify must reject `{label}`"
        );
    }

    let valid_src = r#"
        use core::mem;
        pub fn entry() -> usize { mem::size_of::<u32>() }
    "#;
    let parsed_valid = ParsedSource::parse(valid_src).expect("parse valid");
    assert!(
        parsed_valid.forbidden_file_inclusion_directive().is_none(),
        "valid core::mem import must not trigger forbidden_file_inclusion_directive"
    );
    assert!(
        contract.verify(valid_src).is_ok(),
        "valid drill file without file-inclusion imports must pass"
    );
}

pub fn run() {
    test_safety_comments_and_cfg_test_spoofing();
    test_lexical_safety_comment_bypasses();
    test_part2_cfg_spoofing_use_aliases_and_negative_trait_proof();
    test_kleene_cfg_and_polarity_cfg_attr_normalization();
    test_unified_visit_taint_shadowing_sealed_reexport_and_cfg_agnostic_safety();
    test_aliased_and_glob_file_inclusion_directives();
}
