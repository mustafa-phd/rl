use ex_guard_kit::{
    DrillContract, ParsedBlock, ParsedSource, VerifierAuditKind, assert_guard_rejects_bypasses,
    audit_parsed_verifiers,
};

fn test_kleene_cfg_not_test_bypasses() {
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
}

fn test_kleene_cfg_always_false_stripping() {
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
}

fn test_kleene_cfg_attr_positive_and_negative_polarity() {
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
}

fn test_kleene_cfg_test_shadowing_and_malformed_cfg() {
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
}

fn test_kleene_cfg_legit_patterns_and_contract_bypasses() {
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

pub(super) fn run() {
    test_kleene_cfg_not_test_bypasses();
    test_kleene_cfg_always_false_stripping();
    test_kleene_cfg_attr_positive_and_negative_polarity();
    test_kleene_cfg_test_shadowing_and_malformed_cfg();
    test_kleene_cfg_legit_patterns_and_contract_bypasses();
}
