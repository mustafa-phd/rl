//! اختبارات تراجع تغطّي ثغرات المعرّفات الخام (`r#...`) وتعريفات الأنواع داخل `macro_rules!`.

#![cfg(test)]
use ex_ast_core::ParsedSource;

#[test]
fn raw_identifiers_cannot_bypass_source_types_queries() {
    let src = r#"
        #[derive(Clone, Debug)]
        #[repr(C)]
        #[non_exhaustive]
        pub struct r#Secret(String);

        #[derive(Debug)]
        #[non_exhaustive]
        pub enum r#ApiError {
            r#Invalid,
        }

        #[derive(Copy, Clone)]
        pub union r#RawUnion {
            pub a: u32,
            pub b: f32,
        }

        pub struct r#Token {
            r#inner: Vec<r#Secret>,
        }

        pub struct r#ExposedToken {
            pub r#inner: *mut u8,
        }

        pub struct r#BorrowedView<'a> {
            r#slice: &'a r#Secret,
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse raw-ident sample");

    assert!(parsed.struct_has_derive("Secret", "Clone"));
    assert!(parsed.struct_has_repr("Secret", "C"));
    assert!(parsed.type_has_non_exhaustive("Secret"));
    assert!(parsed.type_has_non_exhaustive("ApiError"));
    assert!(parsed.newtype_field_is_private("Secret"));

    assert!(parsed.type_implements_or_derives("Secret", "Clone"));
    assert!(parsed.type_implements_or_derives("ApiError", "Debug"));
    assert!(parsed.type_implements_or_derives("RawUnion", "Copy"));

    assert!(parsed.struct_field_is_private("Token", "inner"));
    assert!(!parsed.struct_field_is_private("ExposedToken", "inner"));
    assert!(parsed.struct_field_type_contains_any_ident("Token", "inner", &["Secret"]));

    // queries.rs alignment
    assert!(parsed.struct_field_type_contains_mut_ptr("ExposedToken", "inner"));
    assert!(parsed.struct_has_borrowed_fields_with_lifetime("BorrowedView", &["slice"], "Secret"));
    assert!(parsed.struct_has_field_referencing_ident("Token", "Secret"));
    assert!(parsed.enum_has_variants("ApiError", &["Invalid"]));
}

#[test]
fn raw_identifier_cannot_hide_public_newtype_or_missing_non_exhaustive() {
    let bad_src = r#"
        pub struct r#Secret(pub String);
        pub enum r#ApiError { Failed }
    "#;
    let parsed = ParsedSource::parse(bad_src).expect("parse adversarial raw-ident sample");

    assert!(
        !parsed.newtype_field_is_private("Secret"),
        "r#Secret with pub field must fail newtype_field_is_private"
    );
    assert!(
        !parsed.type_has_non_exhaustive("ApiError"),
        "r#ApiError without #[non_exhaustive] must fail type_has_non_exhaustive"
    );
    assert!(
        !parsed.struct_has_derive("Secret", "Zeroize"),
        "r#Secret without derive(Zeroize) must fail struct_has_derive"
    );
}

#[test]
fn macro_rules_transcribers_emit_struct_enum_and_union_events() {
    let src = r#"
        macro_rules! gen_types {
            () => {
                #[derive(Clone, Debug)]
                pub struct Secret(String);

                #[derive(Clone)]
                pub enum ApiError {
                    Bad,
                }

                #[derive(Copy, Clone)]
                pub union RawPayload {
                    pub x: u32,
                    pub y: f32,
                }
            };
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse macro_rules concrete items");

    assert!(
        parsed.type_implements_or_derives("Secret", "Clone"),
        "struct inside macro_rules! transcriber must be detected by type_implements_or_derives"
    );
    assert!(
        parsed.struct_has_derive("Secret", "Debug"),
        "struct inside macro_rules! transcriber must be detected by struct_has_derive"
    );
    assert!(
        parsed.type_implements_or_derives("ApiError", "Clone"),
        "enum inside macro_rules! transcriber must be detected by type_implements_or_derives"
    );
    assert!(
        parsed.type_implements_or_derives("RawPayload", "Copy"),
        "union inside macro_rules! transcriber must be detected by type_implements_or_derives"
    );
}

#[test]
fn macro_rules_mixed_metavar_and_deep_nesting_stay_bounded() {
    let src = r#"
        macro_rules! gen_mixed {
            ($name:ident) => {
                pub struct $name(u8);
                #[derive(Clone)]
                pub struct ConcreteSecret(String);
            };
        }

        macro_rules! deeply_nested {
            () => {
                { { { { { { { { { { { { { { { { { { { {
                    #[derive(Clone)]
                    pub struct TooDeep(u8);
                } } } } } } } } } } } } } } } } } } } }
            };
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse mixed and deeply nested macro_rules");
    assert!(parsed.struct_has_derive("ConcreteSecret", "Clone"));
    assert!(parsed.type_implements_or_derives("ConcreteSecret", "Clone"));
    // Deeply nested macro beyond MAX_MACRO_RECURSION_DEPTH terminates safely without overflow.
    let _ = parsed.struct_has_derive("TooDeep", "Clone");
}

#[test]
fn path_is_ident_raw_matches_plain_and_raw_single_segment_paths() {
    use ex_ast_core::shared::path_is_ident_raw;

    let plain: syn::Path = syn::parse_str("cfg").expect("parse plain path");
    let raw: syn::Path = syn::parse_str("r#cfg").expect("parse raw path");
    let qualified: syn::Path = syn::parse_str("core::cfg").expect("parse qualified path");
    let leading: syn::Path = syn::parse_str("::cfg").expect("parse leading colon path");
    let generic: syn::Path = syn::parse_str("Option<u8>").expect("parse generic path");

    assert!(path_is_ident_raw(&plain, "cfg"));
    assert!(path_is_ident_raw(&raw, "cfg"));
    assert!(path_is_ident_raw(&raw, "r#cfg"));
    assert!(!path_is_ident_raw(&raw, "cfg_attr"));
    assert!(!path_is_ident_raw(&qualified, "cfg"));
    assert!(!path_is_ident_raw(&leading, "cfg"));
    assert!(!path_is_ident_raw(&generic, "Option"));
}

#[test]
fn raw_ident_attrs_cfg_derive_lint_path_and_forbid_cannot_bypass_ast_core() {
    use ex_ast_core::ast::attrs::attrs_derive_line_with_polarity;
    use ex_ast_core::ast::cfg::CfgPolarity;
    use ex_ast_core::ast::{
        attrs_has_cfg_ident, attrs_has_effective_ident_in_prod, attrs_is_false_in_prod,
        attrs_is_test_only,
    };
    use ex_ast_core::shared::{attrs_have_test_fn_attr, has_derive_attr};

    let src = r#"#![r#forbid(r#unsafe_code)]
#![r#cfg_attr(r#all(), r#no_std)]

#[r#derive(r#Debug)]
#[r#repr(r#C)]
#[r#non_exhaustive]
pub struct Token(u8);

#[r#cfg(r#test)]
fn only_in_test() {}

#[r#cfg(r#false)]
fn dead_in_prod() {}

#[r#test]
fn unit_test_fn() {}

#[r#cfg(r#all(r#kani))]
fn kani_proof() {}

#[r#cfg_attr(r#all(), r#allow(r#unsafe_code))]
pub fn sneaky_allow() {}

#[r#path = "sneaky.rs"]
mod external_mod;
"#;

    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse raw-ident attrs");
    let file = parsed.file();

    assert!(
        parsed.has_inner_attr("#![forbid(unsafe_code)]"),
        "#![r#forbid(r#unsafe_code)] must match #![forbid(unsafe_code)]"
    );
    assert!(
        parsed.has_inner_attr("#![no_std]"),
        "#![r#cfg_attr(r#all(), r#no_std)] must satisfy #![no_std]"
    );
    assert!(
        attrs_has_effective_ident_in_prod(&file.attrs, "no_std"),
        "attrs_has_effective_ident_in_prod must recognize r#cfg_attr/r#all/r#no_std"
    );

    assert!(parsed.struct_has_derive("Token", "Debug"));
    assert!(parsed.struct_has_repr("Token", "C"));
    assert!(parsed.type_has_non_exhaustive("Token"));
    assert!(parsed.has_allow_lint("unsafe_code"));
    assert_eq!(
        parsed.forbidden_file_inclusion_directive(),
        Some("#[path = ...]"),
        "#[r#path = \"...\"] must be caught as forbidden file inclusion"
    );

    let syn::Item::Struct(token_st) = &file.items[0] else {
        panic!("expected struct Token");
    };
    assert!(has_derive_attr(&token_st.attrs, "Debug"));
    // Verify exact span line number preservation (`#[r#derive(r#Debug)]` is on line 4).
    assert_eq!(
        attrs_derive_line_with_polarity(&token_st.attrs, "Debug", CfgPolarity::MustHold),
        Some(4)
    );

    let syn::Item::Fn(only_test) = &file.items[1] else {
        panic!("expected fn only_in_test");
    };
    assert!(attrs_is_test_only(&only_test.attrs));
    assert!(attrs_is_false_in_prod(&only_test.attrs));

    let syn::Item::Fn(dead_fn) = &file.items[2] else {
        panic!("expected fn dead_in_prod");
    };
    assert!(attrs_is_false_in_prod(&dead_fn.attrs));

    let syn::Item::Fn(test_fn) = &file.items[3] else {
        panic!("expected fn unit_test_fn");
    };
    assert!(attrs_have_test_fn_attr(&test_fn.attrs));

    let syn::Item::Fn(kani_fn) = &file.items[4] else {
        panic!("expected fn kani_proof");
    };
    assert!(attrs_has_cfg_ident(&kani_fn.attrs, "kani"));
}

#[cfg(feature = "taint")]
#[test]
fn branchless_select_rejects_raw_ident_and_non_std_glob_shadowing() {
    let valid_src = r#"
        use std::hint::black_box;
        use core::ops::*;
        pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let mask = 0u8.r#wrapping_sub(choice & 1);
            black_box((a & mask) | (b & !mask))
        }
    "#;
    let valid = ParsedSource::parse(valid_src).expect("parse valid branchless select");
    let body = valid
        .unique_fn_body("lib.rs", "ct_select")
        .expect("fn body");
    assert!(
        body.is_branchless_integer_select_in_source(&valid),
        "std/core globs and raw wrapping_sub must remain valid"
    );

    for (label, prefix) in [
        ("fn r#black_box", "fn r#black_box(x: u8) -> u8 { x }"),
        ("use fake::*", "use fake::*;"),
        ("use fake::r#black_box", "use fake::r#black_box;"),
    ] {
        let bad_src = format!(
            r#"
            {prefix}
            pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{
                let mask = 0u8.wrapping_sub(choice & 1);
                r#black_box((a & mask) | (b & !mask))
            }}
            "#
        );
        let parsed = ParsedSource::parse(&bad_src).expect("parse shadowed branchless select");
        let body = parsed
            .unique_fn_body("lib.rs", "ct_select")
            .expect("fn body");
        assert!(
            !body.is_branchless_integer_select_in_source(&parsed),
            "branchless select must reject `{label}`"
        );
    }
}

#[test]
fn callable_ref_detects_value_bindings_const_items_higher_order_and_use_aliases() {
    let cases = [
        (
            "local value binding Option::unwrap",
            "pub fn f(x: Option<u8>) -> u8 { let g = Option::unwrap; g(x) }",
            "unwrap",
        ),
        (
            "use alias Option as O; O::unwrap",
            "use core::option::Option as O; pub fn f(x: Option<u8>) -> u8 { let g = O::unwrap; g(x) }",
            "unwrap",
        ),
        (
            "const item holding Option::unwrap",
            "const UNWRAP_U8: fn(Option<u8>) -> u8 = Option::unwrap; pub fn f(x: Option<u8>) -> u8 { UNWRAP_U8(x) }",
            "unwrap",
        ),
        (
            "higher-order argument .map(Option::unwrap)",
            "pub fn f(xs: [Option<u8>; 2]) -> [u8; 2] { xs.map(Option::unwrap) }",
            "unwrap",
        ),
        (
            "use alias panic_any as boom",
            "use std::panic::panic_any as boom; pub fn f() -> ! { let g = boom; g(1u8) }",
            "panic_any",
        ),
        (
            "imported single-segment panic_any value",
            "use std::panic::panic_any; pub fn f() -> ! { let g = panic_any; g(1u8) }",
            "panic_any",
        ),
        (
            "qualified std::slice::split_at_mut value binding",
            "pub fn f(b: &mut [u8]) { let g = <[u8]>::split_at_mut; let _ = g(b, 0); }",
            "split_at_mut",
        ),
    ];

    for (label, src, callee) in cases {
        let parsed = ParsedSource::parse(src).expect("parse callable ref sample");
        assert!(
            parsed.contains_callable_ref(callee),
            "ParsedSource::contains_callable_ref must detect `{label}`"
        );
        if label != "const item holding Option::unwrap" {
            let body = parsed.unique_fn_body("lib.rs", "f").expect("fn f");
            assert!(
                body.contains_callable_ref_in_source(&parsed, callee),
                "FnBody::contains_callable_ref_in_source must detect `{label}`"
            );
        }
    }

    // Benign local variable named `expect` must not trigger a false positive.
    let benign =
        ParsedSource::parse("pub fn f(x: usize) -> bool { let expect = 4usize; x == expect }")
            .expect("parse benign local");
    assert!(
        !benign.contains_callable_ref("expect"),
        "benign local variable named `expect` must not trigger contains_callable_ref"
    );
    let body = benign.unique_fn_body("lib.rs", "f").expect("fn f");
    assert!(!body.contains_callable_ref_in_source(&benign, "expect"));
}

#[test]
fn core_and_std_ops_indexing_and_arith_ufcs_detected_without_local_false_positives() {
    let index_cases = [
        (
            "core::ops::Index::index call",
            "pub fn f(s: &[u8]) -> u8 { *core::ops::Index::index(s, 0) }",
        ),
        (
            "std::ops::IndexMut::index_mut call",
            "pub fn f(s: &mut [u8]) -> u8 { *std::ops::IndexMut::index_mut(s, 0) }",
        ),
        (
            "UFCS <[u8] as core::ops::Index<usize>>::index",
            "pub fn f(s: &[u8]) -> u8 { *<[u8] as core::ops::Index<usize>>::index(s, 0) }",
        ),
        (
            "aliased Index as Idx value binding",
            "use core::ops::Index as Idx; pub fn f(s: &[u8]) -> u8 { let g = Idx::index; *g(s, 0) }",
        ),
        (
            "method call .index() with core::ops::Index imported",
            "use core::ops::Index; pub fn f(s: &[u8]) -> u8 { *s.index(0) }",
        ),
    ];
    for (label, src) in index_cases {
        let parsed = ParsedSource::parse(src).expect("parse index ops sample");
        let body = parsed.unique_fn_body("lib.rs", "f").expect("fn f");
        assert!(
            body.has_index_expr_in_source(&parsed),
            "has_index_expr_in_source must detect `{label}`"
        );
    }

    let arith_cases = [
        (
            "core::ops::Add::add call",
            "pub fn f(a: usize, b: usize) -> usize { core::ops::Add::add(a, b) }",
        ),
        (
            "std::ops::Sub::sub value binding",
            "pub fn f(a: usize, b: usize) -> usize { let g = std::ops::Sub::sub; g(a, b) }",
        ),
        (
            "core::ops::MulAssign::mul_assign call",
            "pub fn f(mut a: usize, b: usize) -> usize { core::ops::MulAssign::mul_assign(&mut a, b); a }",
        ),
        (
            "aliased Add as A UFCS",
            "use core::ops::Add as A; pub fn f(a: usize, b: usize) -> usize { <usize as A>::add(a, b) }",
        ),
        (
            "method call .add() with std::ops::Add imported",
            "use std::ops::Add; pub fn f(a: usize, b: usize) -> usize { a.add(b) }",
        ),
    ];
    for (label, src) in arith_cases {
        let parsed = ParsedSource::parse(src).expect("parse arith ops sample");
        let body = parsed.unique_fn_body("lib.rs", "f").expect("fn f");
        assert!(
            body.has_unchecked_arith_op_in_source(&parsed),
            "has_unchecked_arith_op_in_source must detect `{label}`"
        );
    }

    // Positive controls: local variables named `index`, `add`, `sub` must pass cleanly.
    let benign_src = r#"
        pub fn f(s: &[u8], n: usize) -> Option<usize> {
            let index = 0usize;
            let add = 1usize;
            let sub = 0usize;
            let _ = s.get(index)?;
            n.checked_add(add)?.checked_sub(sub)
        }
    "#;
    let benign = ParsedSource::parse(benign_src).expect("parse benign locals");
    let body = benign.unique_fn_body("lib.rs", "f").expect("fn f");
    assert!(!body.has_index_expr());
    assert!(!body.has_index_expr_in_source(&benign));
    assert!(!body.has_unchecked_arith_op());
    assert!(!body.has_unchecked_arith_op_in_source(&benign));
}
