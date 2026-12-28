//! اختبارات الوحدة لمحوّل الأنواع الكسول الموحّد (`substitute_type_params` و`expand_aliases_in_arg`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::Type;

use super::LocalTypeResolver;
use super::scope::ExpandCtx;
use super::subst::substitute_type_params;

fn parse_ty(src: &str) -> Type {
    syn::parse_str(src).expect("valid Rust type")
}

#[test]
fn no_substitution_returns_borrowed_for_all_compound_variants() {
    let replacement = parse_ty("u64");
    let subst = HashMap::from([("T", Cow::Borrowed(&replacement))]);

    let cases = [
        "Vec<String>",
        "std::collections::HashMap<String, Vec<u8>>",
        "<String as Iterator>::Item",
        "impl Fn(u8, String) -> bool",
        "(u8, String, Option<bool>)",
        "()",
        "impl Iterator<Item = u8> + Send",
        "dyn Fn(u8) -> String + Sync",
        "fn(u8, &str) -> Option<bool>",
    ];

    for src in cases {
        let ty = parse_ty(src);
        let out = substitute_type_params(&ty, &subst, 0);
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "expected Cow::Borrowed for `{src}` when `T` does not appear"
        );
    }
}

#[test]
fn matching_substitution_returns_owned_with_replaced_types() {
    let replacement = parse_ty("u64");
    let subst = HashMap::from([("T", Cow::Borrowed(&replacement))]);

    let cases = [
        ("Vec<T>", "Vec < u64 >"),
        ("<T as Iterator>::Item", "< u64 as Iterator > :: Item"),
        ("(u8, T, bool)", "(u8 , u64 , bool)"),
        (
            "impl Iterator<Item = T> + Send",
            "impl Iterator < Item = u64 > + Send",
        ),
        ("dyn Fn(T) -> bool + Sync", "dyn Fn (u64) -> bool + Sync"),
        ("fn(u8, T) -> Option<T>", "fn (u8 , u64) -> Option < u64 >"),
    ];

    for (src, expected) in cases {
        let ty = parse_ty(src);
        let out = substitute_type_params(&ty, &subst, 0);
        assert!(
            matches!(out, Cow::Owned(_)),
            "expected Cow::Owned for `{src}` when `T` is substituted"
        );
        assert_eq!(out.to_token_stream().to_string(), expected);
    }
}

#[test]
fn expand_aliases_in_arg_returns_borrowed_when_no_alias_matches() {
    let src = r#"
        type Secret = [u8; 32];
        type Wrap<T> = Option<T>;
        mod inner {
            type InnerAlias = u16;
        }
    "#;
    let file = syn::parse_file(src).expect("valid Rust file");
    let resolver = LocalTypeResolver::from_file(&file);
    let ctx = ExpandCtx {
        mods: &resolver.mods,
        mod_path: &[],
        allow_multi_segment: false,
    };

    let cases = [
        "Vec<String>",
        "<String as Iterator>::Item",
        "(u8, String)",
        "impl Iterator<Item = u8> + Send",
        "dyn Fn(u8) -> String + Sync",
        "fn(u8, &str) -> Option<bool>",
    ];

    let mut visiting = HashSet::new();
    for ty_src in cases {
        let ty = parse_ty(ty_src);
        let out = resolver
            .type_aliases
            .expand_aliases_in_arg(&ty, ctx, &mut visiting, 0);
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "expected Cow::Borrowed (zero alloc) for `{ty_src}` when no alias matches"
        );
        assert!(visiting.is_empty(), "visiting set must be clean after call");
    }
}

#[test]
fn expand_aliases_in_arg_expands_all_compound_and_scoped_aliases() {
    let src = r#"
        type Byte = u8;
        type Pair<T> = (T, Byte);
        mod nested {
            type Inner = u16;
            pub type Scoped = Vec<Inner>;
        }
    "#;
    let file = syn::parse_file(src).expect("valid Rust file");
    let resolver = LocalTypeResolver::from_file(&file);
    let ctx = ExpandCtx {
        mods: &resolver.mods,
        mod_path: &[],
        allow_multi_segment: false,
    };

    let cases = [
        ("Vec<Pair<String>>", "Vec < (String , u8) >"),
        ("<Byte as Iterator>::Item", "< u8 as Iterator > :: Item"),
        ("(Byte, nested::Scoped)", "(u8 , Vec < u16 >)"),
        (
            "impl Iterator<Item = Pair<u32>> + Send",
            "impl Iterator < Item = (u32 , u8) > + Send",
        ),
        (
            "dyn Trait<Assoc: Into<Byte>> + Sync",
            "dyn Trait < Assoc : Into < u8 > > + Sync",
        ),
        (
            "dyn Fn(Byte) -> Pair<bool> + Sync",
            "dyn Fn (u8) -> (bool , u8) + Sync",
        ),
        (
            "fn(Byte, &Pair<str>) -> Option<nested::Scoped>",
            "fn (u8 , & (str , u8)) -> Option < Vec < u16 > >",
        ),
    ];

    let mut visiting = HashSet::new();
    for (ty_src, expected) in cases {
        let ty = parse_ty(ty_src);
        let out = resolver
            .type_aliases
            .expand_aliases_in_arg(&ty, ctx, &mut visiting, 0);
        assert!(
            matches!(out, Cow::Owned(_)),
            "expected Cow::Owned for `{ty_src}` when alias matches"
        );
        assert_eq!(out.to_token_stream().to_string(), expected);
        assert!(visiting.is_empty(), "visiting set must be clean after call");
    }
}
