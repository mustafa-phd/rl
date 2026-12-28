//! فحص استدعاءات الماكرو وتعريفات `macro_rules!` للوصول غير المتطاير للمؤشرات.

use proc_macro2::TokenTree;
use syn::{Block, ImplItem, Item, TraitItem};

use super::super::super::ParsedSource;
use super::super::super::walker::AstEvent;
use super::helpers::{
    parse_token_trees, token_trees_have_non_volatile_ptr_access,
    tokens_have_non_volatile_ptr_access,
};

pub(super) fn macro_rules_item_has_non_volatile_ptr_access(
    im: &syn::ItemMacro,
    in_unsafe: bool,
) -> bool {
    im.mac
        .parse_body_with(parse_token_trees)
        .is_ok_and(|trees| {
            trees.windows(3).any(|win| {
                matches!(
                    win,
                    [TokenTree::Punct(p1), TokenTree::Punct(p2), TokenTree::Group(body)]
                        if p1.as_char() == '='
                            && p2.as_char() == '>'
                            && tokens_have_non_volatile_ptr_access(body.stream(), in_unsafe)
                )
            })
        })
}

fn macro_rules_body_has_non_volatile_ptr_access(
    macro_name: &str,
    parsed: &ParsedSource,
    in_unsafe: bool,
) -> bool {
    fn check_block(block: &Block, macro_name: &str, in_unsafe: bool) -> bool {
        super::super::super::walker::any_in_block(block, |ev| match ev {
            AstEvent::Item(item) => check_item(item, macro_name, in_unsafe),
            _ => false,
        })
    }
    fn check_item(item: &Item, macro_name: &str, in_unsafe: bool) -> bool {
        match item {
            Item::Macro(im)
                if im.mac.path.is_ident("macro_rules")
                    && im.ident.as_ref().is_some_and(|id| id == macro_name) =>
            {
                macro_rules_item_has_non_volatile_ptr_access(im, in_unsafe)
            }
            Item::Mod(m) => m
                .content
                .as_ref()
                .is_some_and(|(_, sub)| sub.iter().any(|i| check_item(i, macro_name, in_unsafe))),
            Item::Fn(f) => check_block(&f.block, macro_name, in_unsafe),
            Item::Impl(imp) => imp.items.iter().any(|ii| {
                matches!(ii, ImplItem::Fn(m) if check_block(&m.block, macro_name, in_unsafe))
            }),
            Item::Trait(tr) => tr.items.iter().any(|ti| {
                matches!(
                    ti,
                    TraitItem::Fn(m) if m.default.as_ref().is_some_and(|b| check_block(b, macro_name, in_unsafe))
                )
            }),
            _ => false,
        }
    }
    parsed
        .file()
        .items
        .iter()
        .any(|i| check_item(i, macro_name, in_unsafe))
}

pub(super) fn check_macro_invocation(
    mac: &syn::Macro,
    in_unsafe: bool,
    file_source: Option<&ParsedSource>,
) -> bool {
    if in_unsafe
        && mac
            .parse_body_with(parse_token_trees)
            .is_ok_and(|trees| token_trees_have_non_volatile_ptr_access(&trees, true))
    {
        return true;
    }
    if let Some(parsed) = file_source
        && let Some(seg) = mac.path.segments.last()
        && macro_rules_body_has_non_volatile_ptr_access(&seg.ident.to_string(), parsed, in_unsafe)
    {
        return true;
    }
    false
}
