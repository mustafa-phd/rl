//! فحص استدعاءات الماكرو وتعريفات `macro_rules!` للوصول غير المتطاير للمؤشرات.

use std::ops::ControlFlow;

use syn::buffer::Cursor;
use syn::parse::ParseStream;
use syn::{Block, ImplItem, Item, TraitItem};

use super::super::super::walker::AstEvent;
use super::super::super::{ParsedSource, walk_macro_cursor_tokens};
use super::helpers::cursor_has_non_volatile_ptr_access;

pub(super) fn macro_rules_item_has_non_volatile_ptr_access(
    im: &syn::ItemMacro,
    in_unsafe: bool,
) -> bool {
    walk_macro_cursor_tokens(&im.mac, |cursor| {
        if let Some((p1, next1)) = cursor.punct()
            && p1.as_char() == '='
            && let Some((p2, next2)) = next1.punct()
            && p2.as_char() == '>'
            && let Some((body, _, _, _)) = next2.any_group()
            && cursor_has_non_volatile_ptr_access(body, in_unsafe)
        {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })
    .is_break()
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
            .parse_body_with(|input: ParseStream<'_>| {
                input.step(|cursor| {
                    Ok((
                        cursor_has_non_volatile_ptr_access(*cursor, true),
                        Cursor::empty(),
                    ))
                })
            })
            .unwrap_or(false)
    {
        return true;
    }
    if let Some(parsed) = file_source
        && let Some(seg) = mac.path.segments.last()
        && crate::shared::with_raw_ident(&seg.ident, |name| {
            macro_rules_body_has_non_volatile_ptr_access(name, parsed, in_unsafe)
        })
    {
        return true;
    }
    false
}
