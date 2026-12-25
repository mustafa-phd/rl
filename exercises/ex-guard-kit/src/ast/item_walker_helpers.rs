//! دوال مساعدة مستخرجة من `item_walker.rs` للحفاظ على حدّ 600 سطر.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use syn::{Attribute, Expr, ExprLit, Item, Lit, Meta, Stmt};

use super::aliases::alias_resolves_to;
use super::cfg::attrs_is_test_only;
use super::macros::MacroTokenItem;

pub(super) fn collect_items_from_macro_token(tok: MacroTokenItem<'_>, out: &mut Vec<Item>) {
    match tok {
        MacroTokenItem::File(file) => {
            out.extend(file.items.iter().cloned());
        }
        MacroTokenItem::Stmt(Stmt::Item(item)) => {
            out.push(item.clone());
        }
        MacroTokenItem::Stmt(Stmt::Macro(sm)) => {
            out.push(Item::Macro(syn::ItemMacro {
                attrs: sm.attrs.clone(),
                ident: None,
                mac: sm.mac.clone(),
                semi_token: sm.semi_token,
            }));
        }
        MacroTokenItem::Block(blk) => {
            for stmt in &blk.stmts {
                match stmt {
                    Stmt::Item(item) => out.push(item.clone()),
                    Stmt::Macro(sm) => out.push(Item::Macro(syn::ItemMacro {
                        attrs: sm.attrs.clone(),
                        ident: None,
                        mac: sm.mac.clone(),
                        semi_token: sm.semi_token,
                    })),
                    _ => {}
                }
            }
        }
        MacroTokenItem::Expr(_) | MacroTokenItem::Stmt(_) | MacroTokenItem::TokenTrees(_) => {}
    }
}

pub(super) fn is_include_macro_path(
    path: &syn::Path,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if name == "include" {
        return path.segments.len() == 1
            || (path.segments.len() == 2
                && matches!(path.segments[0].ident.to_string().as_str(), "core" | "std"));
    }
    path.segments.len() == 1 && alias_resolves_to(&name, "include", aliases)
}

pub(super) fn extract_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if let Meta::NameValue(nv) = &attr.meta
            && nv.path.is_ident("path")
            && let Expr::Lit(ExprLit {
                lit: Lit::Str(lit_str),
                ..
            }) = &nv.value
        {
            return Some(lit_str.value());
        }
    }
    None
}

pub(super) fn resolve_contained_external_file(
    rel_path: &str,
    is_path_mod: bool,
    cur_file: &Path,
    crate_root: &Path,
    mod_dir_stack: &[String],
) -> Option<PathBuf> {
    let base_dir = cur_file.parent()?;
    let candidate = if is_path_mod && !mod_dir_stack.is_empty() {
        let mut nested_dir = base_dir.to_path_buf();
        for seg in mod_dir_stack {
            nested_dir.push(seg);
        }
        let nested_candidate = nested_dir.join(rel_path);
        if nested_candidate.is_file() {
            nested_candidate
        } else {
            base_dir.join(rel_path)
        }
    } else {
        base_dir.join(rel_path)
    };

    let canonical_target = candidate.canonicalize().ok()?;
    let canonical_root = crate_root.canonicalize().ok()?;
    if !canonical_target.starts_with(&canonical_root) || !canonical_target.is_file() {
        return None;
    }
    Some(canonical_target)
}

pub(super) fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

pub(super) fn item_is_cfg_test(item: &Item) -> bool {
    attrs_is_test_only(item_attrs(item))
}
