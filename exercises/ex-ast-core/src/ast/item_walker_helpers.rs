//! دوال مساعدة مستخرجة من `item_walker.rs` للحفاظ على حدّ 600 سطر.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use syn::{Attribute, Expr, ExprLit, Item, Lit, Meta, Stmt};

use super::aliases::alias_resolves_to;
use super::cfg::attrs_is_test_only;
use super::macros::MacroTokenItem;

pub(crate) fn collect_items_from_macro_token(tok: MacroTokenItem<'_>, out: &mut Vec<Item>) {
    let push_stmt = |stmt: Stmt, out: &mut Vec<Item>| match stmt {
        Stmt::Item(item) => out.push(item),
        Stmt::Macro(sm) => out.push(Item::Macro(syn::ItemMacro {
            attrs: sm.attrs,
            ident: None,
            mac: sm.mac,
            semi_token: sm.semi_token,
        })),
        _ => {}
    };
    match tok {
        MacroTokenItem::File(file) => out.extend(file.items),
        MacroTokenItem::Stmt(stmt) => push_stmt(*stmt, out),
        MacroTokenItem::Block(blk) => {
            for stmt in blk.stmts {
                push_stmt(stmt, out);
            }
        }
        MacroTokenItem::Expr(_) | MacroTokenItem::TokenTrees(_) => {}
    }
}

pub(crate) fn is_include_macro_path(
    path: &syn::Path,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    is_builtin_macro_path(path, "include", aliases)
}

fn is_builtin_macro_path(
    path: &syn::Path,
    target: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    crate::shared::with_raw_ident(&last.ident, |name| {
        if name == target {
            return path.segments.len() == 1
                || (path.segments.len() == 2
                    && crate::shared::with_raw_ident(&path.segments[0].ident, |first| {
                        matches!(first, "core" | "std")
                    }));
        }
        path.segments.len() == 1 && alias_resolves_to(name, target, aliases)
    })
}

const MAX_CONCAT_EVAL_DEPTH: usize = 16;

fn eval_const_path_expr(
    expr: &Expr,
    aliases: &HashMap<String, Vec<String>>,
    crate_root: Option<&Path>,
    depth: usize,
) -> Option<String> {
    if depth > MAX_CONCAT_EVAL_DEPTH {
        return None;
    }
    match expr {
        Expr::Paren(p) => eval_const_path_expr(&p.expr, aliases, crate_root, depth + 1),
        Expr::Group(g) => eval_const_path_expr(&g.expr, aliases, crate_root, depth + 1),
        Expr::Lit(el) => match &el.lit {
            Lit::Str(s) => Some(s.value()),
            Lit::Char(c) => Some(c.value().to_string()),
            Lit::Int(i) => Some(i.base10_digits().to_owned()),
            Lit::Bool(b) => Some(b.value.to_string()),
            _ => None,
        },
        Expr::Macro(em) => {
            if is_builtin_macro_path(&em.mac.path, "concat", aliases) {
                let args = em
                    .mac
                    .parse_body_with(
                        syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                    )
                    .ok()?;
                let mut buf = String::new();
                for arg in &args {
                    let piece = eval_const_path_expr(arg, aliases, crate_root, depth + 1)?;
                    buf.push_str(&piece);
                }
                return Some(buf);
            }
            if is_builtin_macro_path(&em.mac.path, "env", aliases) {
                let key = em.mac.parse_body::<syn::LitStr>().ok()?;
                if key.value() == "CARGO_MANIFEST_DIR" {
                    return crate_root.and_then(|p| p.to_str().map(ToOwned::to_owned));
                }
                return None;
            }
            None
        }
        _ => None,
    }
}

/// يقيّم مسارًا ثابتًا داخل `include!(...)` بما في ذلك سلاسل النص المباشرة و`concat!(...)`
/// المتداخلة و`env!("CARGO_MANIFEST_DIR")` مع حدّ عمق صارم، ويعيد `None` للتعابير غير القابلة للتقييم.
pub(crate) fn eval_const_include_path(
    mac: &syn::Macro,
    aliases: &HashMap<String, Vec<String>>,
    crate_root: Option<&Path>,
) -> Option<String> {
    if let Ok(lit) = mac.parse_body::<syn::LitStr>() {
        return Some(lit.value());
    }
    let expr = mac.parse_body::<Expr>().ok()?;
    eval_const_path_expr(&expr, aliases, crate_root, 0)
}

pub(crate) fn extract_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if let Meta::NameValue(nv) = &attr.meta
            && crate::shared::path_is_ident_raw(&nv.path, "path")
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

pub(crate) fn resolve_contained_external_file(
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

pub(super) use crate::shared::item_attrs;

pub(crate) fn item_is_cfg_test(item: &Item) -> bool {
    attrs_is_test_only(item_attrs(item))
}
