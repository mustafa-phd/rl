//! مساعدات فحص الكتل الميتة والتظليل والـ stubs لدوال الزمن الثابت (`ct_and_headers`).

use std::collections::HashMap;

use ex_ast_core::ast::alias_resolves_to;
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, unwrap_expr, with_stripped_ident,
};
use syn::{Block, Expr, Item, Pat, Path, Stmt, UseTree};

pub(super) fn call_is_black_box_path(path: &Path, aliases: &HashMap<String, Vec<String>>) -> bool {
    let segs = &path.segments;
    let len = segs.len();
    (len >= 3
        && ident_in_raw(&segs[len - 3].ident, &["std", "core"])
        && ident_eq_raw(&segs[len - 2].ident, "hint")
        && ident_eq_raw(&segs[len - 1].ident, "black_box"))
        || (len == 2
            && with_stripped_ident(&segs[0].ident, |s| {
                s == "hint" || alias_resolves_to(s, "hint", aliases)
            })
            && ident_eq_raw(&segs[1].ident, "black_box"))
        || (len == 1
            && with_stripped_ident(&segs[0].ident, |s| {
                s == "black_box" || alias_resolves_to(s, "black_box", aliases)
            }))
}

#[derive(Default)]
pub(super) struct CtImports {
    pub(super) hint_mod: bool,
    pub(super) black_box: bool,
    pub(super) black_box_shadowed: bool,
    pub(super) std_shadowed: bool,
    pub(super) core_shadowed: bool,
    pub(super) hint_shadowed: bool,
    pub(super) subtle_ct_eq: bool,
    pub(super) subtle_select: bool,
}

#[derive(Default, Copy, Clone)]
pub(super) struct ShadowFlags {
    pub(super) black_box: bool,
    pub(super) std_mod: bool,
    pub(super) core_mod: bool,
    pub(super) hint_mod: bool,
}

impl ShadowFlags {
    pub(super) fn merge(&mut self, other: Self) {
        self.black_box |= other.black_box;
        self.std_mod |= other.std_mod;
        self.core_mod |= other.core_mod;
        self.hint_mod |= other.hint_mod;
    }
}

pub(super) fn walk_ct_use(tree: &UseTree, prefix: &mut Vec<String>, out: &mut CtImports) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(ident_to_owned_stripped(&p.ident));
            walk_ct_use(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_ct_use(item, prefix, out);
            }
        }
        UseTree::Name(n) => {
            with_stripped_ident(&n.ident, |name| {
                classify_ct_import(prefix, name, name, out);
            });
        }
        UseTree::Rename(r) => {
            if r.rename != "_" {
                with_stripped_ident(&r.ident, |name| {
                    with_stripped_ident(&r.rename, |alias| {
                        classify_ct_import(prefix, name, alias, out);
                    });
                });
            }
        }
        UseTree::Glob(_) => {
            if is_std_or_core_hint(prefix) {
                out.black_box = true;
            }
            if prefix.first().map(String::as_str) == Some("subtle") {
                out.subtle_ct_eq = true;
                out.subtle_select = true;
            }
        }
    }
}

fn is_std_or_core_hint(prefix: &[String]) -> bool {
    prefix.len() == 2 && matches!(prefix[0].as_str(), "std" | "core") && prefix[1] == "hint"
}

fn classify_ct_import(prefix: &[String], leaf: &str, alias: &str, out: &mut CtImports) {
    if prefix.len() == 1 && matches!(prefix[0].as_str(), "std" | "core") && leaf == "hint" {
        out.hint_mod = true;
    } else if is_std_or_core_hint(prefix) {
        if leaf == "self" {
            out.hint_mod = true;
        } else if leaf == "black_box" {
            out.black_box = true;
        }
    } else if prefix.first().map(String::as_str) == Some("subtle") {
        if leaf == "ConstantTimeEq" {
            out.subtle_ct_eq = true;
        } else if leaf == "ConditionallySelectable" {
            out.subtle_select = true;
        }
    } else {
        match alias {
            "black_box" => out.black_box_shadowed = true,
            "std" if !(prefix.is_empty() && leaf == "std") => out.std_shadowed = true,
            "core" if !(prefix.is_empty() && leaf == "core") => out.core_shadowed = true,
            "hint" => out.hint_shadowed = true,
            _ => {}
        }
    }
}

pub(super) fn is_stub_macro_path(path: &Path) -> bool {
    path.segments
        .last()
        .is_some_and(|last| ident_in_raw(&last.ident, &["todo", "unimplemented"]))
}

pub(super) fn expr_is_pure_stub(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(em) => is_stub_macro_path(&em.mac.path),
        Expr::Paren(p) => expr_is_pure_stub(&p.expr),
        Expr::Group(g) => expr_is_pure_stub(&g.expr),
        Expr::Block(b) => block_is_pure_stub(&b.block),
        _ => false,
    }
}

pub(super) fn block_is_pure_stub(block: &Block) -> bool {
    let Some((last, init)) = block.stmts.split_last() else {
        return false;
    };
    let last_is_stub = match last {
        Stmt::Macro(sm) => is_stub_macro_path(&sm.mac.path),
        Stmt::Expr(e, _) => expr_is_pure_stub(e),
        _ => false,
    };
    if !last_is_stub {
        return false;
    }
    init.iter().all(|stmt| {
        matches!(
            stmt,
            Stmt::Local(loc) if matches!(loc.pat, Pat::Wild(_))
        )
    })
}

pub(super) fn item_shadow_flags(item: &Item) -> ShadowFlags {
    use ex_ast_core::shared::ident_eq_raw;
    let mut flags = ShadowFlags::default();
    match item {
        Item::Fn(f) if ident_eq_raw(&f.sig.ident, "black_box") => flags.black_box = true,
        Item::Const(c) if ident_eq_raw(&c.ident, "black_box") => flags.black_box = true,
        Item::Static(s) if ident_eq_raw(&s.ident, "black_box") => flags.black_box = true,
        Item::Struct(s) if ident_eq_raw(&s.ident, "black_box") => flags.black_box = true,
        Item::Type(t) if ident_eq_raw(&t.ident, "black_box") => flags.black_box = true,
        Item::Macro(m)
            if m.ident
                .as_ref()
                .is_some_and(|id| ident_eq_raw(id, "black_box")) =>
        {
            flags.black_box = true;
        }
        Item::Enum(e)
            if e.variants
                .iter()
                .any(|v| ident_eq_raw(&v.ident, "black_box")) =>
        {
            flags.black_box = true;
        }
        Item::Mod(m) => {
            if ident_eq_raw(&m.ident, "std") {
                flags.std_mod = true;
            } else if ident_eq_raw(&m.ident, "core") {
                flags.core_mod = true;
            } else if ident_eq_raw(&m.ident, "hint") {
                flags.hint_mod = true;
            } else if ident_eq_raw(&m.ident, "black_box") {
                flags.black_box = true;
            }
        }
        Item::ExternCrate(ec) => {
            if let Some((_, rename)) = &ec.rename {
                if ident_eq_raw(rename, "std") {
                    flags.std_mod = true;
                } else if ident_eq_raw(rename, "core") {
                    flags.core_mod = true;
                } else if ident_eq_raw(rename, "hint") {
                    flags.hint_mod = true;
                }
            }
        }
        Item::Use(u) => {
            let mut local = CtImports::default();
            walk_ct_use(&u.tree, &mut Vec::new(), &mut local);
            flags.black_box |= local.black_box_shadowed;
            flags.std_mod |= local.std_shadowed;
            flags.core_mod |= local.core_shadowed;
            flags.hint_mod |= local.hint_shadowed;
        }
        _ => {}
    }
    flags
}

/// يتحقق مما إذا كان التعبير ثابتًا حرفيًا بحتًا (مثل `0` أو `()` أو `true` أو `[0; 4]`) لا يمرّر أي بيانات مقارنة فعلية لـ `black_box`.
pub(super) fn expr_is_pure_literal(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(_) => true,
        Expr::Tuple(t) => t.elems.iter().all(expr_is_pure_literal),
        Expr::Array(a) => a.elems.iter().all(expr_is_pure_literal),
        Expr::Repeat(r) => expr_is_pure_literal(&r.expr),
        Expr::Unary(u) => expr_is_pure_literal(&u.expr),
        Expr::Cast(c) => expr_is_pure_literal(&c.expr),
        _ => false,
    }
}

/// يتحقق من مطابقة اسم الدالة لمساعدات المساواة بالزمن الثابت.
#[must_use]
pub fn is_ct_equality_helper_name(name: &str) -> bool {
    if name.starts_with("test_") {
        return false;
    }
    is_ct_equality_helper_name_inner(name)
}

fn is_ct_equality_helper_name_inner(name: &str) -> bool {
    if name == "ct_eq" || name == "constant_time_eq" || name == "verify_pinned_fingerprint" {
        return true;
    }
    if name.starts_with("ct_eq_") {
        return true;
    }
    if let Some((_, tail)) = name.split_once('_')
        && !tail.is_empty()
        && is_ct_equality_helper_name_inner(tail)
    {
        return true;
    }
    false
}

/// يتحقق من مطابقة اسم الدالة لمساعدات الانتقاء/التبديل بالزمن الثابت.
#[must_use]
pub fn is_ct_select_swap_helper_name(name: &str) -> bool {
    if name == "array_index_mask_nospec" {
        return true;
    }
    matches!(name, "ct_select" | "ct_swap" | "ct_lookup")
        || name.starts_with("ct_select_")
        || name.starts_with("ct_swap_")
        || name.starts_with("ct_lookup_")
}

/// يتحقق مما إذا كان نمط `let` يتجاهل القيمة (`_` أو معرّف يبدأ بـ `_`).
pub(super) fn pat_discards_value(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => with_stripped_ident(&pi.ident, |s| s.starts_with('_')),
        Pat::Type(pt) => pat_discards_value(&pt.pat),
        Pat::Paren(pp) => pat_discards_value(&pp.pat),
        Pat::Reference(pr) => pat_discards_value(&pr.pat),
        _ => false,
    }
}

pub(super) fn expr_has_early_exit(expr: &Expr, in_loop: bool) -> bool {
    match ex_ast_core::shared::unwrap_expr_parens_groups(expr) {
        Expr::Return(_) => true,
        Expr::Break(_) | Expr::Continue(_) => !in_loop,
        Expr::Closure(_) => false,
        Expr::Block(syn::ExprBlock { block, .. }) | Expr::Unsafe(syn::ExprUnsafe { block, .. }) => {
            block_has_early_exit(block, in_loop)
        }
        Expr::If(ei) => {
            block_has_early_exit(&ei.then_branch, in_loop)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_early_exit(e, in_loop))
        }
        Expr::Match(em) => em
            .arms
            .iter()
            .any(|arm| expr_has_early_exit(&arm.body, in_loop)),
        Expr::Loop(syn::ExprLoop { body, .. })
        | Expr::While(syn::ExprWhile { body, .. })
        | Expr::ForLoop(syn::ExprForLoop { body, .. }) => block_has_early_exit(body, true),
        _ => false,
    }
}

pub(super) fn block_has_early_exit(block: &Block, in_loop: bool) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_has_early_exit(e, in_loop),
        Stmt::Local(loc) => loc.init.as_ref().is_some_and(|init| {
            expr_has_early_exit(&init.expr, in_loop)
                || init
                    .diverge
                    .as_ref()
                    .is_some_and(|(_, d)| expr_has_early_exit(d, in_loop))
        }),
        _ => false,
    })
}
