//! مساعدات فحص الكتل الميتة والتظليل والـ stubs لدوال الزمن الثابت (`ct_and_headers`).

use syn::{BinOp, Block, Expr, Item, Path, Stmt, UseTree};

#[derive(Default)]
pub(super) struct CtImports {
    pub(super) hint_mod: bool,
    pub(super) black_box: bool,
    pub(super) black_box_shadowed: bool,
    pub(super) subtle_ct_eq: bool,
    pub(super) subtle_select: bool,
}

pub(super) fn walk_ct_use(tree: &UseTree, prefix: &mut Vec<String>, out: &mut CtImports) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            walk_ct_use(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_ct_use(item, prefix, out);
            }
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            classify_ct_import(prefix, &name, &name, out);
        }
        UseTree::Rename(r) => {
            if r.rename != "_" {
                let name = r.ident.to_string();
                let alias = r.rename.to_string();
                classify_ct_import(prefix, &name, &alias, out);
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
    } else if alias == "black_box" {
        out.black_box_shadowed = true;
    }
}

pub(super) fn is_stub_macro_path(path: &Path) -> bool {
    path.segments
        .last()
        .is_some_and(|last| matches!(last.ident.to_string().as_str(), "todo" | "unimplemented"))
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
            Stmt::Local(loc) if matches!(loc.pat, syn::Pat::Wild(_))
        )
    })
}

pub(super) fn ct_const_bool(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Bool(b),
            ..
        }) => Some(b.value),
        Expr::Paren(p) => ct_const_bool(&p.expr),
        Expr::Group(g) => ct_const_bool(&g.expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => ct_const_bool(&u.expr).map(|v| !v),
        Expr::Binary(b) => match b.op {
            BinOp::And(_) => match ct_const_bool(&b.left) {
                Some(false) => Some(false),
                Some(true) => ct_const_bool(&b.right),
                None => None,
            },
            BinOp::Or(_) => match ct_const_bool(&b.left) {
                Some(true) => Some(true),
                Some(false) => ct_const_bool(&b.right),
                None => None,
            },
            _ => None,
        },
        Expr::Let(el) => {
            if let Some(v) = ct_const_bool(&el.expr) {
                ct_pat_matches_bool(&el.pat, v)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn ct_pat_matches_bool(pat: &syn::Pat, val: bool) -> Option<bool> {
    match pat {
        syn::Pat::Wild(_) | syn::Pat::Ident(_) => Some(true),
        syn::Pat::Paren(p) => ct_pat_matches_bool(&p.pat, val),
        syn::Pat::Lit(pl) => match &pl.lit {
            syn::Lit::Bool(b) => Some(b.value == val),
            _ => None,
        },
        syn::Pat::Or(po) => {
            let mut any_unknown = false;
            for case in &po.cases {
                match ct_pat_matches_bool(case, val) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => any_unknown = true,
                }
            }
            if any_unknown { None } else { Some(false) }
        }
        _ => None,
    }
}

pub(super) fn pat_binds_ident(pat: &syn::Pat, target: &str) -> bool {
    match pat {
        syn::Pat::Ident(pi) => pi.ident == target,
        syn::Pat::Paren(p) => pat_binds_ident(&p.pat, target),
        syn::Pat::Reference(r) => pat_binds_ident(&r.pat, target),
        syn::Pat::Type(t) => pat_binds_ident(&t.pat, target),
        syn::Pat::Tuple(t) => t.elems.iter().any(|e| pat_binds_ident(e, target)),
        syn::Pat::Slice(s) => s.elems.iter().any(|e| pat_binds_ident(e, target)),
        syn::Pat::Or(o) => o.cases.iter().any(|c| pat_binds_ident(c, target)),
        syn::Pat::TupleStruct(ts) => ts.elems.iter().any(|e| pat_binds_ident(e, target)),
        syn::Pat::Struct(st) => st.fields.iter().any(|f| pat_binds_ident(&f.pat, target)),
        _ => false,
    }
}

pub(super) fn item_shadows_black_box(item: &Item) -> bool {
    match item {
        Item::Fn(f) => f.sig.ident == "black_box",
        Item::Const(c) => c.ident == "black_box",
        Item::Static(s) => s.ident == "black_box",
        Item::Struct(s) => s.ident == "black_box",
        Item::Macro(m) => m.ident.as_ref().is_some_and(|id| id == "black_box"),
        Item::Enum(e) => e.variants.iter().any(|v| v.ident == "black_box"),
        _ => false,
    }
}
