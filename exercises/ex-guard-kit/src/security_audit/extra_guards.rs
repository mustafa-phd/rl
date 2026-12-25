//! فحوصات أمنية إضافية مبنية على AST لتغطية القواعد المنقولة من Python regex
//! (`app_state_and_order_by`, `primitive_policy_enums`, `ttl_store_hygiene`,
//! `prod_panics`, `stack_buf_zeroize`) دون استخدام `syn::visit::Visit`.

mod rules;
pub use rules::*;

use std::collections::HashSet;

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Stmt, Type};

use crate::ast::{ParsedSource, attrs_is_false_in_prod, attrs_is_test_only};
use crate::security_audit::SecurityAuditFinding;

fn line_of(span: proc_macro2::Span) -> usize {
    span.start().line.max(1)
}

fn type_root_ident_str(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(r) => type_root_ident_str(&r.elem),
        Type::Group(g) => type_root_ident_str(&g.elem),
        Type::Paren(p) => type_root_ident_str(&p.elem),
        _ => None,
    }
}

fn has_derive_ident(attrs: &[syn::Attribute], target: &str) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.segments.last().is_some_and(|s| s.ident == target) {
                found = true;
            }
            Ok(())
        });
        if found {
            return true;
        }
    }
    false
}

fn has_test_fn_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

fn walk_items_prod(items: &[Item], f: &mut impl FnMut(&Item)) {
    for item in items {
        let attrs: &[syn::Attribute] = match item {
            Item::Const(x) => &x.attrs,
            Item::Enum(x) => &x.attrs,
            Item::ExternCrate(x) => &x.attrs,
            Item::Fn(x) => &x.attrs,
            Item::ForeignMod(x) => &x.attrs,
            Item::Impl(x) => &x.attrs,
            Item::Macro(x) => &x.attrs,
            Item::Mod(x) => &x.attrs,
            Item::Static(x) => &x.attrs,
            Item::Struct(x) => &x.attrs,
            Item::Trait(x) => &x.attrs,
            Item::TraitAlias(x) => &x.attrs,
            Item::Type(x) => &x.attrs,
            Item::Union(x) => &x.attrs,
            Item::Use(x) => &x.attrs,
            _ => &[],
        };
        if attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || has_test_fn_attr(attrs) {
            continue;
        }
        f(item);
        if let Item::Mod(m) = item
            && let Some((_, sub)) = &m.content
        {
            walk_items_prod(sub, f);
        }
    }
}

enum WalkNode<'a> {
    Expr(&'a Expr),
    Macro(&'a syn::Macro),
}

fn walk_block_nodes(block: &Block, f: &mut impl FnMut(WalkNode<'_>)) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if attrs_is_false_in_prod(&l.attrs) || attrs_is_test_only(&l.attrs) {
                    continue;
                }
                if let Some(init) = &l.init {
                    walk_expr(&init.expr, f);
                    if let Some((_, div)) = &init.diverge {
                        walk_expr(div, f);
                    }
                }
            }
            Stmt::Expr(e, _) => walk_expr(e, f),
            Stmt::Item(it) => {
                if let Item::Fn(inner) = it
                    && !attrs_is_false_in_prod(&inner.attrs)
                    && !attrs_is_test_only(&inner.attrs)
                    && !has_test_fn_attr(&inner.attrs)
                {
                    walk_block_nodes(&inner.block, f);
                }
            }
            Stmt::Macro(sm) => f(WalkNode::Macro(&sm.mac)),
        }
    }
}

fn walk_expr(expr: &Expr, f: &mut impl FnMut(WalkNode<'_>)) {
    if let Expr::Macro(em) = expr {
        f(WalkNode::Macro(&em.mac));
        return;
    }
    f(WalkNode::Expr(expr));
    match expr {
        Expr::Array(e) => e.elems.iter().for_each(|x| walk_expr(x, f)),
        Expr::Assign(e) => {
            walk_expr(&e.left, f);
            walk_expr(&e.right, f);
        }
        Expr::Async(e) => walk_block_nodes(&e.block, f),
        Expr::Await(e) => walk_expr(&e.base, f),
        Expr::Binary(e) => {
            walk_expr(&e.left, f);
            walk_expr(&e.right, f);
        }
        Expr::Block(e) => walk_block_nodes(&e.block, f),
        Expr::Break(e) => {
            if let Some(x) = &e.expr {
                walk_expr(x, f);
            }
        }
        Expr::Call(e) => {
            walk_expr(&e.func, f);
            e.args.iter().for_each(|x| walk_expr(x, f));
        }
        Expr::Cast(e) => walk_expr(&e.expr, f),
        Expr::Closure(e) => walk_expr(&e.body, f),
        Expr::Const(e) => walk_block_nodes(&e.block, f),
        Expr::Field(e) => walk_expr(&e.base, f),
        Expr::ForLoop(e) => {
            walk_expr(&e.expr, f);
            walk_block_nodes(&e.body, f);
        }
        Expr::Group(e) => walk_expr(&e.expr, f),
        Expr::If(e) => {
            walk_expr(&e.cond, f);
            walk_block_nodes(&e.then_branch, f);
            if let Some((_, eb)) = &e.else_branch {
                walk_expr(eb, f);
            }
        }
        Expr::Index(e) => {
            walk_expr(&e.expr, f);
            walk_expr(&e.index, f);
        }
        Expr::Let(e) => walk_expr(&e.expr, f),
        Expr::Loop(e) => walk_block_nodes(&e.body, f),
        Expr::Match(e) => {
            walk_expr(&e.expr, f);
            for arm in &e.arms {
                if let Some((_, g)) = &arm.guard {
                    walk_expr(g, f);
                }
                walk_expr(&arm.body, f);
            }
        }
        Expr::MethodCall(e) => {
            walk_expr(&e.receiver, f);
            e.args.iter().for_each(|x| walk_expr(x, f));
        }
        Expr::Paren(e) => walk_expr(&e.expr, f),
        Expr::Range(e) => {
            if let Some(x) = &e.start {
                walk_expr(x, f);
            }
            if let Some(x) = &e.end {
                walk_expr(x, f);
            }
        }
        Expr::Reference(e) => walk_expr(&e.expr, f),
        Expr::Repeat(e) => {
            walk_expr(&e.expr, f);
            walk_expr(&e.len, f);
        }
        Expr::Return(e) => {
            if let Some(x) = &e.expr {
                walk_expr(x, f);
            }
        }
        Expr::Struct(e) => {
            for fld in &e.fields {
                walk_expr(&fld.expr, f);
            }
            if let Some(r) = &e.rest {
                walk_expr(r, f);
            }
        }
        Expr::Try(e) => walk_expr(&e.expr, f),
        Expr::TryBlock(e) => walk_block_nodes(&e.block, f),
        Expr::Tuple(e) => e.elems.iter().for_each(|x| walk_expr(x, f)),
        Expr::Unary(e) => walk_expr(&e.expr, f),
        Expr::Unsafe(e) => walk_block_nodes(&e.block, f),
        Expr::While(e) => {
            walk_expr(&e.cond, f);
            walk_block_nodes(&e.body, f);
        }
        Expr::Yield(e) => {
            if let Some(x) = &e.expr {
                walk_expr(x, f);
            }
        }
        _ => {}
    }
}

fn walk_prod_fn_blocks(items: &[Item], f: &mut impl FnMut(&Block)) {
    walk_items_prod(items, &mut |item| match item {
        Item::Fn(func) => f(&func.block),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !attrs_is_test_only(&m.attrs)
                {
                    f(&m.block);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let syn::TraitItem::Fn(m) = ti
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !attrs_is_test_only(&m.attrs)
                    && let Some(b) = &m.default
                {
                    f(b);
                }
            }
        }
        _ => {}
    });
}

