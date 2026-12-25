//! الجامع المرجعي الموحّد لجمع مراجع `'ast` دون نسخ
//! (الدوال، كتل `impl` الأصيلة، وتطبيقات `Drop`).

use syn::{
    Block, Expr, File, ImplItem, ImplItemFn, Item, ItemFn, ItemImpl, Stmt, TraitItem, TraitItemFn,
};

use super::{FnBody, ImplQuery, type_root_ident};

enum AstItemRef<'ast> {
    ItemFn(&'ast ItemFn),
    ImplItemFn(&'ast ImplItemFn),
    TraitItemFn(&'ast TraitItemFn),
    ItemImpl(&'ast ItemImpl),
}

fn walk_items<'ast>(items: &'ast [Item], visitor: &mut impl FnMut(AstItemRef<'ast>)) {
    for item in items {
        match item {
            Item::Fn(node) => {
                visitor(AstItemRef::ItemFn(node));
                walk_block_items(&node.block, visitor);
            }
            Item::Impl(node) => {
                visitor(AstItemRef::ItemImpl(node));
                for impl_item in &node.items {
                    if let ImplItem::Fn(m) = impl_item {
                        visitor(AstItemRef::ImplItemFn(m));
                        walk_block_items(&m.block, visitor);
                    }
                }
            }
            Item::Trait(node) => {
                for trait_item in &node.items {
                    if let TraitItem::Fn(m) = trait_item {
                        visitor(AstItemRef::TraitItemFn(m));
                        if let Some(block) = &m.default {
                            walk_block_items(block, visitor);
                        }
                    }
                }
            }
            Item::Mod(node) => {
                if let Some((_, sub_items)) = &node.content {
                    walk_items(sub_items, visitor);
                }
            }
            _ => {}
        }
    }
}

fn walk_block_items<'ast>(block: &'ast Block, visitor: &mut impl FnMut(AstItemRef<'ast>)) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Item(item) => walk_items(std::slice::from_ref(item), visitor),
            Stmt::Expr(expr, _) => walk_expr_items(expr, visitor),
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    walk_expr_items(&init.expr, visitor);
                    if let Some((_, diverge)) = &init.diverge {
                        walk_expr_items(diverge, visitor);
                    }
                }
            }
            Stmt::Macro(_) => {}
        }
    }
}

fn walk_expr_items<'ast>(expr: &'ast Expr, visitor: &mut impl FnMut(AstItemRef<'ast>)) {
    match expr {
        Expr::Block(eb) => walk_block_items(&eb.block, visitor),
        Expr::Unsafe(eu) => walk_block_items(&eu.block, visitor),
        Expr::Async(ea) => walk_block_items(&ea.block, visitor),
        Expr::Const(ec) => walk_block_items(&ec.block, visitor),
        Expr::TryBlock(et) => walk_block_items(&et.block, visitor),
        Expr::Loop(el) => walk_block_items(&el.body, visitor),
        Expr::While(ew) => {
            walk_expr_items(&ew.cond, visitor);
            walk_block_items(&ew.body, visitor);
        }
        Expr::ForLoop(ef) => {
            walk_expr_items(&ef.expr, visitor);
            walk_block_items(&ef.body, visitor);
        }
        Expr::If(ei) => {
            walk_expr_items(&ei.cond, visitor);
            walk_block_items(&ei.then_branch, visitor);
            if let Some((_, eb)) = &ei.else_branch {
                walk_expr_items(eb, visitor);
            }
        }
        Expr::Match(em) => {
            walk_expr_items(&em.expr, visitor);
            for arm in &em.arms {
                if let Some((_, g)) = &arm.guard {
                    walk_expr_items(g, visitor);
                }
                walk_expr_items(&arm.body, visitor);
            }
        }
        Expr::Closure(ec) => walk_expr_items(&ec.body, visitor),
        _ => {}
    }
}

pub(super) fn collect_fns_in_file<'ast>(file: &'ast File, target: &str) -> Vec<FnBody<'ast>> {
    let mut found = Vec::new();
    walk_items(&file.items, &mut |item: AstItemRef<'ast>| match item {
        AstItemRef::ItemFn(node) if node.sig.ident == target => {
            found.push(FnBody {
                vis: Some(&node.vis),
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block: &node.block,
            });
        }
        AstItemRef::ImplItemFn(node) if node.sig.ident == target => {
            found.push(FnBody {
                vis: Some(&node.vis),
                sig: Some(&node.sig),
                attrs: &node.attrs,
                block: &node.block,
            });
        }
        AstItemRef::TraitItemFn(node) if node.sig.ident == target => {
            if let Some(block) = &node.default {
                found.push(FnBody {
                    vis: None,
                    sig: Some(&node.sig),
                    attrs: &node.attrs,
                    block,
                });
            }
        }
        _ => {}
    });
    found
}

pub(super) fn collect_inherent_impls_in_file<'ast>(
    file: &'ast File,
    target: &str,
) -> Vec<ImplQuery<'ast>> {
    let mut found = Vec::new();
    walk_items(&file.items, &mut |item: AstItemRef<'ast>| {
        if let AstItemRef::ItemImpl(node) = item
            && node.trait_.is_none()
            && type_root_ident(&node.self_ty).as_deref() == Some(target)
        {
            found.push(ImplQuery { item: node });
        }
    });
    found
}

pub(super) fn find_drop_impl_in_file<'ast>(file: &'ast File, target: &str) -> Option<FnBody<'ast>> {
    let mut found = None;
    walk_items(&file.items, &mut |item: AstItemRef<'ast>| {
        if found.is_some() {
            return;
        }
        if let AstItemRef::ItemImpl(node) = item
            && let Some((_, trait_path, _)) = &node.trait_
            && trait_path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "Drop")
            && type_root_ident(&node.self_ty).as_deref() == Some(target)
        {
            for impl_item in &node.items {
                if let ImplItem::Fn(m) = impl_item
                    && m.sig.ident == "drop"
                {
                    found = Some(FnBody {
                        vis: Some(&m.vis),
                        sig: Some(&m.sig),
                        attrs: &m.attrs,
                        block: &m.block,
                    });
                    break;
                }
            }
        }
    });
    found
}

pub(super) fn has_other_drop_impl_in_file(file: &File, excluded: &str) -> bool {
    let mut found_other = false;
    walk_items(&file.items, &mut |item: AstItemRef<'_>| {
        if let AstItemRef::ItemImpl(node) = item
            && let Some((_, trait_path, _)) = &node.trait_
            && trait_path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "Drop")
            && type_root_ident(&node.self_ty).is_some_and(|name| name != excluded)
        {
            found_other = true;
        }
    });
    found_other
}
