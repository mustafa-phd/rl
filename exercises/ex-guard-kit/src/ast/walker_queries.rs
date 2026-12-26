//! الجامع المرجعي الموحّد لجمع مراجع `'ast` دون نسخ
//! (الدوال، كتل `impl` الأصيلة، وتطبيقات `Drop`).

use syn::visit::{self, Visit};
use syn::{File, ImplItem, ImplItemFn, ItemFn, ItemImpl, TraitItemFn};

use super::{FnBody, ImplQuery, type_root_ident};

enum AstItemRef<'ast> {
    ItemFn(&'ast ItemFn),
    ImplItemFn(&'ast ImplItemFn),
    TraitItemFn(&'ast TraitItemFn),
    ItemImpl(&'ast ItemImpl),
}

struct ItemRefCollector<'p, 'ast> {
    visitor: &'p mut dyn FnMut(AstItemRef<'ast>),
}

impl<'ast> Visit<'ast> for ItemRefCollector<'_, 'ast> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        (self.visitor)(AstItemRef::ItemFn(node));
        visit::visit_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        (self.visitor)(AstItemRef::ItemImpl(node));
        visit::visit_item_impl(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        (self.visitor)(AstItemRef::ImplItemFn(node));
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        (self.visitor)(AstItemRef::TraitItemFn(node));
        visit::visit_trait_item_fn(self, node);
    }
}

fn visit_file_item_refs_dyn<'ast>(file: &'ast File, visitor: &mut dyn FnMut(AstItemRef<'ast>)) {
    let mut collector = ItemRefCollector { visitor };
    collector.visit_file(file);
}

fn visit_file_item_refs<'ast>(file: &'ast File, mut visitor: impl FnMut(AstItemRef<'ast>)) {
    visit_file_item_refs_dyn(file, &mut visitor);
}

pub(super) fn collect_fns_in_file<'ast>(file: &'ast File, target: &str) -> Vec<FnBody<'ast>> {
    let mut found = Vec::new();
    visit_file_item_refs(file, |item: AstItemRef<'ast>| match item {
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
    visit_file_item_refs(file, |item: AstItemRef<'ast>| {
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
    visit_file_item_refs(file, |item: AstItemRef<'ast>| {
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
    visit_file_item_refs(file, |item: AstItemRef<'_>| {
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
