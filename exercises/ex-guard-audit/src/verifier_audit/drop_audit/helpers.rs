//! فهرسة دوال التصفير والسمات المحلية داخل الملف (`DropHelperIndex`) لدعم التدقيق المغلق عند الفشل.

use std::collections::{HashMap, HashSet};

use syn::{Block, ImplItem, Item, Signature, Stmt, TraitItem, UseTree};

use super::{BlockZeroizeItem, DropEnv};
use ex_ast_core::ast::ident_matches_with_aliases;
use ex_ast_core::ast::symbol_resolver::LexicalShadowScope;
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, item_attrs, last_type_ident, with_stripped_ident,
};

pub(super) struct DropHelperIndex<'a> {
    pub(super) derive_zeroize_types: HashSet<String>,
    pub(super) inherent_zeroize_methods: HashMap<(String, String), &'a Block>,
    pub(super) trait_zeroize_impls: HashMap<String, &'a Block>,
    pub(super) local_free_zeroize_fns: HashMap<String, (&'a Signature, &'a Block)>,
    pub(super) local_zeroize_trait_methods: HashSet<String>,
    pub(super) local_field_zeroize_impls: HashMap<String, Vec<&'a Block>>,
    pub(super) has_local_default_impl: bool,
}

pub(super) fn is_zeroize_helper_name(name: &str) -> bool {
    name == "zeroize"
        || name == "volatile_zeroize"
        || name.starts_with("zeroize_")
        || name.starts_with("volatile_zeroize_")
}

fn attrs_derive_zeroize(attrs: &[syn::Attribute], aliases: &HashMap<String, Vec<String>>) -> bool {
    let mut found = false;
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        let _ = attr.parse_nested_meta(|meta| {
            if let Some(last) = meta.path.segments.last()
                && ident_matches_with_aliases(&last.ident, "Zeroize", aliases)
            {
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

fn collect_drop_helpers_slice<'a>(
    items: &'a [Item],
    aliases: &HashMap<String, Vec<String>>,
    idx: &mut DropHelperIndex<'a>,
) {
    for item in items {
        let attrs = ex_ast_core::shared::item_attrs(item);
        if ex_ast_core::ast::attrs_is_test_only(attrs)
            || ex_ast_core::ast::attrs_is_false_in_prod(attrs)
        {
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_drop_helpers_slice(inner, aliases, idx);
                }
            }
            Item::Struct(st) if attrs_derive_zeroize(&st.attrs, aliases) => {
                idx.derive_zeroize_types
                    .insert(ident_to_owned_stripped(&st.ident));
            }
            Item::Enum(en) if attrs_derive_zeroize(&en.attrs, aliases) => {
                idx.derive_zeroize_types
                    .insert(ident_to_owned_stripped(&en.ident));
            }
            Item::Fn(f) => {
                with_stripped_ident(&f.sig.ident, |name| {
                    if is_zeroize_helper_name(name) {
                        idx.local_free_zeroize_fns
                            .insert(name.to_owned(), (&f.sig, &f.block));
                    }
                });
            }
            Item::Trait(tr) => {
                if ident_eq_raw(&tr.ident, "Zeroize") {
                    idx.local_zeroize_trait_methods.insert("zeroize".to_owned());
                }
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti {
                        ex_ast_core::shared::with_stripped_ident(&m.sig.ident, |mname| {
                            if is_zeroize_helper_name(mname) {
                                if !idx.local_zeroize_trait_methods.contains(mname) {
                                    idx.local_zeroize_trait_methods.insert(mname.to_owned());
                                }
                                if let Some(def) = &m.default {
                                    if let Some(vec) = idx.local_field_zeroize_impls.get_mut(mname)
                                    {
                                        vec.push(def);
                                    } else {
                                        idx.local_field_zeroize_impls
                                            .insert(mname.to_owned(), vec![def]);
                                    }
                                }
                            }
                        });
                    }
                }
            }
            Item::Impl(imp) => {
                if let Some((None, trait_path, _)) = &imp.trait_
                    && trait_path
                        .segments
                        .last()
                        .is_some_and(|s| ident_matches_with_aliases(&s.ident, "Default", aliases))
                {
                    idx.has_local_default_impl = true;
                }
                let is_canonical_zeroize_trait = matches!(
                    &imp.trait_,
                    Some((None, tp, _))
                        if tp.segments.last().is_some_and(|s| {
                            ident_matches_with_aliases(&s.ident, "Zeroize", aliases)
                        })
                );
                let self_is_concrete_named = matches!(
                    ex_ast_core::shared::unwrap_type_parens_groups(&imp.self_ty),
                    syn::Type::Path(tp) if tp.qself.is_none()
                        && tp.path.segments.last().is_some_and(|s| {
                            with_stripped_ident(&s.ident, |n| {
                                !matches!(
                                    n,
                                    "u8" | "i8"
                                        | "u16"
                                        | "u32"
                                        | "u64"
                                        | "usize"
                                        | "Vec"
                                        | "String"
                                        | "Box"
                                        | "Option"
                                ) && !imp
                                    .generics
                                    .type_params()
                                    .any(|gp| ident_eq_raw(&gp.ident, n))
                            })
                        })
                );
                if !(is_canonical_zeroize_trait && self_is_concrete_named) {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            with_stripped_ident(&m.sig.ident, |mname| {
                                if is_zeroize_helper_name(mname) {
                                    if let Some(vec) = idx.local_field_zeroize_impls.get_mut(mname)
                                    {
                                        vec.push(&m.block);
                                    } else {
                                        idx.local_field_zeroize_impls
                                            .insert(mname.to_owned(), vec![&m.block]);
                                    }
                                }
                            });
                        }
                    }
                }
                let Some(ty_ident) = last_type_ident(&imp.self_ty) else {
                    continue;
                };
                if is_canonical_zeroize_trait {
                    if let Some(m) = imp.items.iter().find_map(|ii| match ii {
                        ImplItem::Fn(f) if f.sig.ident == "zeroize" => Some(f),
                        _ => None,
                    }) {
                        idx.trait_zeroize_impls
                            .insert(ident_to_owned_stripped(ty_ident), &m.block);
                    }
                } else if imp.trait_.is_none() {
                    ex_ast_core::shared::with_stripped_ident(ty_ident, |ty_name| {
                        for ii in &imp.items {
                            if let ImplItem::Fn(m) = ii {
                                ex_ast_core::shared::with_stripped_ident(&m.sig.ident, |mname| {
                                    if is_zeroize_helper_name(mname) {
                                        idx.inherent_zeroize_methods.insert(
                                            (ty_name.to_owned(), mname.to_owned()),
                                            &m.block,
                                        );
                                    }
                                });
                            }
                        }
                    });
                }
            }
            _ => {}
        }
    }
}

pub(super) fn collect_drop_helpers<'a>(
    file: &'a syn::File,
    aliases: &HashMap<String, Vec<String>>,
) -> DropHelperIndex<'a> {
    let mut idx = DropHelperIndex {
        derive_zeroize_types: HashSet::new(),
        inherent_zeroize_methods: HashMap::new(),
        trait_zeroize_impls: HashMap::new(),
        local_free_zeroize_fns: HashMap::new(),
        local_zeroize_trait_methods: HashSet::new(),
        local_field_zeroize_impls: HashMap::new(),
        has_local_default_impl: false,
    };
    collect_drop_helpers_slice(&file.items, aliases, &mut idx);
    idx
}

fn is_canonical_drop_use(prefix: &[String], orig: &str, bound: &str) -> bool {
    if bound != orig {
        return false;
    }
    let p: Vec<&str> = prefix.iter().map(String::as_str).collect();
    match orig {
        "Zeroize" | "Zeroizing" => p.last().is_some_and(|&seg| seg == "zeroize"),
        "compiler_fence" | "Ordering" => {
            matches!(p.as_slice(), ["core" | "std", "sync", "atomic"])
        }
        "atomic" => matches!(p.as_slice(), ["core" | "std", "sync"]),
        "sync" | "ptr" | "mem" => matches!(p.as_slice(), ["core" | "std"]),
        "write_volatile" => matches!(p.as_slice(), ["core" | "std", "ptr"]),
        "take" | "forget" | "ManuallyDrop" | "MaybeUninit" => {
            matches!(p.as_slice(), ["core" | "std", "mem"])
        }
        _ => false,
    }
}

fn record_block_use_tree(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    shadows: &mut LexicalShadowScope,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(ident_to_owned_stripped(&p.ident));
            record_block_use_tree(&p.tree, prefix, shadows);
            prefix.pop();
        }
        UseTree::Name(n) => {
            with_stripped_ident(&n.ident, |name| {
                if !is_canonical_drop_use(prefix, name, name) {
                    shadows.push_name(name.to_owned());
                }
            });
        }
        UseTree::Rename(r) => {
            with_stripped_ident(&r.ident, |orig| {
                with_stripped_ident(&r.rename, |bound| {
                    if !is_canonical_drop_use(prefix, orig, bound) {
                        shadows.push_name(bound.to_owned());
                    }
                });
            });
        }
        UseTree::Group(g) => {
            for sub in &g.items {
                record_block_use_tree(sub, prefix, shadows);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn record_block_zeroize_item<'a>(item: &'a Item, env: &mut DropEnv<'a>, top_level_in_block: bool) {
    let attrs = item_attrs(item);
    if ex_ast_core::ast::attrs_is_test_only(attrs)
        || ex_ast_core::ast::attrs_is_false_in_prod(attrs)
    {
        return;
    }
    match item {
        Item::Fn(f) if top_level_in_block => {
            with_stripped_ident(&f.sig.ident, |name| {
                if is_zeroize_helper_name(name) {
                    env.local_items
                        .bind(name.to_owned(), BlockZeroizeItem::FreeFn(&f.sig, &f.block));
                }
            });
        }
        Item::Trait(tr) => {
            if ex_ast_core::shared::ident_eq_raw(&tr.ident, "Zeroize") {
                env.local_items
                    .bind("zeroize".to_owned(), BlockZeroizeItem::TraitMethod);
            }
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti {
                    ex_ast_core::shared::with_stripped_ident(&m.sig.ident, |mname| {
                        if is_zeroize_helper_name(mname) {
                            let kind = match &m.default {
                                Some(def) => BlockZeroizeItem::TraitFieldImpl(def),
                                None => BlockZeroizeItem::TraitMethod,
                            };
                            env.local_items.bind(mname.to_owned(), kind);
                        }
                    });
                }
            }
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    ex_ast_core::shared::with_stripped_ident(&m.sig.ident, |mname| {
                        if is_zeroize_helper_name(mname) {
                            let kind = if imp.trait_.is_some() {
                                BlockZeroizeItem::TraitFieldImpl(&m.block)
                            } else {
                                BlockZeroizeItem::FieldImpl(&m.block)
                            };
                            env.local_items.bind(mname.to_owned(), kind);
                        }
                    });
                }
            }
        }
        Item::Mod(m) => {
            if let Some((_, inner)) = &m.content {
                for sub in inner {
                    record_block_zeroize_item(sub, env, false);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn prescan_block_items<'a>(block: &'a Block, env: &mut DropEnv<'a>) {
    for stmt in &block.stmts {
        let Stmt::Item(item) = stmt else {
            continue;
        };
        let attrs = item_attrs(item);
        if ex_ast_core::ast::attrs_is_test_only(attrs)
            || ex_ast_core::ast::attrs_is_false_in_prod(attrs)
        {
            continue;
        }
        if let Item::Use(u) = item {
            record_block_use_tree(&u.tree, &mut Vec::new(), &mut env.shadows);
        } else {
            env.shadows.push_item_shadows(item);
        }
        record_block_zeroize_item(item, env, true);
    }
}
