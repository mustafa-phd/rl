//! فهرسة دوال التصفير والسمات المحلية داخل الملف (`DropHelperIndex`) لدعم التدقيق المغلق عند الفشل.

use std::collections::{HashMap, HashSet};

use syn::{Block, ImplItem, Item, Signature};

use crate::ast::ident_matches_with_aliases;
use crate::shared::{last_type_ident, strip_raw_ident};

pub(super) struct DropHelperIndex<'a> {
    pub(super) derive_zeroize_types: HashSet<String>,
    pub(super) inherent_zeroize_methods: HashMap<(String, String), &'a Block>,
    pub(super) trait_zeroize_impls: HashMap<String, &'a Block>,
    pub(super) local_free_zeroize_fns: HashMap<String, (&'a Signature, &'a Block)>,
    pub(super) local_zeroize_trait_methods: HashSet<String>,
    pub(super) local_field_zeroize_impls: HashMap<String, Vec<&'a Block>>,
    pub(super) has_local_default_impl: bool,
}

fn is_zeroize_helper_name(name: &str) -> bool {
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
        let attrs = crate::shared::item_attrs(item);
        if crate::ast::attrs_is_test_only(attrs) || crate::ast::attrs_is_false_in_prod(attrs) {
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_drop_helpers_slice(inner, aliases, idx);
                }
            }
            Item::Struct(st) if attrs_derive_zeroize(&st.attrs, aliases) => {
                idx.derive_zeroize_types.insert(strip_raw_ident(&st.ident));
            }
            Item::Enum(en) if attrs_derive_zeroize(&en.attrs, aliases) => {
                idx.derive_zeroize_types.insert(strip_raw_ident(&en.ident));
            }
            Item::Fn(f) => {
                let name = strip_raw_ident(&f.sig.ident);
                if is_zeroize_helper_name(&name) {
                    idx.local_free_zeroize_fns.insert(name, (&f.sig, &f.block));
                }
            }
            Item::Trait(tr) => {
                let tr_name = strip_raw_ident(&tr.ident);
                if tr_name == "Zeroize" {
                    idx.local_zeroize_trait_methods.insert("zeroize".to_owned());
                }
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti {
                        crate::shared::with_stripped_ident(&m.sig.ident, |mname| {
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
                    crate::shared::unwrap_type_parens_groups(&imp.self_ty),
                    syn::Type::Path(tp) if tp.qself.is_none()
                        && tp.path.segments.last().is_some_and(|s| {
                            let n = strip_raw_ident(&s.ident);
                            !matches!(
                                n.as_str(),
                                "u8" | "i8" | "u16" | "u32" | "u64" | "usize" | "Vec" | "String"
                                    | "Box" | "Option"
                            ) && !imp
                                .generics
                                .type_params()
                                .any(|gp| strip_raw_ident(&gp.ident) == n)
                        })
                );
                if !(is_canonical_zeroize_trait && self_is_concrete_named) {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            let mname = strip_raw_ident(&m.sig.ident);
                            if is_zeroize_helper_name(&mname) {
                                idx.local_field_zeroize_impls
                                    .entry(mname)
                                    .or_default()
                                    .push(&m.block);
                            }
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
                            .insert(strip_raw_ident(ty_ident), &m.block);
                    }
                } else if imp.trait_.is_none() {
                    crate::shared::with_stripped_ident(ty_ident, |ty_name| {
                        for ii in &imp.items {
                            if let ImplItem::Fn(m) = ii {
                                crate::shared::with_stripped_ident(&m.sig.ident, |mname| {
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
