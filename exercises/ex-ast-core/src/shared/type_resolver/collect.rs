//! جمع الأسماء المستعارة (`Item::Type`) والبنى والتعدادات المحلية والمولَّدة بالماكرو.

use std::borrow::Cow;
use std::collections::HashSet;

use syn::{ImplItem, Item, Stmt, TraitItem, Visibility};

use super::LocalTypeResolver;
use super::scope::{LocalItemEntry, ModId, TypeAliasDef, next_resolver_id};
use crate::ast::MacroIndex;
use crate::ast::macros::MAX_MACRO_RECURSION_DEPTH;
use crate::shared::{
    attrs_have_derive_ident, ident_to_owned_stripped, item_is_skipped_in_prod, with_stripped_ident,
};

impl<'a> LocalTypeResolver<'a> {
    pub(super) fn collect_file_items(&mut self, file: &'a syn::File, pub_aliases_only: bool) {
        let macro_index = MacroIndex::from_file(file);
        let mut active_macros = HashSet::new();
        self.collect_items_borrowed(
            &file.items,
            pub_aliases_only,
            false,
            ModId::ROOT,
            &macro_index,
            &mut active_macros,
            0,
        );
    }

    fn record_borrowed_alias(
        &mut self,
        ty_item: &'a syn::ItemType,
        local_fn_scope: bool,
        current_mod: ModId,
    ) {
        let params = ty_item
            .generics
            .params
            .iter()
            .filter_map(|p| match p {
                syn::GenericParam::Type(tp) => Some((
                    ident_to_owned_stripped(&tp.ident),
                    tp.default.as_ref().map(Cow::Borrowed),
                )),
                _ => None,
            })
            .collect();
        let name = ident_to_owned_stripped(&ty_item.ident);
        let def = TypeAliasDef {
            id: next_resolver_id(),
            mod_id: current_mod,
            params,
            target: Cow::Borrowed(&ty_item.ty),
        };
        let scope = self
            .type_aliases
            .scope_at_mut(self.mods.path_of(current_mod));
        if local_fn_scope {
            scope.aliases.entry(name).or_insert(def);
        } else {
            scope.aliases.insert(name, def);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_items_borrowed(
        &mut self,
        items: &'a [Item],
        pub_aliases_only: bool,
        local_fn_scope: bool,
        current_mod: ModId,
        macro_index: &MacroIndex,
        active_macros: &mut HashSet<String>,
        macro_depth: usize,
    ) {
        for item in items {
            if item_is_skipped_in_prod(item) {
                continue;
            }
            match item {
                Item::Type(ty_item)
                    if !pub_aliases_only || !matches!(ty_item.vis, Visibility::Inherited) =>
                {
                    self.record_borrowed_alias(ty_item, local_fn_scope, current_mod);
                }
                Item::Struct(st) if !pub_aliases_only => {
                    let name = ident_to_owned_stripped(&st.ident);
                    let mod_map = self.struct_fields.entry(current_mod).or_default();
                    let derives_zeroize = attrs_have_derive_ident(&st.attrs, "ZeroizeOnDrop")
                        || mod_map.get(&name).is_some_and(|e| e.derives_zeroize);
                    let fields = st.fields.iter().map(|f| Cow::Borrowed(&f.ty)).collect();
                    let entry = LocalItemEntry {
                        id: next_resolver_id(),
                        mod_id: current_mod,
                        derives_zeroize,
                        fields,
                    };
                    if local_fn_scope {
                        mod_map.entry(name).or_insert(entry);
                    } else {
                        mod_map.insert(name, entry);
                    }
                }
                Item::Enum(en) if !pub_aliases_only => {
                    let name = ident_to_owned_stripped(&en.ident);
                    let mod_map = self.enum_fields.entry(current_mod).or_default();
                    let derives_zeroize = attrs_have_derive_ident(&en.attrs, "ZeroizeOnDrop")
                        || mod_map.get(&name).is_some_and(|e| e.derives_zeroize);
                    let fields = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter().map(|f| Cow::Borrowed(&f.ty)))
                        .collect();
                    let entry = LocalItemEntry {
                        id: next_resolver_id(),
                        mod_id: current_mod,
                        derives_zeroize,
                        fields,
                    };
                    if local_fn_scope {
                        mod_map.entry(name).or_insert(entry);
                    } else {
                        mod_map.insert(name, entry);
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        let child_mod = self
                            .mods
                            .intern_child(current_mod, ident_to_owned_stripped(&m.ident));
                        self.collect_items_borrowed(
                            inner,
                            pub_aliases_only,
                            local_fn_scope,
                            child_mod,
                            macro_index,
                            active_macros,
                            macro_depth,
                        );
                    }
                }
                Item::Fn(f) if !pub_aliases_only => {
                    let is_snippet = f.sig.ident == "__ex_guard_audit_snippet";
                    self.collect_block_items_borrowed(
                        &f.block,
                        !is_snippet,
                        current_mod,
                        macro_index,
                        active_macros,
                        macro_depth,
                    );
                }
                Item::Impl(imp) if !pub_aliases_only => {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii
                            && !crate::ast::attrs_is_false_in_prod(&m.attrs)
                        {
                            self.collect_block_items_borrowed(
                                &m.block,
                                true,
                                current_mod,
                                macro_index,
                                active_macros,
                                macro_depth,
                            );
                        }
                    }
                }
                Item::Trait(tr) if !pub_aliases_only => {
                    for ti in &tr.items {
                        if let TraitItem::Fn(m) = ti
                            && !crate::ast::attrs_is_false_in_prod(&m.attrs)
                            && let Some(blk) = &m.default
                        {
                            self.collect_block_items_borrowed(
                                blk,
                                true,
                                current_mod,
                                macro_index,
                                active_macros,
                                macro_depth,
                            );
                        }
                    }
                }
                Item::Macro(im) => {
                    self.collect_macro_items(
                        &im.mac,
                        pub_aliases_only,
                        local_fn_scope,
                        current_mod,
                        macro_index,
                        active_macros,
                        macro_depth,
                    );
                }
                _ => {}
            }
        }
    }

    fn collect_block_items_borrowed(
        &mut self,
        block: &'a syn::Block,
        local_fn_scope: bool,
        current_mod: ModId,
        macro_index: &MacroIndex,
        active_macros: &mut HashSet<String>,
        macro_depth: usize,
    ) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(inner) => {
                    self.collect_items_borrowed(
                        std::slice::from_ref(inner),
                        false,
                        local_fn_scope,
                        current_mod,
                        macro_index,
                        active_macros,
                        macro_depth,
                    );
                }
                Stmt::Macro(sm) if !crate::ast::attrs_is_false_in_prod(&sm.attrs) => {
                    self.collect_macro_items(
                        &sm.mac,
                        false,
                        local_fn_scope,
                        current_mod,
                        macro_index,
                        active_macros,
                        macro_depth,
                    );
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_macro_items(
        &mut self,
        mac: &syn::Macro,
        pub_aliases_only: bool,
        local_fn_scope: bool,
        current_mod: ModId,
        macro_index: &MacroIndex,
        active_macros: &mut HashSet<String>,
        macro_depth: usize,
    ) {
        if mac.path.is_ident("macro_rules") || macro_depth >= MAX_MACRO_RECURSION_DEPTH {
            return;
        }
        let Some(last) = mac.path.segments.last() else {
            return;
        };
        let can_expand = with_stripped_ident(&last.ident, |name| {
            macro_index.contains(name) && !active_macros.contains(name)
        });
        if !can_expand {
            return;
        }
        active_macros.insert(ident_to_owned_stripped(&last.ident));
        for stream in macro_index.expand_invocation_streams(mac) {
            if let Ok(file) = syn::parse2::<syn::File>(stream) {
                self.collect_items_owned(
                    file.items,
                    pub_aliases_only,
                    local_fn_scope,
                    current_mod,
                    macro_index,
                    active_macros,
                    macro_depth + 1,
                );
            }
        }
        with_stripped_ident(&last.ident, |name| {
            active_macros.remove(name);
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_items_owned(
        &mut self,
        items: Vec<Item>,
        pub_aliases_only: bool,
        local_fn_scope: bool,
        current_mod: ModId,
        macro_index: &MacroIndex,
        active_macros: &mut HashSet<String>,
        macro_depth: usize,
    ) {
        for item in items {
            if item_is_skipped_in_prod(&item) {
                continue;
            }
            match item {
                Item::Type(ty_item)
                    if !pub_aliases_only || !matches!(ty_item.vis, Visibility::Inherited) =>
                {
                    let params = ty_item
                        .generics
                        .params
                        .into_iter()
                        .filter_map(|p| match p {
                            syn::GenericParam::Type(tp) => Some((
                                ident_to_owned_stripped(&tp.ident),
                                tp.default.map(Cow::Owned),
                            )),
                            _ => None,
                        })
                        .collect();
                    let name = ident_to_owned_stripped(&ty_item.ident);
                    let def = TypeAliasDef {
                        id: next_resolver_id(),
                        mod_id: current_mod,
                        params,
                        target: Cow::Owned(*ty_item.ty),
                    };
                    let scope = self
                        .type_aliases
                        .scope_at_mut(self.mods.path_of(current_mod));
                    if local_fn_scope {
                        scope.aliases.entry(name).or_insert(def);
                    } else {
                        scope.aliases.insert(name, def);
                    }
                }
                Item::Struct(st) if !pub_aliases_only => {
                    let name = ident_to_owned_stripped(&st.ident);
                    let mod_map = self.struct_fields.entry(current_mod).or_default();
                    let derives_zeroize = attrs_have_derive_ident(&st.attrs, "ZeroizeOnDrop")
                        || mod_map.get(&name).is_some_and(|e| e.derives_zeroize);
                    let fields = st.fields.into_iter().map(|f| Cow::Owned(f.ty)).collect();
                    let entry = LocalItemEntry {
                        id: next_resolver_id(),
                        mod_id: current_mod,
                        derives_zeroize,
                        fields,
                    };
                    if local_fn_scope {
                        mod_map.entry(name).or_insert(entry);
                    } else {
                        mod_map.insert(name, entry);
                    }
                }
                Item::Enum(en) if !pub_aliases_only => {
                    let name = ident_to_owned_stripped(&en.ident);
                    let mod_map = self.enum_fields.entry(current_mod).or_default();
                    let derives_zeroize = attrs_have_derive_ident(&en.attrs, "ZeroizeOnDrop")
                        || mod_map.get(&name).is_some_and(|e| e.derives_zeroize);
                    let fields = en
                        .variants
                        .into_iter()
                        .flat_map(|v| v.fields.into_iter().map(|f| Cow::Owned(f.ty)))
                        .collect();
                    let entry = LocalItemEntry {
                        id: next_resolver_id(),
                        mod_id: current_mod,
                        derives_zeroize,
                        fields,
                    };
                    if local_fn_scope {
                        mod_map.entry(name).or_insert(entry);
                    } else {
                        mod_map.insert(name, entry);
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = m.content {
                        let child_mod = self
                            .mods
                            .intern_child(current_mod, ident_to_owned_stripped(&m.ident));
                        self.collect_items_owned(
                            inner,
                            pub_aliases_only,
                            local_fn_scope,
                            child_mod,
                            macro_index,
                            active_macros,
                            macro_depth,
                        );
                    }
                }
                Item::Macro(im) => {
                    self.collect_macro_items(
                        &im.mac,
                        pub_aliases_only,
                        local_fn_scope,
                        current_mod,
                        macro_index,
                        active_macros,
                        macro_depth,
                    );
                }
                _ => {}
            }
        }
    }
}
