//! جمع عناصر FFI المحلية (البنى والتعدادات والاتحادات والدوال وظلال `catch_unwind`) عبر [`ex_ast_core::index::ExpandedFileIndex`].

use std::borrow::Cow;

use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::symbol_resolver::LexicalShadowScope;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped, path_last_ident_eq};
use syn::Item;
use syn::spanned::Spanned;

use super::context::{FileFfiContext, ModId};
use super::effects;
use super::outbound::attrs_match;
use super::shadows::{
    UnwindShadow, use_tree_shadows_catch_unwind, use_tree_shadows_panic, use_tree_shadows_std,
};
use super::unwind::block_is_unwind_safe;

#[rustfmt::skip]
const FFI_ENUM_REPRS: &[&str] = &[
    "C", "transparent", "i8", "i16", "i32", "i64", "isize", "u8", "u16", "u32", "u64", "usize",
];

impl<'a> FileFfiContext<'a> {
    pub(crate) fn collect_ffi_items(&mut self, parsed: &'a ParsedSource, skip_cfg_test: bool) {
        let opts = ItemWalkOptions::default()
            .with_skip_cfg_test(skip_cfg_test)
            .with_fn_blocks(false);
        walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
            let a = ex_ast_core::shared::item_attrs(item);
            if attrs_is_false_in_prod(a) || (skip_cfg_test && attrs_is_test_only(a)) {
                return;
            }
            let current_mod = self.mods.intern_mod_path(walk_ctx.mod_path);
            match item {
                Item::Struct(st) => {
                    let name = ident_to_owned_stripped(&st.ident);
                    let repr_ok = attrs_match(
                        &st.attrs,
                        "repr",
                        &["C", "transparent"],
                        false,
                        CfgPolarity::MustHoldInProd,
                    );
                    let fields = st.fields.iter().map(|f| Cow::Borrowed(&f.ty)).collect();
                    self.insert_local_type(current_mod, name, repr_ok, fields);
                }
                Item::Enum(en) => {
                    let name = ident_to_owned_stripped(&en.ident);
                    let repr_ok = attrs_match(
                        &en.attrs,
                        "repr",
                        FFI_ENUM_REPRS,
                        false,
                        CfgPolarity::MustHoldInProd,
                    );
                    let fields = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter().map(|f| Cow::Borrowed(&f.ty)))
                        .collect();
                    self.insert_local_type(current_mod, name, repr_ok, fields);
                }
                Item::Union(un) => {
                    let name = ident_to_owned_stripped(&un.ident);
                    let repr_ok = attrs_match(
                        &un.attrs,
                        "repr",
                        &["C", "transparent"],
                        false,
                        CfgPolarity::MustHoldInProd,
                    );
                    let fields = un
                        .fields
                        .named
                        .iter()
                        .map(|f| Cow::Borrowed(&f.ty))
                        .collect();
                    self.insert_local_type(current_mod, name, repr_ok, fields);
                }
                Item::Mod(m) => {
                    let _ = self.record_mod_shadow(current_mod, &m.ident);
                }
                other => self.collect_non_type_item(other, current_mod),
            }
        });
    }

    fn record_mod_shadow(&mut self, current_mod: ModId, ident: &syn::Ident) -> String {
        let mn = ident_to_owned_stripped(ident);
        if let Some(node) = self.mods.get_mut(current_mod) {
            node.shadowed_panic |= mn == "panic";
            node.shadowed_std |= mn == "std";
        }
        mn
    }

    fn collect_non_type_item(&mut self, item: &Item, current_mod: ModId) {
        match item {
            Item::Fn(f) if f.attrs.iter().any(|a| path_last_ident_eq(a.path(), "test")) => {
                self.test_fn_lines
                    .push((f.span().start().line, f.span().end().line));
            }
            Item::Fn(f) => {
                if ident_eq_raw(&f.sig.ident, "catch_unwind") {
                    if let Some(node) = self.mods.get_mut(current_mod) {
                        node.shadowed_catch_unwind = true;
                    }
                } else {
                    let mut ls = LexicalShadowScope::new();
                    ls.push_sig_params(&f.sig);
                    let shadow = UnwindShadow {
                        catch_unwind: true,
                        panic: true,
                        std_mod: true,
                    };
                    let empty_ctx = FileFfiContext::default();
                    let mut type_env = effects::LocalTypeEnv::from_sig(&f.sig, &empty_ctx, &[]);
                    if block_is_unwind_safe(
                        &f.block,
                        &empty_ctx,
                        &[],
                        shadow,
                        &mut ls,
                        &mut type_env,
                    ) && let Some(node) = self.mods.get_mut(current_mod)
                    {
                        node.local_infallible_fns
                            .insert(ident_to_owned_stripped(&f.sig.ident));
                    }
                }
            }
            Item::Const(c) if ident_eq_raw(&c.ident, "catch_unwind") => {
                if let Some(node) = self.mods.get_mut(current_mod) {
                    node.shadowed_catch_unwind = true;
                }
            }
            Item::Static(s) if ident_eq_raw(&s.ident, "catch_unwind") => {
                if let Some(node) = self.mods.get_mut(current_mod) {
                    node.shadowed_catch_unwind = true;
                }
            }
            Item::ExternCrate(ec) => {
                if let Some((_, alias)) = &ec.rename
                    && let Some(node) = self.mods.get_mut(current_mod)
                {
                    node.shadowed_panic |= ident_eq_raw(alias, "panic");
                    if ident_eq_raw(alias, "std") {
                        node.shadowed_std = true;
                        node.extern_std_shadowed = true;
                    }
                }
            }
            Item::Use(u) => {
                if let Some(node) = self.mods.get_mut(current_mod) {
                    node.shadowed_catch_unwind |= use_tree_shadows_catch_unwind(&u.tree);
                    node.shadowed_panic |= use_tree_shadows_panic(&u.tree);
                    node.shadowed_std |= use_tree_shadows_std(&u.tree);
                }
            }
            _ => {}
        }
    }
}
