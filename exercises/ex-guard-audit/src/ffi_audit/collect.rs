//! جمع عناصر FFI المحلية (البنى والتعدادات والاتحادات والدوال وظلال `catch_unwind`) مع توسيع الماكرو.

use std::borrow::Cow;

use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::macros::MAX_MACRO_RECURSION_DEPTH;
use ex_ast_core::ast::symbol_resolver::LexicalShadowScope;
use ex_ast_core::ast::{attrs_is_false_in_prod, attrs_is_test_only};
use ex_ast_core::shared::{ident_eq_raw, strip_raw_ident};
use syn::spanned::Spanned;
use syn::{Item, Type};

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
    pub(super) fn collect_ffi_items(
        &mut self,
        items: &'a [Item],
        current_mod: ModId,
        skip_cfg_test: bool,
    ) {
        let mut active_macros = Vec::new();
        self.collect_items_borrowed(items, current_mod, skip_cfg_test, &mut active_macros, 0);
    }

    fn collect_items_borrowed(
        &mut self,
        items: &'a [Item],
        current_mod: ModId,
        skip_cfg_test: bool,
        active_macros: &mut Vec<String>,
        macro_depth: usize,
    ) {
        for item in items {
            let a = ex_ast_core::shared::item_attrs(item);
            if attrs_is_false_in_prod(a) || (skip_cfg_test && attrs_is_test_only(a)) {
                continue;
            }
            match item {
                Item::Struct(st) => {
                    let name = strip_raw_ident(&st.ident);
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
                    let name = strip_raw_ident(&en.ident);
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
                    let name = strip_raw_ident(&un.ident);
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
                    let mn = self.record_mod_shadow(current_mod, &m.ident);
                    if let Some((_, sub)) = &m.content {
                        let child_mod = self.intern_child_mod(current_mod, mn);
                        self.collect_items_borrowed(
                            sub,
                            child_mod,
                            skip_cfg_test,
                            active_macros,
                            macro_depth,
                        );
                    }
                }
                Item::Macro(im) => {
                    self.collect_macro_ffi_items(
                        &im.mac,
                        current_mod,
                        skip_cfg_test,
                        active_macros,
                        macro_depth,
                    );
                }
                other => self.collect_non_type_item(other, current_mod),
            }
        }
    }

    fn collect_items_owned(
        &mut self,
        items: Vec<Item>,
        current_mod: ModId,
        skip_cfg_test: bool,
        active_macros: &mut Vec<String>,
        macro_depth: usize,
    ) {
        for item in items {
            let a = ex_ast_core::shared::item_attrs(&item);
            if attrs_is_false_in_prod(a) || (skip_cfg_test && attrs_is_test_only(a)) {
                continue;
            }
            match item {
                Item::Struct(st) => {
                    let name = strip_raw_ident(&st.ident);
                    let repr_ok = attrs_match(
                        &st.attrs,
                        "repr",
                        &["C", "transparent"],
                        false,
                        CfgPolarity::MustHoldInProd,
                    );
                    let fields = st.fields.into_iter().map(|f| Cow::Owned(f.ty)).collect();
                    self.insert_local_type(current_mod, name, repr_ok, fields);
                }
                Item::Enum(en) => {
                    let name = strip_raw_ident(&en.ident);
                    let repr_ok = attrs_match(
                        &en.attrs,
                        "repr",
                        FFI_ENUM_REPRS,
                        false,
                        CfgPolarity::MustHoldInProd,
                    );
                    let fields = en
                        .variants
                        .into_iter()
                        .flat_map(|v| v.fields.into_iter().map(|f| Cow::Owned(f.ty)))
                        .collect();
                    self.insert_local_type(current_mod, name, repr_ok, fields);
                }
                Item::Union(un) => {
                    let name = strip_raw_ident(&un.ident);
                    let repr_ok = attrs_match(
                        &un.attrs,
                        "repr",
                        &["C", "transparent"],
                        false,
                        CfgPolarity::MustHoldInProd,
                    );
                    let fields: Vec<Cow<'a, Type>> = un
                        .fields
                        .named
                        .into_iter()
                        .map(|f| Cow::Owned(f.ty))
                        .collect();
                    self.insert_local_type(current_mod, name, repr_ok, fields);
                }
                Item::Mod(m) => {
                    let mn = self.record_mod_shadow(current_mod, &m.ident);
                    if let Some((_, sub)) = m.content {
                        let child_mod = self.intern_child_mod(current_mod, mn);
                        self.collect_items_owned(
                            sub,
                            child_mod,
                            skip_cfg_test,
                            active_macros,
                            macro_depth,
                        );
                    }
                }
                Item::Macro(im) => {
                    self.collect_macro_ffi_items(
                        &im.mac,
                        current_mod,
                        skip_cfg_test,
                        active_macros,
                        macro_depth,
                    );
                }
                other => self.collect_non_type_item(&other, current_mod),
            }
        }
    }

    fn collect_macro_ffi_items(
        &mut self,
        mac: &syn::Macro,
        current_mod: ModId,
        skip_cfg_test: bool,
        active_macros: &mut Vec<String>,
        macro_depth: usize,
    ) {
        if mac.path.is_ident("macro_rules") || macro_depth >= MAX_MACRO_RECURSION_DEPTH {
            return;
        }
        let Some(parsed) = self.parsed else {
            return;
        };
        let Some(last) = mac.path.segments.last() else {
            return;
        };
        let macro_index = parsed.macro_index();
        let macro_name = strip_raw_ident(&last.ident);
        if !macro_index.contains(&macro_name) || active_macros.iter().any(|s| s == &macro_name) {
            return;
        }
        active_macros.push(macro_name);
        for stream in macro_index.expand_invocation_streams(mac) {
            if let Ok(file) = syn::parse2::<syn::File>(stream) {
                self.collect_items_owned(
                    file.items,
                    current_mod,
                    skip_cfg_test,
                    active_macros,
                    macro_depth + 1,
                );
            }
        }
        active_macros.pop();
    }

    fn record_mod_shadow(&mut self, current_mod: ModId, ident: &syn::Ident) -> String {
        let mn = strip_raw_ident(ident);
        let node = &mut self.mods[current_mod.0 as usize];
        node.shadowed_panic |= mn == "panic";
        node.shadowed_std |= mn == "std";
        mn
    }

    fn collect_non_type_item(&mut self, item: &Item, current_mod: ModId) {
        match item {
            Item::Fn(f)
                if f.attrs
                    .iter()
                    .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test")) =>
            {
                self.test_fn_lines
                    .push((f.span().start().line, f.span().end().line));
            }
            Item::Fn(f) => {
                let n = strip_raw_ident(&f.sig.ident);
                if n == "catch_unwind" {
                    self.mods[current_mod.0 as usize].shadowed_catch_unwind = true;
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
                    ) {
                        self.mods[current_mod.0 as usize]
                            .local_infallible_fns
                            .insert(n);
                    }
                }
            }
            Item::Const(c) if ident_eq_raw(&c.ident, "catch_unwind") => {
                self.mods[current_mod.0 as usize].shadowed_catch_unwind = true;
            }
            Item::Static(s) if ident_eq_raw(&s.ident, "catch_unwind") => {
                self.mods[current_mod.0 as usize].shadowed_catch_unwind = true;
            }
            Item::ExternCrate(ec) => {
                if let Some((_, alias)) = &ec.rename {
                    let node = &mut self.mods[current_mod.0 as usize];
                    node.shadowed_panic |= ident_eq_raw(alias, "panic");
                    if ident_eq_raw(alias, "std") {
                        node.shadowed_std = true;
                        node.extern_std_shadowed = true;
                    }
                }
            }
            Item::Use(u) => {
                let node = &mut self.mods[current_mod.0 as usize];
                node.shadowed_catch_unwind |= use_tree_shadows_catch_unwind(&u.tree);
                node.shadowed_panic |= use_tree_shadows_panic(&u.tree);
                node.shadowed_std |= use_tree_shadows_std(&u.tree);
            }
            _ => {}
        }
    }
}
