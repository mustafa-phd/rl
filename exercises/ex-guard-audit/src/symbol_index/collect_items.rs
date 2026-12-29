//! جمع عناصر `impl` والتعدادات والثوابت والأسماء المستعارة في `symbol_index`.

use std::sync::Arc;

use syn::spanned::Spanned;
use syn::{ImplItem, Item};

use super::helpers::{
    adjust_line, attrs_has_ident, attrs_is_cfg_test_or_kani, extract_type_name, format_expr,
    format_type, format_visibility,
};
use super::{
    ConstSymbol, EnumSymbol, ImplSymbol, SymbolIndex, TypeAliasSymbol, build_fn_symbol,
    collect_block_nested_items, collect_macro_item, collect_mod_item, collect_use_item,
};

pub(super) fn collect_impl_item(
    imp: &syn::ItemImpl,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    let cfg_test = in_cfg_test || attrs_is_cfg_test_or_kani(&imp.attrs);
    let span = imp.span();
    let self_ty: Arc<str> = Arc::from(extract_type_name(&imp.self_ty));
    let trait_name = imp.trait_.as_ref().and_then(|(_, p, _)| {
        p.segments
            .last()
            .map(|s| ex_ast_core::shared::ident_to_owned(&s.ident))
    });
    let is_trait_impl = trait_name.is_some();
    out.impls.push(ImplSymbol {
        self_ty: Arc::clone(&self_ty),
        trait_name,
        is_unsafe: imp.unsafety.is_some(),
        start_line: adjust_line(span.start().line, line_offset),
        end_line: adjust_line(span.end().line, line_offset),
        in_cfg_test: cfg_test,
        in_fn_body,
    });
    for ii in &imp.items {
        match ii {
            ImplItem::Fn(m) => {
                let m_cfg = cfg_test || attrs_is_cfg_test_or_kani(&m.attrs);
                let ms = m.span();
                out.functions.push(build_fn_symbol(
                    &m.attrs,
                    &m.vis,
                    &m.sig,
                    Some(&m.block),
                    "impl",
                    Some(Arc::clone(&self_ty)),
                    is_trait_impl,
                    m_cfg,
                    in_fn_body,
                    adjust_line(ms.start().line, line_offset),
                    adjust_line(ms.end().line, line_offset),
                ));
                collect_block_nested_items(&m.block, m_cfg, line_offset, out);
            }
            ImplItem::Type(t) => {
                let ts = t.span();
                out.type_aliases.push(TypeAliasSymbol {
                    name: ex_ast_core::shared::ident_to_owned(&t.ident),
                    visibility: format_visibility(&t.vis),
                    start_line: adjust_line(ts.start().line, line_offset),
                    end_line: adjust_line(ts.end().line, line_offset),
                    is_deprecated: attrs_has_ident(&t.attrs, "deprecated"),
                    in_cfg_test: cfg_test || attrs_is_cfg_test_or_kani(&t.attrs),
                    in_fn_body,
                    in_trait_or_trait_impl: is_trait_impl,
                });
            }
            ImplItem::Const(c) => {
                let cs = c.span();
                out.consts.push(ConstSymbol {
                    name: ex_ast_core::shared::ident_to_owned(&c.ident),
                    kind: "const",
                    visibility: format_visibility(&c.vis),
                    ty: format_type(&c.ty),
                    expr: format_expr(&c.expr),
                    start_line: adjust_line(cs.start().line, line_offset),
                    end_line: adjust_line(cs.end().line, line_offset),
                    is_deprecated: attrs_has_ident(&c.attrs, "deprecated"),
                    has_global_allocator: false,
                    in_cfg_test: cfg_test || attrs_is_cfg_test_or_kani(&c.attrs),
                    in_fn_body,
                    in_trait_or_trait_impl: is_trait_impl,
                });
            }
            _ => {}
        }
    }
}

pub(super) fn collect_misc_item(
    item: &Item,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    match item {
        Item::Enum(en) => {
            let span = en.span();
            out.enums.push(EnumSymbol {
                name: ex_ast_core::shared::ident_to_owned(&en.ident),
                visibility: format_visibility(&en.vis),
                start_line: adjust_line(span.start().line, line_offset),
                end_line: adjust_line(span.end().line, line_offset),
                variants: en
                    .variants
                    .iter()
                    .map(|v| ex_ast_core::shared::ident_to_owned(&v.ident))
                    .collect(),
                is_non_exhaustive: attrs_has_ident(&en.attrs, "non_exhaustive"),
                is_deprecated: attrs_has_ident(&en.attrs, "deprecated"),
                in_cfg_test: in_cfg_test || attrs_is_cfg_test_or_kani(&en.attrs),
                in_fn_body,
            });
        }
        Item::Type(t) => {
            let span = t.span();
            out.type_aliases.push(TypeAliasSymbol {
                name: ex_ast_core::shared::ident_to_owned(&t.ident),
                visibility: format_visibility(&t.vis),
                start_line: adjust_line(span.start().line, line_offset),
                end_line: adjust_line(span.end().line, line_offset),
                is_deprecated: attrs_has_ident(&t.attrs, "deprecated"),
                in_cfg_test: in_cfg_test || attrs_is_cfg_test_or_kani(&t.attrs),
                in_fn_body,
                in_trait_or_trait_impl: false,
            });
        }
        Item::Const(c) => {
            let span = c.span();
            out.consts.push(ConstSymbol {
                name: ex_ast_core::shared::ident_to_owned(&c.ident),
                kind: "const",
                visibility: format_visibility(&c.vis),
                ty: format_type(&c.ty),
                expr: format_expr(&c.expr),
                start_line: adjust_line(span.start().line, line_offset),
                end_line: adjust_line(span.end().line, line_offset),
                is_deprecated: attrs_has_ident(&c.attrs, "deprecated"),
                has_global_allocator: attrs_has_ident(&c.attrs, "global_allocator"),
                in_cfg_test: in_cfg_test || attrs_is_cfg_test_or_kani(&c.attrs),
                in_fn_body,
                in_trait_or_trait_impl: false,
            });
        }
        Item::Static(s) => {
            let span = s.span();
            out.consts.push(ConstSymbol {
                name: ex_ast_core::shared::ident_to_owned(&s.ident),
                kind: "static",
                visibility: format_visibility(&s.vis),
                ty: format_type(&s.ty),
                expr: format_expr(&s.expr),
                start_line: adjust_line(span.start().line, line_offset),
                end_line: adjust_line(span.end().line, line_offset),
                is_deprecated: attrs_has_ident(&s.attrs, "deprecated"),
                has_global_allocator: attrs_has_ident(&s.attrs, "global_allocator"),
                in_cfg_test: in_cfg_test || attrs_is_cfg_test_or_kani(&s.attrs),
                in_fn_body,
                in_trait_or_trait_impl: false,
            });
        }
        Item::Mod(m) => collect_mod_item(m, in_cfg_test, in_fn_body, line_offset, out),
        Item::Use(u) => collect_use_item(u, in_cfg_test, in_fn_body, line_offset, out),
        Item::Macro(m) => collect_macro_item(m, in_cfg_test, in_fn_body, line_offset, out),
        _ => {}
    }
}
