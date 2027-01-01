//! جمع رموز الوحدات (`mod`/`use`/`macro_rules!`) والعناصر المتداخلة داخل الكتل والتعابير.

use super::*;

pub(super) fn collect_mod_item(
    m: &syn::ItemMod,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    let cfg_test = in_cfg_test || attrs_is_cfg_test_or_kani(&m.attrs);
    let span = m.span();
    out.mods.push(ModSymbol {
        name: ex_ast_core::shared::ident_to_owned(&m.ident),
        visibility: format_visibility(&m.vis),
        start_line: adjust_line(span.start().line, line_offset),
        end_line: adjust_line(span.end().line, line_offset),
        is_inline: m.content.is_some(),
        forbids_unsafe: attrs_has_lint(&m.attrs, "forbid", "unsafe_code"),
        path_attr: attrs_extract_path_value(&m.attrs),
        has_cfg_not_test: attrs_has_cfg_not_test(&m.attrs),
        is_deprecated: attrs_has_ident(&m.attrs, "deprecated"),
        in_cfg_test: cfg_test,
        in_fn_body,
    });
    if let Some((_, inner)) = &m.content {
        for sub in inner {
            collect_item(sub, cfg_test, in_fn_body, line_offset, out);
        }
    }
}

pub(super) fn collect_use_item(
    u: &syn::ItemUse,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    let span = u.span();
    let mut imported = Vec::new();
    collect_use_tree_names(&u.tree, &mut imported);
    out.uses.push(UseSymbol {
        visibility: format_visibility(&u.vis),
        start_line: adjust_line(span.start().line, line_offset),
        end_line: adjust_line(span.end().line, line_offset),
        tree: normalize_tokens(&ex_ast_core::shared::format_tokens_display(&u.tree)),
        imported_names: imported,
        in_cfg_test: in_cfg_test || attrs_is_cfg_test_or_kani(&u.attrs),
        in_fn_body,
    });
}

pub(super) fn collect_macro_item(
    m: &syn::ItemMacro,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    if m.mac.path.is_ident("macro_rules")
        && let Some(ident) = &m.ident
    {
        let span = m.span();
        out.macros.push(MacroSymbol {
            name: ident.to_string(),
            kind: "macro_rules",
            start_line: adjust_line(span.start().line, line_offset),
            end_line: adjust_line(span.end().line, line_offset),
            is_exported: attrs_has_ident(&m.attrs, "macro_export"),
            is_deprecated: attrs_has_ident(&m.attrs, "deprecated"),
            in_cfg_test: in_cfg_test || attrs_is_cfg_test_or_kani(&m.attrs),
            in_fn_body,
        });
    }
}

pub(super) fn collect_block_nested_items(
    block: &Block,
    in_cfg_test: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Item(item) => collect_item(item, in_cfg_test, true, line_offset, out),
            Stmt::Expr(expr, _) => {
                ex_ast_core::ast::walker::collect_nested_items_in_expr(expr, |it| {
                    collect_item(it, in_cfg_test, true, line_offset, out);
                });
            }
            Stmt::Local(local) => {
                collect_nested_items_in_local(local, in_cfg_test, line_offset, out);
            }
            Stmt::Macro(_) => {}
        }
    }
}

pub(super) fn collect_nested_items_in_local(
    local: &syn::Local,
    in_cfg_test: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    if let Some(init) = &local.init {
        ex_ast_core::ast::walker::collect_nested_items_in_expr(&init.expr, |it| {
            collect_item(it, in_cfg_test, true, line_offset, out);
        });
        if let Some((_, diverge)) = &init.diverge {
            ex_ast_core::ast::walker::collect_nested_items_in_expr(diverge, |it| {
                collect_item(it, in_cfg_test, true, line_offset, out);
            });
        }
    }
}
