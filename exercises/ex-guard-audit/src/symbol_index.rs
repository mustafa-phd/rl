//! فهرس الرموز والسمات البنيوية عبر `syn` 2 AST لاستبدال ماسحات البايثون للـ Rust.

mod helpers;
mod nested;
mod public_api;
mod types;

use helpers::*;
use nested::*;
pub use types::*;

use std::sync::Arc;

use syn::spanned::Spanned;
use syn::{AttrStyle, Attribute, Block, Fields, Item, Stmt, TraitItem};

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::shared::{ident_to_owned_stripped, path_is_ident_raw};

/// يستخرج [`SymbolIndex`] حتميًا من [`ParsedSource`] دون إعادة تحليل الملف.
#[must_use]
pub fn extract_symbol_index(parsed: &ParsedSource, line_offset: usize) -> SymbolIndex {
    let file = parsed.file();
    let mut out = SymbolIndex {
        parse_ok: true,
        crate_attrs: extract_crate_attrs(&file.attrs),
        ..SymbolIndex::default()
    };

    if line_offset > 0
        && file.items.len() == 1
        && let Item::Fn(wrapper) = &file.items[0]
        && wrapper.sig.ident == "__ex_guard_audit_snippet"
    {
        for stmt in &wrapper.block.stmts {
            match stmt {
                Stmt::Item(item) => collect_item(item, false, false, line_offset, &mut out),
                Stmt::Expr(expr, _) => {
                    ex_ast_core::ast::walker::collect_nested_items_in_expr(expr, |it| {
                        collect_item(it, false, true, line_offset, &mut out);
                    });
                }
                Stmt::Local(local) => {
                    collect_nested_items_in_local(local, false, line_offset, &mut out);
                }
                Stmt::Macro(_) => {}
            }
        }
        return out;
    }

    for item in &file.items {
        collect_item(item, false, false, line_offset, &mut out);
    }
    out
}

fn extract_crate_attrs(attrs: &[Attribute]) -> CrateAttrs {
    let mut ca = CrateAttrs::default();
    for attr in attrs {
        if !matches!(attr.style, AttrStyle::Inner(_)) {
            continue;
        }
        if path_is_ident_raw(attr.path(), "no_std") {
            ca.no_std = true;
        } else if path_is_ident_raw(attr.path(), "forbid") {
            for lint in attrs_extract_list_idents(std::slice::from_ref(attr), "forbid") {
                if lint == "unsafe_code" {
                    ca.forbid_unsafe_code = true;
                }
                ca.forbid.push(lint);
            }
        } else if path_is_ident_raw(attr.path(), "deny") {
            ca.deny.extend(attrs_extract_list_idents(
                std::slice::from_ref(attr),
                "deny",
            ));
        } else if path_is_ident_raw(attr.path(), "allow") {
            ca.allow.extend(attrs_extract_list_idents(
                std::slice::from_ref(attr),
                "allow",
            ));
        } else if path_is_ident_raw(attr.path(), "cfg_attr") {
            inspect_cfg_attr_inner(attr, &mut ca);
        }
    }
    ca
}

fn inspect_cfg_attr_inner(attr: &Attribute, ca: &mut CrateAttrs) {
    let _ = attr.parse_args_with(|input: syn::parse::ParseStream<'_>| {
        let mut pred_tokens = Vec::new();
        while !input.is_empty() && !input.peek(syn::Token![,]) {
            pred_tokens.push(input.parse::<proc_macro2::TokenTree>()?);
        }
        if input.peek(syn::Token![,]) {
            let _ = input.parse::<syn::Token![,]>()?;
        }
        let pred_str: Arc<str> = Arc::from(normalize_tokens(
            &pred_tokens
                .into_iter()
                .collect::<proc_macro2::TokenStream>()
                .to_string(),
        ));
        while !input.is_empty() {
            let meta = input.parse::<syn::Meta>()?;
            if path_is_ident_raw(meta.path(), "no_std") {
                ca.cfg_attr_no_std = true;
            } else if path_is_ident_raw(meta.path(), "forbid")
                && let syn::Meta::List(ml) = &meta
            {
                let mut has_unsafe_code = false;
                let _ = ml.parse_nested_meta(|nested| {
                    if path_is_ident_raw(&nested.path, "unsafe_code") {
                        has_unsafe_code = true;
                    }
                    Ok(())
                });
                if has_unsafe_code {
                    ca.cfg_attr_forbid_unsafe_code.push(Arc::clone(&pred_str));
                }
            }
            if input.peek(syn::Token![,]) {
                let _ = input.parse::<syn::Token![,]>()?;
            }
        }
        Ok(())
    });
}

#[allow(clippy::too_many_arguments)]
fn build_fn_symbol(
    attrs: &[Attribute],
    vis: &syn::Visibility,
    sig: &syn::Signature,
    block: Option<&Block>,
    kind: &'static str,
    owner: Option<Arc<str>>,
    in_trait_impl: bool,
    in_cfg_test: bool,
    in_fn_body: bool,
    start_line: usize,
    end_line: usize,
) -> FnSymbol {
    let has_body = block.is_some();
    let is_empty_body = block.is_some_and(ex_ast_core::shared::block_is_noop);
    let has_todo = block.is_some_and(block_has_todo_or_unimplemented);
    let abi = sig.abi.as_ref().map(|a| {
        a.name
            .as_ref()
            .map_or_else(|| "C".to_owned(), syn::LitStr::value)
    });
    FnSymbol {
        name: ident_to_owned_stripped(&sig.ident),
        kind,
        owner,
        in_trait_impl,
        visibility: format_visibility(vis),
        start_line,
        end_line,
        is_unsafe: sig.unsafety.is_some(),
        is_async: sig.asyncness.is_some(),
        is_const: sig.constness.is_some(),
        is_extern: sig.abi.is_some(),
        abi,
        has_body,
        is_empty_body,
        has_todo_or_unimplemented: has_todo,
        is_stub_body: has_body && (is_empty_body || has_todo),
        has_hrtb: sig_has_hrtb(sig),
        generics: collect_generic_param_names(&sig.generics),
        param_types: extract_param_types(sig),
        return_type: extract_return_type(sig),
        is_test: attrs_has_test(attrs),
        is_proc_macro: attrs_is_proc_macro(attrs),
        is_deprecated: attrs_has_ident(attrs, "deprecated"),
        has_target_feature: attrs_has_ident(attrs, "target_feature"),
        has_deny_improper_ctypes: attrs_has_lint(attrs, "deny", "improper_ctypes_definitions"),
        in_cfg_test,
        in_fn_body,
        is_infallible_result_main: fn_is_infallible_result_main(sig, block, in_fn_body),
    }
}

fn collect_item(
    item: &Item,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    match item {
        Item::Fn(f) => {
            let cfg_test = in_cfg_test || attrs_is_cfg_test_or_kani(&f.attrs);
            let span = f.span();
            out.functions.push(build_fn_symbol(
                &f.attrs,
                &f.vis,
                &f.sig,
                Some(&f.block),
                "free",
                None,
                false,
                cfg_test,
                in_fn_body,
                adjust_line(span.start().line, line_offset),
                adjust_line(span.end().line, line_offset),
            ));
            collect_block_nested_items(&f.block, cfg_test, line_offset, out);
        }
        Item::Struct(st) => collect_struct_item(st, in_cfg_test, in_fn_body, line_offset, out),
        Item::Trait(tr) => collect_trait_item(tr, in_cfg_test, in_fn_body, line_offset, out),
        Item::Impl(imp) => collect_impl_item(imp, in_cfg_test, in_fn_body, line_offset, out),
        other => collect_misc_item(other, in_cfg_test, in_fn_body, line_offset, out),
    }
}

fn collect_struct_item(
    st: &syn::ItemStruct,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    let cfg_test = in_cfg_test || attrs_is_cfg_test_or_kani(&st.attrs);
    let span = st.span();
    let (kind, fields) = match &st.fields {
        Fields::Named(nf) => (
            "named",
            nf.named
                .iter()
                .map(|f| StructFieldSymbol {
                    name: f.ident.as_ref().map(ident_to_owned_stripped),
                    visibility: format_visibility(&f.vis),
                    ty: format_type(&f.ty),
                })
                .collect(),
        ),
        Fields::Unnamed(uf) => (
            "tuple",
            uf.unnamed
                .iter()
                .map(|f| StructFieldSymbol {
                    name: None,
                    visibility: format_visibility(&f.vis),
                    ty: format_type(&f.ty),
                })
                .collect(),
        ),
        Fields::Unit => ("unit", Vec::new()),
    };
    out.structs.push(StructSymbol {
        name: ident_to_owned_stripped(&st.ident),
        visibility: format_visibility(&st.vis),
        start_line: adjust_line(span.start().line, line_offset),
        end_line: adjust_line(span.end().line, line_offset),
        kind,
        fields,
        derives: attrs_extract_list_idents(&st.attrs, "derive"),
        serde_attrs: attrs_extract_list_idents(&st.attrs, "serde"),
        reprs: attrs_extract_list_idents(&st.attrs, "repr"),
        is_non_exhaustive: attrs_has_ident(&st.attrs, "non_exhaustive"),
        is_deprecated: attrs_has_ident(&st.attrs, "deprecated"),
        in_cfg_test: cfg_test,
        in_fn_body,
    });
}

fn collect_trait_item(
    tr: &syn::ItemTrait,
    in_cfg_test: bool,
    in_fn_body: bool,
    line_offset: usize,
    out: &mut SymbolIndex,
) {
    let cfg_test = in_cfg_test || attrs_is_cfg_test_or_kani(&tr.attrs);
    let span = tr.span();
    let tr_name: Arc<str> = Arc::from(ident_to_owned_stripped(&tr.ident));
    let tr_is_pub = matches!(tr.vis, syn::Visibility::Public(_));
    out.traits.push(TraitSymbol {
        name: Arc::clone(&tr_name),
        visibility: format_visibility(&tr.vis),
        start_line: adjust_line(span.start().line, line_offset),
        end_line: adjust_line(span.end().line, line_offset),
        is_unsafe: tr.unsafety.is_some(),
        is_deprecated: attrs_has_ident(&tr.attrs, "deprecated"),
        in_cfg_test: cfg_test,
        in_fn_body,
    });
    for ti in &tr.items {
        match ti {
            TraitItem::Fn(m) => {
                let m_cfg = cfg_test || attrs_is_cfg_test_or_kani(&m.attrs);
                let ms = m.span();
                out.functions.push(build_fn_symbol(
                    &m.attrs,
                    &syn::Visibility::Inherited,
                    &m.sig,
                    m.default.as_ref(),
                    "trait",
                    Some(Arc::clone(&tr_name)),
                    tr_is_pub,
                    m_cfg,
                    in_fn_body,
                    adjust_line(ms.start().line, line_offset),
                    adjust_line(ms.end().line, line_offset),
                ));
                if let Some(blk) = &m.default {
                    collect_block_nested_items(blk, m_cfg, line_offset, out);
                }
            }
            TraitItem::Type(t) => {
                let ts = t.span();
                out.type_aliases.push(TypeAliasSymbol {
                    name: ident_to_owned_stripped(&t.ident),
                    visibility: "private".to_owned(),
                    start_line: adjust_line(ts.start().line, line_offset),
                    end_line: adjust_line(ts.end().line, line_offset),
                    is_deprecated: attrs_has_ident(&t.attrs, "deprecated"),
                    in_cfg_test: cfg_test || attrs_is_cfg_test_or_kani(&t.attrs),
                    in_fn_body,
                    in_trait_or_trait_impl: tr_is_pub,
                });
            }
            TraitItem::Const(c) => {
                let cs = c.span();
                out.consts.push(ConstSymbol {
                    name: ident_to_owned_stripped(&c.ident),
                    kind: "const",
                    visibility: "private".to_owned(),
                    ty: format_type(&c.ty),
                    expr: c
                        .default
                        .as_ref()
                        .map_or_else(String::new, |(_, e)| format_expr(e)),
                    start_line: adjust_line(cs.start().line, line_offset),
                    end_line: adjust_line(cs.end().line, line_offset),
                    is_deprecated: attrs_has_ident(&c.attrs, "deprecated"),
                    has_global_allocator: false,
                    in_cfg_test: cfg_test || attrs_is_cfg_test_or_kani(&c.attrs),
                    in_fn_body,
                    in_trait_or_trait_impl: tr_is_pub,
                });
            }
            _ => {}
        }
    }
}

mod collect_items;
use collect_items::{collect_impl_item, collect_misc_item};
