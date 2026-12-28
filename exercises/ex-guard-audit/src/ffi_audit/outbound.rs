//! تدقيق الدوال الصادرة بـ `extern "C"` ومطابقة سمات FFI والوثائق.

use ex_ast_core::ast::cfg::{CfgPolarity, attrs_any_effective_meta};
use ex_ast_core::ast::pat_binds_ident;
use ex_ast_core::ast::symbol_resolver::LexicalShadowScope;
use syn::{Attribute, Block, Expr, FnArg, Lit, Meta, Signature};

use super::unwind::{UnwindShadow, block_is_unwind_safe};
use super::{FileFfiContext, check_ffi_sig_types, push};
use crate::security_audit::SecurityAuditFinding;

pub(super) const FFI_TYPE_HINT: &str = "(use FFI primitives, raw pointers, `Option<extern \"C\" fn(...)>`, or `#[repr(C)]`/`#[repr(transparent)]`)";

pub(super) fn audit_outbound_ffi_fn(
    attrs: &[Attribute],
    sig: &Signature,
    block: Option<&Block>,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    out: &mut Vec<SecurityAuditFinding>,
) {
    let abi = sig
        .abi
        .as_ref()
        .map(|a| a.name.as_ref().map_or_else(String::new, syn::LitStr::value));
    let exp = attrs_match(
        attrs,
        "unsafe",
        &["no_mangle", "export_name"],
        true,
        CfgPolarity::MayHold,
    );
    if !abi.as_deref().is_some_and(|n| n != "Rust") && !exp {
        return;
    }
    let ln = sig.ident.span().start().line.max(1);
    let is_test = attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
    if is_test || ctx.test_fn_lines.iter().any(|&(s, e)| ln >= s && ln <= e) {
        return;
    }
    let name = &sig.ident;
    let is_unwind = abi.as_deref().is_some_and(|n| n.ends_with("-unwind"));
    let param_sh = UnwindShadow {
        catch_unwind: sig
            .inputs
            .iter()
            .any(|a| matches!(a, FnArg::Typed(p) if pat_binds_ident(&p.pat, "catch_unwind"))),
        ..UnwindShadow::default()
    };
    let mut local_shadows = LexicalShadowScope::new();
    local_shadows.push_sig_params(sig);
    let mut type_env = super::effects::LocalTypeEnv::from_sig(sig, ctx, mod_path);
    if let Some(block) = block
        && !ctx.is_no_std
        && !block_is_unwind_safe(
            block,
            ctx,
            mod_path,
            param_sh,
            &mut local_shadows,
            &mut type_env,
        )
    {
        let d = if is_unwind {
            (!attrs_doc_matches(attrs, &["unwind", "panic", "# safety", "safety:", "تفريغ", "ذعر"]))
                .then(|| format!("FFI lint: outbound `extern \"C-unwind\" fn {name}` with fallible body must document its unwind invariant (or wrap fallible logic in `catch_unwind`)"))
        } else {
            Some(format!(
                "FFI lint: outbound `extern \"C\" fn {name}` lacks a `std::panic::catch_unwind` guard (panicking across `extern \"C\"` aborts or causes UB)"
            ))
        };
        if let Some(d) = d {
            push(out, "ffi_missing_catch_unwind", ln, name.to_string(), d);
        }
    }
    check_ffi_sig_types(sig, ctx, mod_path, "outbound", out);
    if sig.unsafety.is_some() && !attrs_doc_matches(attrs, &["# safety", "safety:"]) {
        let d = format!(
            "FFI lint: `unsafe extern \"C\" fn {name}` must document caller invariants with `/// # Safety` or `// SAFETY:`"
        );
        push(
            out,
            "ffi_unsafe_fn_missing_safety_doc",
            ln,
            name.to_string(),
            d,
        );
    }
}

fn parse_nested_keys(
    m: &syn::meta::ParseNestedMeta<'_>,
    keys: &[&str],
    found: &mut bool,
) -> syn::Result<()> {
    if keys.iter().any(|k| m.path.is_ident(k)) {
        *found = true;
    }
    if m.input.peek(syn::Token![=]) {
        let _: Expr = m.value()?.parse()?;
    } else if m.input.peek(syn::token::Paren) {
        let content;
        syn::parenthesized!(content in m.input);
        let _: proc_macro2::TokenStream = content.parse()?;
    } else if m.input.peek(syn::token::Bracket) {
        let content;
        syn::bracketed!(content in m.input);
        let _: proc_macro2::TokenStream = content.parse()?;
    } else if m.input.peek(syn::token::Brace) {
        let content;
        syn::braced!(content in m.input);
        let _: proc_macro2::TokenStream = content.parse()?;
    }
    Ok(())
}

fn meta_matches_keys(meta: &Meta, wrap: &str, keys: &[&str], direct: bool) -> bool {
    if direct && keys.iter().any(|k| meta.path().is_ident(k)) {
        return true;
    }
    if !wrap.is_empty()
        && meta.path().is_ident(wrap)
        && let Meta::List(list) = meta
    {
        let mut found = false;
        let _ = list.parse_nested_meta(|m| parse_nested_keys(&m, keys, &mut found));
        return found;
    }
    false
}

pub(super) fn attrs_match(
    attrs: &[Attribute],
    wrap: &str,
    keys: &[&str],
    direct: bool,
    polarity: CfgPolarity,
) -> bool {
    attrs_any_effective_meta(attrs, polarity, &mut |meta| {
        meta_matches_keys(meta, wrap, keys, direct)
    })
}

pub(super) fn attrs_doc_matches(attrs: &[Attribute], needles: &[&str]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("doc")
            && matches!(&a.meta, Meta::NameValue(nv) if matches!(&nv.value, Expr::Lit(el) if matches!(&el.lit, Lit::Str(s) if {
                let v = s.value();
                let low = v.to_ascii_lowercase();
                needles.iter().any(|n| low.contains(n) || v.contains(n))
            })))
    })
}
