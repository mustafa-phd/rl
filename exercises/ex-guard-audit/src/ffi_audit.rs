//! وضع فحص كتل FFI (`Item::ForeignMod`) ودوال التصدير (`extern "C" fn`) عبر `syn` 2 AST لـ Rust 2024.

mod collect;
mod context;
mod effects;
mod infallible;
mod outbound;
mod resolver;
mod shadows;
mod type_layout;
pub(crate) mod unwind;

use std::sync::Arc;

pub(crate) use context::FileFfiContext;
use context::{LocalTypeInfo, ModId};
use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use outbound::{FFI_TYPE_HINT, attrs_match, audit_outbound_ffi_fn};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{FnArg, ForeignItem, ImplItem, Item, ReturnType, Signature, TraitItem, Type};
use type_layout::is_ffi_safe_type;

use crate::security_audit::SecurityAuditFinding;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignFnInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_unsafe_block: bool,
    pub is_variadic: bool,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignStaticInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_mut: bool,
    pub is_unsafe_block: bool,
    pub line: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForeignModSummary {
    pub foreign_block_count: usize,
    pub functions: Vec<ForeignFnInfo>,
    pub statics: Vec<ForeignStaticInfo>,
}

/// يفحص جميع كتل `Item::ForeignMod` في الكود الإنتاجي ويُعيد ملخّصها البنيوي.
#[must_use]
pub fn inspect_foreign_mods(parsed: &ParsedSource) -> ForeignModSummary {
    let mut out = ForeignModSummary::default();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |it, _| {
        let Item::ForeignMod(fm) = it else { return };
        out.foreign_block_count += 1;
        let abi: Option<Arc<str>> = fm.abi.name.as_ref().map(|l| Arc::from(l.value()));
        let is_unsafe_block = fm.unsafety.is_some();
        for fi in &fm.items {
            match fi {
                ForeignItem::Fn(f) => out.functions.push(ForeignFnInfo {
                    name: ex_ast_core::shared::ident_to_owned(&f.sig.ident),
                    abi: abi.as_ref().map(Arc::clone),
                    is_unsafe_block,
                    is_variadic: f.sig.variadic.is_some(),
                    line: f.sig.ident.span().start().line.max(1),
                }),
                ForeignItem::Static(s) => out.statics.push(ForeignStaticInfo {
                    name: ex_ast_core::shared::ident_to_owned(&s.ident),
                    abi: abi.as_ref().map(Arc::clone),
                    is_mut: matches!(s.mutability, syn::StaticMutability::Mut(_)),
                    is_unsafe_block,
                    line: s.ident.span().start().line.max(1),
                }),
                _ => {}
            }
        }
    });
    out
}

/// يدقّق كتل `Item::ForeignMod` الواردة ودوال `extern "C" fn` الصادرة وفق قواعد أمان Rust 2024 FFI.
#[must_use]
pub fn audit_foreign_mod_ffi(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_foreign_mod_ffi_with_cfg(parsed, true)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_foreign_mod_ffi`].
#[must_use]
pub fn audit_foreign_mod_ffi_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let is_no_std = attrs_match(
        &parsed.file().attrs,
        "",
        &["no_std"],
        true,
        CfgPolarity::MustHoldInProd,
    );
    let mut ctx = FileFfiContext::new(parsed, is_no_std);
    ctx.collect_ffi_items(parsed, skip_cfg_test);
    let mut out = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |it, walk_ctx| match it {
        Item::ForeignMod(fm) => audit_foreign_mod_item(fm, &ctx, walk_ctx.mod_path, &mut out),
        Item::Fn(f) => audit_outbound_ffi_fn(
            &f.attrs,
            &f.sig,
            Some(&f.block),
            &ctx,
            walk_ctx.mod_path,
            &mut out,
        ),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !(skip_cfg_test && attrs_is_test_only(&m.attrs))
                {
                    audit_outbound_ffi_fn(
                        &m.attrs,
                        &m.sig,
                        Some(&m.block),
                        &ctx,
                        walk_ctx.mod_path,
                        &mut out,
                    );
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !(skip_cfg_test && attrs_is_test_only(&m.attrs))
                {
                    audit_outbound_ffi_fn(
                        &m.attrs,
                        &m.sig,
                        m.default.as_ref(),
                        &ctx,
                        walk_ctx.mod_path,
                        &mut out,
                    );
                }
            }
        }
        _ => {}
    });
    out
}

fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: String,
    detail: String,
) {
    out.push(SecurityAuditFinding {
        audit: "ffi_audit",
        kind,
        line,
        item_name,
        detail,
    });
}

fn check_ffi_sig_types(
    sig: &Signature,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    direction: &str,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let name = &sig.ident;
    let mut check_ty = |ty: &Type, is_ret: bool| {
        if !is_ffi_safe_type(ty, ctx, mod_path, 0) {
            let (s, tl) = (
                ty.to_token_stream().to_string(),
                ty.span().start().line.max(1),
            );
            let what = if is_ret {
                format!("return type `{s}` is not FFI-safe")
            } else {
                format!("parameter uses non-FFI-safe type `{s}`")
            };
            let d =
                format!("FFI lint: {direction} `extern \"C\" fn {name}` {what} {FFI_TYPE_HINT}");
            push(out, "ffi_non_repr_c_type", tl, name.to_string(), d);
        }
    };
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            check_ty(&pt.ty, false);
        }
    }
    if let ReturnType::Type(_, ret_ty) = &sig.output {
        check_ty(ret_ty, true);
    }
}

fn audit_foreign_mod_item(
    fm: &syn::ItemForeignMod,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    out: &mut Vec<SecurityAuditFinding>,
) {
    let ln = fm.abi.extern_token.span.start().line.max(1);
    if fm.unsafety.is_none() {
        let abi = fm
            .abi
            .name
            .as_ref()
            .map_or_else(|| "extern".into(), |s| format!("extern \"{}\"", s.value()));
        let d = format!(
            "Rust 2024 FFI lint: `{abi} {{ ... }}` must be declared `unsafe {abi} {{ ... }}`"
        );
        push(out, "ffi_bare_extern_block", ln, abi, d);
    }
    if fm.abi.name.is_none() {
        let d = "FFI lint: `extern` block omits explicit ABI (specify e.g. `unsafe extern \"C\"`)"
            .into();
        push(out, "ffi_missing_abi", ln, "extern".into(), d);
    }
    for fi in &fm.items {
        match fi {
            ForeignItem::Fn(f) => {
                if f.sig.variadic.is_some() {
                    let (n, fl) = (
                        ex_ast_core::shared::ident_to_owned(&f.sig.ident),
                        f.sig.ident.span().start().line.max(1),
                    );
                    let d = format!(
                        "FFI lint: variadic extern function `{n}(...)` bypasses argument type checking"
                    );
                    push(out, "ffi_variadic_extern_fn", fl, n, d);
                }
                check_ffi_sig_types(&f.sig, ctx, mod_path, "inbound", out);
            }
            ForeignItem::Static(s) => {
                let sl = s.span().start().line.max(1);
                if matches!(s.mutability, syn::StaticMutability::Mut(_)) {
                    let n = ex_ast_core::shared::ident_to_owned(&s.ident);
                    let d = format!(
                        "FFI lint: foreign `static mut {n}` invites unsynchronized global mutable aliasing"
                    );
                    push(out, "ffi_extern_mut_static", sl, n, d);
                }
                if !is_ffi_safe_type(&s.ty, ctx, mod_path, 0) {
                    let n = ex_ast_core::shared::ident_to_owned(&s.ident);
                    let ty_str = s.ty.to_token_stream().to_string();
                    let d = format!(
                        "FFI lint: foreign `static {n}` uses non-FFI-safe type `{ty_str}` {FFI_TYPE_HINT}"
                    );
                    push(
                        out,
                        "ffi_non_repr_c_type",
                        s.ty.span().start().line.max(1),
                        n,
                        d,
                    );
                }
            }
            _ => {}
        }
    }
}
