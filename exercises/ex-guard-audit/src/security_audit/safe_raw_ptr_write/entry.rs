//! نقطة الدخول وفحص الدوال الآمنة لمدقّق `safe_raw_ptr_write`.

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::security::pointer::TypeResolutionCtx;
use ex_ast_core::shared::{LocalTypeResolver, attrs_have_test_fn_attr};
use syn::{Block, ImplItem, Item, TraitItem};

use super::taint_scope::TaintScope;
use super::{block_uses_tainted_in_unsafe, sig_raw_ptr_params};
use crate::security_audit::SecurityAuditFinding;

fn fn_is_skipped(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    attrs_is_false_in_prod(attrs)
        || attrs_have_test_fn_attr(attrs)
        || (skip_cfg_test && attrs_is_test_only(attrs))
}

#[allow(clippy::too_many_arguments)]
fn check_safe_fn(
    sig: &syn::Signature,
    enclosing: &[&syn::Generics],
    type_ctx: TypeResolutionCtx<'_>,
    attrs: &[syn::Attribute],
    block: &Block,
    skip_cfg_test: bool,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if sig.unsafety.is_some() || fn_is_skipped(attrs, skip_cfg_test) {
        return;
    }
    let raw_ptr_params = sig_raw_ptr_params(sig, enclosing, type_ctx, resolver);
    if raw_ptr_params.is_empty() {
        return;
    }
    let mut scope = TaintScope::from_params(raw_ptr_params);
    if block_uses_tainted_in_unsafe(block, false, &mut scope, type_ctx, parsed, resolver) {
        let name = sig.ident.to_string();
        findings.push(SecurityAuditFinding {
            audit: "safe_raw_ptr_write",
            kind: "safe_raw_ptr_write",
            line: sig.ident.span().start().line.max(1),
            detail: format!(
                "safe-raw-ptr-write lint: safe `fn {name}` accepts a caller-supplied raw pointer (`*const T` / `*mut T` / `NonNull<T>`) and performs raw-pointer dereference/write/copy/offset inside `unsafe {{ ... }}`; either mark the function `unsafe fn` with a `# Safety` contract or accept a safe slice/reference (e.g. `&mut [MaybeUninit<u8>]`)"
            ),
            item_name: name,
        });
    }
}

/// يدقّق الدوال الآمنة لاكتشاف أي دالة تقبل مؤشرًا خامًا وتفكّ إشارته أو تمرّره إلى عملية غير آمنة داخل `unsafe { ... }`.
#[must_use]
pub fn audit_safe_raw_ptr_write(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
        Item::Fn(f) => check_safe_fn(
            &f.sig,
            &[],
            TypeResolutionCtx::with_mod_path(walk_ctx.mod_path),
            &f.attrs,
            &f.block,
            skip_cfg_test,
            parsed,
            resolver,
            &mut findings,
        ),
        Item::Impl(imp) => {
            let impl_ctx = TypeResolutionCtx::new(walk_ctx.mod_path, Some(&imp.self_ty));
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_safe_fn(
                        &m.sig,
                        &[&imp.generics],
                        impl_ctx,
                        &m.attrs,
                        &m.block,
                        skip_cfg_test,
                        parsed,
                        resolver,
                        &mut findings,
                    );
                }
            }
        }
        Item::Trait(tr) => {
            let trait_ctx = TypeResolutionCtx::with_mod_path(walk_ctx.mod_path);
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_safe_fn(
                        &m.sig,
                        &[&tr.generics],
                        trait_ctx,
                        &m.attrs,
                        block,
                        skip_cfg_test,
                        parsed,
                        resolver,
                        &mut findings,
                    );
                }
            }
        }
        _ => {}
    });
    findings
}
