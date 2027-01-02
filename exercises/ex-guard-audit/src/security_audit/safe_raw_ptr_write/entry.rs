//! نقطة الدخول وفحص الدوال الآمنة لمدقّق `safe_raw_ptr_write`.

use std::collections::HashMap;

use crate::security::pointer::TypeResolutionCtx;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::shared::{
    LocalTypeResolver, ModArena, ModId, attrs_have_test_fn_attr, ident_eq_raw, ident_to_owned,
    ident_to_owned_stripped, last_type_ident, with_stripped_ident,
};
use syn::{Block, ImplItem, Item, TraitItem};

use super::taint_scope::TaintScope;
use super::type_params::struct_raw_ptr_fields_are_private;
use super::{block_uses_tainted_in_unsafe, is_drop_impl, sig_raw_ptr_params};
use crate::security_audit::SecurityAuditFinding;

fn fn_is_skipped(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    attrs_is_false_in_prod(attrs)
        || attrs_have_test_fn_attr(attrs)
        || (skip_cfg_test && attrs_is_test_only(attrs))
}

fn impl_self_has_private_raw_ptr_fields(
    self_ty: &syn::Type,
    mod_path: &[String],
    mods: &ModArena,
    private_structs: &HashMap<ModId, HashMap<String, bool>>,
) -> bool {
    let Some(ident) = last_type_ident(self_ty) else {
        return false;
    };
    with_stripped_ident(ident, |name| {
        let mut cur = Some(mods.deepest_mod_for_path(mod_path));
        while let Some(mod_id) = cur {
            if let Some(&is_priv) = private_structs.get(&mod_id).and_then(|m| m.get(name)) {
                return is_priv;
            }
            cur = mods.parent_of(mod_id);
        }
        false
    })
}

#[allow(clippy::too_many_arguments)]
fn check_safe_fn(
    sig: &syn::Signature,
    enclosing: &[&syn::Generics],
    type_ctx: TypeResolutionCtx<'_>,
    attrs: &[syn::Attribute],
    block: &Block,
    skip_cfg_test: bool,
    exempt_receiver: bool,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if sig.unsafety.is_some() || fn_is_skipped(attrs, skip_cfg_test) {
        return;
    }
    let raw_ptr_params = sig_raw_ptr_params(sig, enclosing, type_ctx, resolver, exempt_receiver);
    if raw_ptr_params.is_empty() {
        return;
    }
    let mut scope = TaintScope::from_params(raw_ptr_params);
    if block_uses_tainted_in_unsafe(block, false, &mut scope, type_ctx, parsed, resolver) {
        let name = ident_to_owned(&sig.ident);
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
pub fn audit_safe_raw_ptr_write(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut mods = ModArena::new();
    let mut private_structs: HashMap<ModId, HashMap<String, bool>> = HashMap::new();
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        if let Item::Struct(st) = item {
            let is_priv = struct_raw_ptr_fields_are_private(st, walk_ctx.mod_path, resolver);
            let mod_id = mods.intern_mod_path(walk_ctx.mod_path);
            private_structs
                .entry(mod_id)
                .or_default()
                .insert(ident_to_owned_stripped(&st.ident), is_priv);
        }
    });
    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
        Item::Fn(f) => check_safe_fn(
            &f.sig,
            &[],
            TypeResolutionCtx::with_mod_path(walk_ctx.mod_path),
            &f.attrs,
            &f.block,
            skip_cfg_test,
            false,
            parsed,
            resolver,
            &mut findings,
        ),
        Item::Impl(imp) => {
            let impl_ctx = TypeResolutionCtx::new(walk_ctx.mod_path, Some(&imp.self_ty));
            let drop_impl = is_drop_impl(imp);
            let exempt_receiver = impl_self_has_private_raw_ptr_fields(
                &imp.self_ty,
                walk_ctx.mod_path,
                &mods,
                &private_structs,
            );
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    if drop_impl && ident_eq_raw(&m.sig.ident, "drop") {
                        continue;
                    }
                    check_safe_fn(
                        &m.sig,
                        &[&imp.generics],
                        impl_ctx,
                        &m.attrs,
                        &m.block,
                        skip_cfg_test,
                        exempt_receiver,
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
                        false,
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

/// قاعدة تمرير سياقيّة موحّدة لرصد الدوال الآمنة التي تقبل مؤشرًا خامًا وتفكّ إشارته داخل `unsafe`.
#[cfg(feature = "cli")]
pub const SAFE_RAW_PTR_WRITE_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_safe_raw_ptr_write,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
