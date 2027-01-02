//! AST-backed Level 6, Level 11, and Level 12 hygiene audit (`level_hygiene`).

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::attrs::attrs_have_derive_with_polarity;
use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
    type_has_ident_matching, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{
    Expr, ExprLit, ImplItem, Lit, Pat, Path, PathArguments, Stmt, Type, UseTree, Visibility,
};

use super::level_hygiene_helpers::{
    check_enqueue_wait_deadline, check_sig_u8_8, check_type_u8_8, collect_usize_consts,
    is_allow_unsafe_code_attr, is_webauthn_creds_ctor_expr, path_is_webauthn_creds_args,
};
use super::{FindingSink, SecurityAuditFinding};

const UNBOUNDED_STD_COLLECTIONS: &[&str] = &["HashMap", "HashSet", "BTreeMap", "BTreeSet"];
const KEYED_TTL_CTORS: &[&str] = &["try_new", "new", "with_capacity", "default"];

fn collect_use_collection_aliases(tree: &UseTree, out: &mut HashSet<String>) {
    match tree {
        UseTree::Path(p) => collect_use_collection_aliases(&p.tree, out),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_collection_aliases(item, out);
            }
        }
        UseTree::Rename(r) => {
            let src = ident_to_owned_stripped(&r.ident);
            if UNBOUNDED_STD_COLLECTIONS.contains(&src.as_str()) {
                out.insert(ident_to_owned_stripped(&r.rename));
            }
        }
        _ => {}
    }
}

fn collect_collection_aliases(file: &syn::File, skip_cfg_test: bool) -> HashSet<String> {
    let mut aliases: HashSet<String> = HashSet::new();
    let mut type_defs: Vec<(String, Vec<String>)> = Vec::new();
    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemUse(u) => collect_use_collection_aliases(&u.tree, &mut aliases),
            AstEvent::ItemType(t) => {
                let mut idents = Vec::new();
                let _ = type_has_ident_matching(&t.ty, &mut |tok| {
                    idents.push(tok.to_owned());
                    false
                });
                type_defs.push((ident_to_owned_stripped(&t.ident), idents));
            }
            _ => {}
        }
        WalkAction::Continue
    });
    let mut changed = true;
    while changed {
        changed = false;
        let mut i = 0;
        while i < type_defs.len() {
            if aliases.contains(&type_defs[i].0) {
                type_defs.swap_remove(i);
            } else if type_defs[i].1.iter().any(|tok| {
                UNBOUNDED_STD_COLLECTIONS.contains(&tok.as_str()) || aliases.contains(tok)
            }) {
                let (name, _) = type_defs.swap_remove(i);
                aliases.insert(name);
                changed = true;
            } else {
                i += 1;
            }
        }
    }
    aliases
}

fn is_u8_array_32(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => is_u8_array_32(&g.elem),
        Type::Paren(p) => is_u8_array_32(&p.elem),
        Type::Array(arr) => {
            matches!(arr.elem.as_ref(), Type::Path(tp) if tp.path.is_ident("u8"))
                && matches!(
                    &arr.len,
                    Expr::Lit(ExprLit { lit: Lit::Int(li), .. }) if li.base10_digits() == "32"
                )
        }
        _ => false,
    }
}

fn type_contains_secret_key_bytes_32(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            let direct = ident_eq_raw(&seg.ident, "SecretKeyBytes")
                && matches!(
                    &seg.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.len() == 1
                            && matches!(
                                ab.args.first(),
                                Some(syn::GenericArgument::Const(Expr::Lit(ExprLit {
                                    lit: Lit::Int(li),
                                    ..
                                }))) if li.base10_digits() == "32"
                            )
                );
            direct
                || matches!(
                    &seg.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|a| matches!(
                            a,
                            syn::GenericArgument::Type(inner) if type_contains_secret_key_bytes_32(inner)
                        ))
                )
        }),
        Type::Reference(r) => type_contains_secret_key_bytes_32(&r.elem),
        Type::Slice(s) => type_contains_secret_key_bytes_32(&s.elem),
        Type::Array(a) => type_contains_secret_key_bytes_32(&a.elem),
        Type::Tuple(t) => t.elems.iter().any(type_contains_secret_key_bytes_32),
        Type::Paren(p) => type_contains_secret_key_bytes_32(&p.elem),
        Type::Group(g) => type_contains_secret_key_bytes_32(&g.elem),
        _ => false,
    }
}

fn use_tree_renames_keyed_ttl(tree: &UseTree, sink: &mut FindingSink<'_>) {
    match tree {
        UseTree::Path(p) => use_tree_renames_keyed_ttl(&p.tree, sink),
        UseTree::Group(g) => {
            for item in &g.items {
                use_tree_renames_keyed_ttl(item, sink);
            }
        }
        UseTree::Rename(r) if ident_eq_raw(&r.ident, "KeyedTtlStore") => {
            sink.push(
                "plain_keyed_ttl_store",
                line_of(r.ident.span()),
                ident_to_owned_stripped(&r.rename),
                "",
            );
        }
        _ => {}
    }
}

fn check_doc_attr_jwt_strict(attr: &syn::Attribute, sink: &mut FindingSink<'_>) {
    let _ = super::any_effective_ident_name_value(attr, "doc", CfgPolarity::MayHold, &mut |nv| {
        if let Expr::Lit(ExprLit {
            lit: Lit::Str(ls), ..
        }) = &nv.value
        {
            let val = ls.value();
            if let Some(pos) = val.find("JwtValidationPolicy::strict") {
                let after = val[pos + "JwtValidationPolicy::strict".len()..].trim_start();
                if after.starts_with('(') {
                    let base_line = line_of(attr.pound_token.span);
                    let extra = val[..pos].matches('\n').count();
                    sink.push(
                        "removed_jwt_policy_strict_doc",
                        base_line + extra,
                        "JwtValidationPolicy::strict",
                        "",
                    );
                    return true;
                }
            }
        }
        false
    });
}

fn inspect_struct_hygiene(
    st: &syn::ItemStruct,
    usize_consts: &HashMap<String, usize>,
    exempt_keyed_ttl_locs: &mut HashSet<(usize, usize)>,
    webauthn_cred_structs: &mut HashSet<String>,
    sink: &mut FindingSink<'_>,
) {
    with_stripped_ident(&st.ident, |st_name| {
        let is_l11_handle = st_name == "VaultKeyRef" || st_name == "HsmKeyHandle";
        let is_l11_vault = st_name == "RateLimitedVault" || st_name == "HsmQuotaVault";
        if is_l11_vault
            && matches!(st.vis, Visibility::Public(_))
            && !attrs_have_derive_with_polarity(&st.attrs, "ZeroizeOnDrop", CfgPolarity::MustHold)
        {
            sink.push(
                "level11_missing_zeroize_on_drop",
                line_of(st.ident.span()),
                st_name,
                "",
            );
        }
        let mut hsm_has_skb32 = false;
        for f in &st.fields {
            check_type_u8_8(&f.ty, usize_consts, sink);
            let mut check_field = |fname: &str| {
                if is_l11_handle && !matches!(f.vis, Visibility::Inherited) {
                    sink.push(
                        "level11_handle_pub_field",
                        line_of(f.span()),
                        st_name,
                        fname,
                    );
                }
                if st_name == "HsmQuotaVault" {
                    if fname == "secret" && is_u8_array_32(&f.ty) {
                        sink.push("level11_raw_secret_32", line_of(f.span()), st_name, fname);
                    }
                    if type_contains_secret_key_bytes_32(&f.ty) {
                        hsm_has_skb32 = true;
                    }
                }
                if fname == "credentials"
                    && let Type::Path(tp) = &f.ty
                    && let Some(seg) = tp.path.segments.last()
                    && ident_eq_raw(&seg.ident, "KeyedTtlStore")
                    && path_is_webauthn_creds_args(&seg.arguments)
                {
                    let sp = seg.ident.span().start();
                    exempt_keyed_ttl_locs.insert((sp.line, sp.column));
                    webauthn_cred_structs.insert(st_name.to_owned());
                }
            };
            if let Some(fi) = &f.ident {
                with_stripped_ident(fi, check_field);
            } else {
                check_field("");
            }
        }
        if st_name == "HsmQuotaVault" && matches!(st.vis, Visibility::Public(_)) && !hsm_has_skb32 {
            sink.push(
                "level11_missing_secret_key_bytes_32",
                line_of(st.ident.span()),
                st_name,
                "",
            );
        }
    });
}

fn inspect_impl_hygiene(
    imp: &syn::ItemImpl,
    skip_cfg_test: bool,
    exempt_keyed_ttl_locs: &mut HashSet<(usize, usize)>,
    pending_struct_exempts: &mut Vec<(String, (usize, usize))>,
    sink: &mut FindingSink<'_>,
) {
    let self_ident = match imp.self_ty.as_ref() {
        Type::Path(tp) => tp.path.segments.last().map(|s| &s.ident),
        _ => None,
    };
    let Some(self_ident) = self_ident else {
        return;
    };
    with_stripped_ident(self_ident, |self_ty| {
        if let Some((_, tr, _)) = &imp.trait_
            && tr
                .segments
                .last()
                .is_some_and(|s| ident_eq_raw(&s.ident, "Drop"))
        {
            if self_ty == "HsmQuotaVault" {
                sink.push(
                    "level11_manual_drop_hsm_vault",
                    line_of(imp.impl_token.span),
                    self_ty,
                    "",
                );
            } else if self_ty == "EnqueueSlotGuard" {
                for item in &imp.items {
                    if let ImplItem::Fn(f) = item {
                        let _ = walk_block_prod_prunable(&f.block, skip_cfg_test, |bev, _| {
                            if let AstEvent::Expr(Expr::MethodCall(mc)) = bev
                                && ident_eq_raw(&mc.method, "notify_space_available")
                            {
                                sink.push(
                                    "level12_drop_notify_space",
                                    line_of(mc.method.span()),
                                    "notify_space_available",
                                    "",
                                );
                            } else if let AstEvent::Expr(Expr::Call(c)) = bev
                                && let Expr::Path(ep) = c.func.as_ref()
                                && ep.path.segments.last().is_some_and(|s| {
                                    ident_eq_raw(&s.ident, "notify_space_available")
                                })
                            {
                                sink.push(
                                    "level12_drop_notify_space",
                                    line_of(ep.span()),
                                    "notify_space_available",
                                    "",
                                );
                            }
                            WalkAction::Continue
                        });
                    }
                }
            }
        } else if imp.trait_.is_none() {
            for item in &imp.items {
                if let ImplItem::Fn(f) = item
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs))
                {
                    let _ = walk_block_prod_prunable(&f.block, skip_cfg_test, |bev, _| {
                        if let AstEvent::Expr(Expr::Struct(es)) = bev
                            && es.path.is_ident("Self")
                        {
                            for fv in &es.fields {
                                if let syn::Member::Named(id) = &fv.member
                                    && ident_eq_raw(id, "credentials")
                                    && let Some((explicit, loc)) =
                                        is_webauthn_creds_ctor_expr(&fv.expr)
                                {
                                    if explicit {
                                        exempt_keyed_ttl_locs.insert(loc);
                                    } else {
                                        pending_struct_exempts.push((self_ty.to_owned(), loc));
                                    }
                                }
                            }
                        }
                        WalkAction::Continue
                    });
                }
            }
            if self_ty == "VaultKeyRef" || self_ty == "HsmKeyHandle" {
                for item in &imp.items {
                    if let ImplItem::Fn(f) = item
                        && ident_eq_raw(&f.sig.ident, "new")
                        && !matches!(f.vis, Visibility::Inherited)
                    {
                        sink.push(
                            "level11_handle_pub_new",
                            line_of(f.sig.ident.span()),
                            self_ty,
                            "new",
                        );
                    }
                }
            }
            if self_ty == "HmacVault" || self_ty == "HsmQuotaVault" {
                let has_prov = imp.items.iter().any(|item| {
                    matches!(item, ImplItem::Fn(f) if ident_eq_raw(&f.sig.ident, "provision") && matches!(f.vis, Visibility::Public(_)))
                });
                sink.push(
                    if has_prov {
                        "level11_vault_has_provision"
                    } else {
                        "level11_vault_impl_no_provision"
                    },
                    line_of(imp.impl_token.span),
                    self_ty,
                    "",
                );
            }
        }
    });
}

fn inspect_fn_hygiene(
    sig: &syn::Signature,
    block: &syn::Block,
    usize_consts: &HashMap<String, usize>,
    skip_cfg_test: bool,
    sink: &mut FindingSink<'_>,
) {
    check_sig_u8_8(sig, usize_consts, sink);
    if ident_eq_raw(&sig.ident, "zeroize") {
        sink.push("adhoc_zeroize_fn", line_of(sig.ident.span()), "zeroize", "");
    }
    if sig.asyncness.is_some() && ident_eq_raw(&sig.ident, "enqueue_wait_with_timeout") {
        check_enqueue_wait_deadline(block, line_of(sig.ident.span()), skip_cfg_test, sink);
    }
}

/// Audits Level 6 crate hygiene, Level 11 vault handle/zeroize guards, and Level 12 backpressure guards.
#[must_use]
pub fn audit_level_hygiene(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let file = ctx.parsed.file();
    let skip_cfg_test = ctx.skip_cfg_test();
    let usize_consts = collect_usize_consts(file, skip_cfg_test);
    let col_aliases = collect_collection_aliases(file, skip_cfg_test);
    let mut findings = Vec::new();
    let mut exempt_keyed_ttl_locs: HashSet<(usize, usize)> = HashSet::new();
    let mut webauthn_cred_structs: HashSet<String> = HashSet::new();
    let mut pending_struct_exempts: Vec<(String, (usize, usize))> = Vec::new();
    let mut keyed_ttl_finding_locs: Vec<(usize, (usize, usize))> = Vec::new();

    {
        let mut sink = FindingSink::new("level_hygiene", &mut findings);
        for attr in &file.attrs {
            check_doc_attr_jwt_strict(attr, &mut sink);
            if is_allow_unsafe_code_attr(attr) {
                sink.push(
                    "level12_slot_pool_regression",
                    line_of(attr.pound_token.span),
                    "allow(unsafe_code)",
                    "module_allow_unsafe",
                );
            }
        }

        let _ = walk_file_prunable(file, false, |ev, _| {
            match ev {
                AstEvent::Attribute(attr) => check_doc_attr_jwt_strict(attr, &mut sink),
                AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                    return WalkAction::SkipChildren;
                }
                AstEvent::ItemUse(u) => use_tree_renames_keyed_ttl(&u.tree, &mut sink),
                AstEvent::ItemStruct(st) => inspect_struct_hygiene(
                    st,
                    &usize_consts,
                    &mut exempt_keyed_ttl_locs,
                    &mut webauthn_cred_structs,
                    &mut sink,
                ),
                AstEvent::ItemImpl(imp) => inspect_impl_hygiene(
                    imp,
                    skip_cfg_test,
                    &mut exempt_keyed_ttl_locs,
                    &mut pending_struct_exempts,
                    &mut sink,
                ),
                AstEvent::ItemFn(f) => {
                    inspect_fn_hygiene(&f.sig, &f.block, &usize_consts, skip_cfg_test, &mut sink)
                }
                AstEvent::ImplItemFn(f) => {
                    if skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs) {
                        return WalkAction::SkipChildren;
                    }
                    inspect_fn_hygiene(&f.sig, &f.block, &usize_consts, skip_cfg_test, &mut sink);
                }
                AstEvent::ItemType(t) => check_type_u8_8(&t.ty, &usize_consts, &mut sink),
                AstEvent::ItemConst(c) => check_type_u8_8(&c.ty, &usize_consts, &mut sink),
                AstEvent::ItemStatic(s) => check_type_u8_8(&s.ty, &usize_consts, &mut sink),
                AstEvent::Stmt(Stmt::Local(loc)) => {
                    if let Pat::Type(pt) = &loc.pat {
                        check_type_u8_8(&pt.ty, &usize_consts, &mut sink);
                    }
                }
                AstEvent::Expr(Expr::Struct(es)) if !es.path.is_ident("Self") => {
                    let target_struct = es
                        .path
                        .segments
                        .last()
                        .map(|s| ident_to_owned_stripped(&s.ident));
                    for fv in &es.fields {
                        if let syn::Member::Named(id) = &fv.member
                            && ident_eq_raw(id, "credentials")
                            && let Some((explicit, loc)) = is_webauthn_creds_ctor_expr(&fv.expr)
                        {
                            if explicit {
                                exempt_keyed_ttl_locs.insert(loc);
                            } else if let Some(ref st_name) = target_struct {
                                pending_struct_exempts.push((st_name.to_owned(), loc));
                            }
                        }
                    }
                }
                AstEvent::Path(p) => {
                    check_path_hygiene(p, &col_aliases, &mut sink, &mut keyed_ttl_finding_locs)
                }
                AstEvent::Ident(id) => {
                    with_stripped_ident(id, |name| {
                        if name == "worker_scratch" || name == "copy_slot_into" {
                            sink.push(
                                "level12_slot_pool_regression",
                                line_of(id.span()),
                                name,
                                name,
                            );
                        }
                    });
                }
                _ => {}
            }
            WalkAction::Continue
        });
    }

    for (struct_name, loc) in pending_struct_exempts {
        if webauthn_cred_structs.contains(&struct_name) {
            exempt_keyed_ttl_locs.insert(loc);
        }
    }
    for (idx, loc) in keyed_ttl_finding_locs {
        if exempt_keyed_ttl_locs.contains(&loc) {
            findings[idx].detail = "webauthn_creds_exempt".to_owned();
        }
    }
    findings
}

fn check_path_hygiene(
    p: &Path,
    col_aliases: &HashSet<String>,
    sink: &mut FindingSink<'_>,
    keyed_ttl_finding_locs: &mut Vec<(usize, (usize, usize))>,
) {
    let mut segs = p.segments.iter().peekable();
    while let Some(seg) = segs.next() {
        let next_seg = segs.peek().copied();
        with_stripped_ident(&seg.ident, |name| {
            if name == "KeyedTtlStore" {
                let has_generics = matches!(seg.arguments, PathArguments::AngleBracketed(_));
                let next_is_ctor = next_seg.is_some_and(|n| {
                    with_stripped_ident(&n.ident, |next| KEYED_TTL_CTORS.contains(&next))
                });
                if has_generics || next_is_ctor {
                    let sp = seg.ident.span().start();
                    let finding_idx = sink.len();
                    sink.push("plain_keyed_ttl_store", line_of(seg.ident.span()), name, "");
                    keyed_ttl_finding_locs.push((finding_idx, (sp.line, sp.column)));
                }
            }
            let is_std_col = UNBOUNDED_STD_COLLECTIONS.contains(&name);
            let is_alias = col_aliases.contains(name);
            if is_std_col
                && (matches!(seg.arguments, PathArguments::AngleBracketed(_)) || next_seg.is_some())
            {
                sink.push(
                    "unbounded_auth_collection",
                    line_of(seg.ident.span()),
                    name,
                    "std",
                );
            } else if is_alias {
                sink.push(
                    "unbounded_auth_collection",
                    line_of(seg.ident.span()),
                    name,
                    "alias",
                );
            }
        });
    }
}
