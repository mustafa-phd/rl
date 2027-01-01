//! AST-backed Level 6, Level 11, and Level 12 hygiene audit (`level_hygiene`).

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{
    Expr, ExprLit, GenericArgument, ImplItem, Lit, Pat, Path, PathArguments, Stmt, Type, UseTree,
    Visibility,
};

use super::SecurityAuditFinding;
use super::level_hygiene_helpers::{
    check_enqueue_wait_deadline, check_sig_u8_8, check_type_u8_8, eval_usize_expr, has_derive,
    is_allow_unsafe_code_attr, push_finding,
};

const UNBOUNDED_STD_COLLECTIONS: &[&str] = &["HashMap", "HashSet", "BTreeMap", "BTreeSet"];
const KEYED_TTL_CTORS: &[&str] = &["try_new", "new", "with_capacity", "default"];

fn collect_usize_consts(file: &syn::File, skip_cfg_test: bool) -> HashMap<String, usize> {
    let mut raw_consts: Vec<(String, Expr)> = Vec::new();
    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemConst(c) => {
                if let Type::Path(tp) = c.ty.as_ref()
                    && tp
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| ident_eq_raw(&s.ident, "usize"))
                {
                    raw_consts.push((ident_to_owned_stripped(&c.ident), (*c.expr).clone()));
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    let mut resolved = HashMap::new();
    let mut changed = true;
    while changed {
        changed = false;
        for (name, expr) in &raw_consts {
            if resolved.contains_key(name) {
                continue;
            }
            if let Some(v) = eval_usize_expr(expr, &resolved) {
                resolved.insert(name.clone(), v);
                changed = true;
            }
        }
    }
    resolved
}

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

fn tokens_mention_any(ts: &str, targets: &HashSet<String>) -> bool {
    ts.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| targets.contains(tok))
}

fn collect_collection_aliases(file: &syn::File, skip_cfg_test: bool) -> HashSet<String> {
    let mut aliases: HashSet<String> = HashSet::new();
    let mut type_defs: Vec<(String, String)> = Vec::new();
    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemUse(u) => collect_use_collection_aliases(&u.tree, &mut aliases),
            AstEvent::ItemType(t) => {
                type_defs.push((
                    ident_to_owned_stripped(&t.ident),
                    t.ty.to_token_stream().to_string(),
                ));
            }
            _ => {}
        }
        WalkAction::Continue
    });
    let mut targets: HashSet<String> = UNBOUNDED_STD_COLLECTIONS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    targets.extend(aliases.iter().cloned());
    let mut changed = true;
    while changed {
        changed = false;
        for (name, ty_str) in &type_defs {
            if !aliases.contains(name) && tokens_mention_any(ty_str, &targets) {
                aliases.insert(name.clone());
                targets.insert(name.clone());
                changed = true;
            }
        }
    }
    aliases
}

fn use_tree_renames_keyed_ttl(tree: &UseTree, findings: &mut Vec<SecurityAuditFinding>) {
    match tree {
        UseTree::Path(p) => use_tree_renames_keyed_ttl(&p.tree, findings),
        UseTree::Group(g) => {
            for item in &g.items {
                use_tree_renames_keyed_ttl(item, findings);
            }
        }
        UseTree::Rename(r) if ident_eq_raw(&r.ident, "KeyedTtlStore") => {
            findings.push(SecurityAuditFinding {
                audit: "level_hygiene",
                kind: "plain_keyed_ttl_store",
                line: line_of(r.ident.span()),
                item_name: ident_to_owned_stripped(&r.rename),
                detail: String::new(),
            });
        }
        _ => {}
    }
}

fn path_is_webauthn_creds_args(args: &PathArguments) -> bool {
    let PathArguments::AngleBracketed(ab) = args else {
        return false;
    };
    let tys: Vec<String> = ab
        .args
        .iter()
        .filter_map(|a| {
            if let GenericArgument::Type(Type::Path(tp)) = a {
                tp.path
                    .segments
                    .last()
                    .map(|s| ident_to_owned_stripped(&s.ident))
            } else {
                None
            }
        })
        .collect();
    tys.len() == 2 && tys[0] == "WebAuthnCredentialDomain" && tys[1] == "StoredPasskey"
}

fn is_webauthn_creds_ctor_expr(mut expr: &Expr) -> bool {
    loop {
        match expr {
            Expr::Try(t) => expr = &t.expr,
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::MethodCall(mc) => expr = &mc.receiver,
            _ => break,
        }
    }
    let Expr::Call(call) = expr else {
        return false;
    };
    let Expr::Path(ep) = call.func.as_ref() else {
        return false;
    };
    let segs: Vec<_> = ep.path.segments.iter().collect();
    if segs.len() < 2 {
        return false;
    }
    let last = ident_to_owned_stripped(&segs[segs.len() - 1].ident);
    let prev = &segs[segs.len() - 2];
    if last != "try_new" || !ident_eq_raw(&prev.ident, "KeyedTtlStore") {
        return false;
    }
    matches!(prev.arguments, PathArguments::None) || path_is_webauthn_creds_args(&prev.arguments)
}

fn check_doc_attr_jwt_strict(attr: &syn::Attribute, findings: &mut Vec<SecurityAuditFinding>) {
    if !attr.path().is_ident("doc") {
        return;
    }
    if let syn::Meta::NameValue(nv) = &attr.meta
        && let Expr::Lit(ExprLit {
            lit: Lit::Str(ls), ..
        }) = &nv.value
    {
        let val = ls.value();
        if let Some(pos) = val.find("JwtValidationPolicy::strict") {
            let after = val[pos + "JwtValidationPolicy::strict".len()..].trim_start();
            if after.starts_with('(') {
                let base_line = line_of(attr.pound_token.span);
                let extra = val[..pos].matches('\n').count();
                findings.push(SecurityAuditFinding {
                    audit: "level_hygiene",
                    kind: "removed_jwt_policy_strict_doc",
                    line: base_line + extra,
                    item_name: "JwtValidationPolicy::strict".to_owned(),
                    detail: String::new(),
                });
            }
        }
    }
}

fn inspect_struct_hygiene(
    st: &syn::ItemStruct,
    usize_consts: &HashMap<String, usize>,
    exempt_keyed_ttl_locs: &mut HashSet<(usize, usize)>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let st_name = ident_to_owned_stripped(&st.ident);
    let is_l11_handle = st_name == "VaultKeyRef" || st_name == "HsmKeyHandle";
    let is_l11_vault = st_name == "RateLimitedVault" || st_name == "HsmQuotaVault";
    if is_l11_vault
        && matches!(st.vis, Visibility::Public(_))
        && !has_derive(&st.attrs, "ZeroizeOnDrop")
    {
        push_finding(
            findings,
            "level11_missing_zeroize_on_drop",
            line_of(st.ident.span()),
            st_name.clone(),
            String::new(),
        );
    }
    let mut hsm_has_skb32 = false;
    for f in &st.fields {
        check_type_u8_8(&f.ty, usize_consts, findings);
        let fname = f
            .ident
            .as_ref()
            .map(ident_to_owned_stripped)
            .unwrap_or_default();
        if is_l11_handle && !matches!(f.vis, Visibility::Inherited) {
            push_finding(
                findings,
                "level11_handle_pub_field",
                line_of(f.span()),
                st_name.clone(),
                fname.clone(),
            );
        }
        if st_name == "HsmQuotaVault" {
            let ty_compact: String =
                f.ty.to_token_stream()
                    .to_string()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
            if fname == "secret" && ty_compact == "[u8;32]" {
                push_finding(
                    findings,
                    "level11_raw_secret_32",
                    line_of(f.span()),
                    st_name.clone(),
                    fname.clone(),
                );
            }
            if ty_compact.contains("SecretKeyBytes<32>") {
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
        }
    }
    if st_name == "HsmQuotaVault" && matches!(st.vis, Visibility::Public(_)) && !hsm_has_skb32 {
        push_finding(
            findings,
            "level11_missing_secret_key_bytes_32",
            line_of(st.ident.span()),
            st_name,
            String::new(),
        );
    }
}

fn inspect_impl_hygiene(
    imp: &syn::ItemImpl,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let self_ty = match imp.self_ty.as_ref() {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map(|s| ident_to_owned_stripped(&s.ident))
            .unwrap_or_default(),
        _ => String::new(),
    };
    if let Some((_, tr, _)) = &imp.trait_
        && tr
            .segments
            .last()
            .is_some_and(|s| ident_eq_raw(&s.ident, "Drop"))
    {
        if self_ty == "HsmQuotaVault" {
            push_finding(
                findings,
                "level11_manual_drop_hsm_vault",
                line_of(imp.impl_token.span),
                self_ty,
                String::new(),
            );
        } else if self_ty == "EnqueueSlotGuard" {
            for item in &imp.items {
                if let ImplItem::Fn(f) = item {
                    let _ =
                        walk_block_prod_prunable(&f.block, skip_cfg_test, |bev, _| {
                            if let AstEvent::Expr(Expr::MethodCall(mc)) = bev
                                && ident_eq_raw(&mc.method, "notify_space_available")
                            {
                                push_finding(
                                    findings,
                                    "level12_drop_notify_space",
                                    line_of(mc.method.span()),
                                    "notify_space_available".to_owned(),
                                    String::new(),
                                );
                            } else if let AstEvent::Expr(Expr::Call(c)) = bev
                                && let Expr::Path(ep) = c.func.as_ref()
                                && ep.path.segments.last().is_some_and(|s| {
                                    ident_eq_raw(&s.ident, "notify_space_available")
                                })
                            {
                                push_finding(
                                    findings,
                                    "level12_drop_notify_space",
                                    line_of(ep.span()),
                                    "notify_space_available".to_owned(),
                                    String::new(),
                                );
                            }
                            WalkAction::Continue
                        });
                }
            }
        }
    } else if imp.trait_.is_none() {
        if self_ty == "VaultKeyRef" || self_ty == "HsmKeyHandle" {
            for item in &imp.items {
                if let ImplItem::Fn(f) = item
                    && ident_eq_raw(&f.sig.ident, "new")
                    && !matches!(f.vis, Visibility::Inherited)
                {
                    push_finding(
                        findings,
                        "level11_handle_pub_new",
                        line_of(f.sig.ident.span()),
                        self_ty.clone(),
                        "new".to_owned(),
                    );
                }
            }
        }
        if self_ty == "HmacVault" || self_ty == "HsmQuotaVault" {
            let has_prov = imp.items.iter().any(|item| {
                matches!(item, ImplItem::Fn(f) if ident_eq_raw(&f.sig.ident, "provision") && matches!(f.vis, Visibility::Public(_)))
            });
            push_finding(
                findings,
                if has_prov {
                    "level11_vault_has_provision"
                } else {
                    "level11_vault_impl_no_provision"
                },
                line_of(imp.impl_token.span),
                self_ty,
                String::new(),
            );
        }
    }
}

fn inspect_fn_hygiene(
    sig: &syn::Signature,
    block: &syn::Block,
    usize_consts: &HashMap<String, usize>,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    check_sig_u8_8(sig, usize_consts, findings);
    if ident_eq_raw(&sig.ident, "zeroize") {
        push_finding(
            findings,
            "adhoc_zeroize_fn",
            line_of(sig.ident.span()),
            "zeroize".to_owned(),
            String::new(),
        );
    }
    if sig.asyncness.is_some() && ident_eq_raw(&sig.ident, "enqueue_wait_with_timeout") {
        check_enqueue_wait_deadline(block, line_of(sig.ident.span()), skip_cfg_test, findings);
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
    let mut keyed_ttl_locs: Vec<(usize, usize)> = Vec::new();

    for attr in &file.attrs {
        check_doc_attr_jwt_strict(attr, &mut findings);
        if is_allow_unsafe_code_attr(attr) {
            push_finding(
                &mut findings,
                "level12_slot_pool_regression",
                line_of(attr.pound_token.span),
                "allow(unsafe_code)".to_owned(),
                "module_allow_unsafe".to_owned(),
            );
        }
    }

    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Attribute(attr) => check_doc_attr_jwt_strict(attr, &mut findings),
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemUse(u) => use_tree_renames_keyed_ttl(&u.tree, &mut findings),
            AstEvent::ItemStruct(st) => {
                inspect_struct_hygiene(st, &usize_consts, &mut exempt_keyed_ttl_locs, &mut findings)
            }
            AstEvent::ItemImpl(imp) => inspect_impl_hygiene(imp, skip_cfg_test, &mut findings),
            AstEvent::ItemFn(f) => inspect_fn_hygiene(
                &f.sig,
                &f.block,
                &usize_consts,
                skip_cfg_test,
                &mut findings,
            ),
            AstEvent::ImplItemFn(f) => {
                if skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs) {
                    return WalkAction::SkipChildren;
                }
                inspect_fn_hygiene(
                    &f.sig,
                    &f.block,
                    &usize_consts,
                    skip_cfg_test,
                    &mut findings,
                );
            }
            AstEvent::ItemType(t) => check_type_u8_8(&t.ty, &usize_consts, &mut findings),
            AstEvent::ItemConst(c) => check_type_u8_8(&c.ty, &usize_consts, &mut findings),
            AstEvent::ItemStatic(s) => check_type_u8_8(&s.ty, &usize_consts, &mut findings),
            AstEvent::Stmt(Stmt::Local(loc)) => {
                if let Pat::Type(pt) = &loc.pat {
                    check_type_u8_8(&pt.ty, &usize_consts, &mut findings);
                }
            }
            AstEvent::Expr(Expr::Struct(es)) => {
                for fv in &es.fields {
                    if let syn::Member::Named(id) = &fv.member
                        && ident_eq_raw(id, "credentials")
                        && is_webauthn_creds_ctor_expr(&fv.expr)
                    {
                        let sp = fv.expr.span().start();
                        exempt_keyed_ttl_locs.insert((sp.line, sp.column));
                    }
                }
            }
            AstEvent::Path(p) => {
                check_path_hygiene(p, &col_aliases, &mut findings, &mut keyed_ttl_locs)
            }
            AstEvent::Ident(id) => {
                let name = ident_to_owned_stripped(id);
                if name == "worker_scratch" || name == "copy_slot_into" {
                    push_finding(
                        &mut findings,
                        "level12_slot_pool_regression",
                        line_of(id.span()),
                        name.clone(),
                        name,
                    );
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });

    let mut k_idx = 0usize;
    for f in &mut findings {
        if f.kind == "plain_keyed_ttl_store"
            && f.detail.is_empty()
            && let Some(loc) = keyed_ttl_locs.get(k_idx)
        {
            if exempt_keyed_ttl_locs.contains(loc) {
                f.detail = "webauthn_creds_exempt".to_owned();
            }
            k_idx += 1;
        }
    }
    findings
}

fn check_path_hygiene(
    p: &Path,
    col_aliases: &HashSet<String>,
    findings: &mut Vec<SecurityAuditFinding>,
    keyed_ttl_locs: &mut Vec<(usize, usize)>,
) {
    let segs: Vec<_> = p.segments.iter().collect();
    for (i, seg) in segs.iter().enumerate() {
        let name = ident_to_owned_stripped(&seg.ident);
        if name == "KeyedTtlStore" {
            let has_generics = matches!(seg.arguments, PathArguments::AngleBracketed(_));
            let next_is_ctor = segs.get(i + 1).is_some_and(|n| {
                KEYED_TTL_CTORS.contains(&ident_to_owned_stripped(&n.ident).as_str())
            });
            if has_generics || next_is_ctor {
                let sp = seg.ident.span().start();
                keyed_ttl_locs.push((sp.line, sp.column));
                push_finding(
                    findings,
                    "plain_keyed_ttl_store",
                    line_of(seg.ident.span()),
                    name.clone(),
                    String::new(),
                );
            }
        }
        let is_std_col = UNBOUNDED_STD_COLLECTIONS.contains(&name.as_str());
        let is_alias = col_aliases.contains(&name);
        if is_std_col
            && (matches!(seg.arguments, PathArguments::AngleBracketed(_)) || i + 1 < segs.len())
        {
            push_finding(
                findings,
                "unbounded_auth_collection",
                line_of(seg.ident.span()),
                name,
                "std".to_owned(),
            );
        } else if is_alias {
            push_finding(
                findings,
                "unbounded_auth_collection",
                line_of(seg.ident.span()),
                name,
                "alias".to_owned(),
            );
        }
    }
}
