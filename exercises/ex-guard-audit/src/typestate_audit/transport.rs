//! مدقّق ثوابت حالات أنواع النقل (`TcpState`، `TcpHandshake`، وهجرة مسار `QuicConnection`)
//! عبر `syn` 2 AST ورسم بياني للاستدعاءات داخل الملف.

mod body;

use std::collections::HashSet;

use syn::{
    FnArg, GenericArgument, ImplItem, Item, ItemEnum, ItemFn, ItemImpl, ItemStruct, ItemTrait,
    PathArguments, TraitItem, Type, Visibility,
};

use ex_ast_core::ast::{
    ItemWalkContext, ItemWalkOptions, attrs_is_false_in_prod, attrs_is_test_only,
    walk_expanded_items,
};
use ex_ast_core::shared::{
    LocalTypeResolver, ident_eq_raw, ident_in_raw, ident_in_stripped_string_set, ident_to_owned,
    ident_to_owned_stripped, with_stripped_ident,
};

use super::checks::type_mentions_ident;
use crate::security_audit::SecurityAuditFinding;
use body::{QuicAliasKind, analyze_quic_body};

const TCP_RUNTIME_STATE_VARIANTS: &[&str] =
    &["Listen", "SynReceived", "Established", "TimeWait", "Closed"];

const QUIC_PEER_ADDR_CTORS: &[&str] = &["new", "with_limits"];

struct QuicMethodInfo {
    name: String,
    line: usize,
    is_private: bool,
    is_inherent: bool,
    takes_mut_self: bool,
    has_owned_path_challenged: bool,
    direct_mutates_peer_addr: bool,
    callees: HashSet<String>,
}

fn is_quic_connection_type(
    ty: &Type,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
) -> bool {
    resolver.type_resolves_to_ident_with_aliases(
        ty,
        "QuicConnection",
        walk_ctx.mod_path,
        walk_ctx.aliases,
    )
}

fn attrs_skipped_for_cfg(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    if skip_cfg_test {
        attrs_is_test_only(attrs) || attrs_is_false_in_prod(attrs)
    } else {
        attrs_is_false_in_prod(attrs) && !attrs_is_test_only(attrs)
    }
}

fn sig_takes_mut_quic_receiver(
    sig: &syn::Signature,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
) -> bool {
    if let Some(recv) = sig.receiver()
        && recv.reference.is_some()
        && recv.mutability.is_some()
    {
        return true;
    }
    sig.inputs.iter().any(|arg| {
        let FnArg::Typed(pt) = arg else {
            return false;
        };
        let Type::Reference(tr) = ex_ast_core::shared::unwrap_type_parens_groups(&pt.ty) else {
            return false;
        };
        tr.mutability.is_some()
            && (is_quic_connection_type(&tr.elem, resolver, walk_ctx)
                || resolver.type_resolves_to_ident_with_aliases(
                    &tr.elem,
                    "Self",
                    walk_ctx.mod_path,
                    walk_ctx.aliases,
                ))
    })
}

/// يدقّق حواجز حالات أنواع النقل (`TcpState`/`TcpHandshake`/`QuicConnection`) في شجرة [`ParsedSource`].
#[must_use]
pub fn audit_transport_typestate(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = parsed.local_type_resolver();
    let mut findings = Vec::new();
    let mut quic_methods: Vec<QuicMethodInfo> = Vec::new();
    let mut quic_traits: HashSet<String> = HashSet::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);

    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| {
        if let Item::Impl(imp) = item
            && let Some((_, trait_path, _)) = &imp.trait_
            && is_quic_connection_type(&imp.self_ty, resolver, walk_ctx)
            && let Some(last) = trait_path.segments.last()
        {
            let tname = ident_to_owned_stripped(&last.ident);
            if let Some(targets) = walk_ctx.aliases.get(&tname) {
                quic_traits.extend(targets.iter().cloned());
            }
            quic_traits.insert(tname);
        }
    });

    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
        Item::Enum(en) => check_runtime_tcp_enum(en, &mut findings),
        Item::Struct(st) => check_runtime_tcp_handshake(st, &mut findings),
        Item::Impl(imp) => {
            collect_quic_impl_methods(imp, skip_cfg_test, resolver, walk_ctx, &mut quic_methods);
        }
        Item::Trait(tr) => {
            collect_quic_trait_methods(
                tr,
                skip_cfg_test,
                resolver,
                walk_ctx,
                &quic_traits,
                &mut quic_methods,
            );
        }
        Item::Fn(func) => {
            collect_quic_free_fn(func, skip_cfg_test, resolver, walk_ctx, &mut quic_methods);
        }
        _ => {}
    });

    evaluate_quic_methods(quic_methods, &mut findings);
    findings
}

fn check_runtime_tcp_enum(en: &ItemEnum, findings: &mut Vec<SecurityAuditFinding>) {
    let runtime_variant_hits = en
        .variants
        .iter()
        .filter(|v| ident_in_raw(&v.ident, TCP_RUNTIME_STATE_VARIANTS))
        .count();
    with_stripped_ident(&en.ident, |name| {
        if name == "TcpState" || (name.contains("Tcp") && runtime_variant_hits >= 3) {
            findings.push(SecurityAuditFinding {
                audit: "transport_typestate",
                kind: "transport_runtime_tcp_state_enum",
                line: en.ident.span().start().line.max(1),
                item_name: name.to_owned(),
                detail: format!(
                    "typestate lint: runtime TCP state enum `enum {name}` is forbidden; use sealed `TcpConnection<S: TcpState>`"
                ),
            });
        }
    });
}

fn check_runtime_tcp_handshake(st: &ItemStruct, findings: &mut Vec<SecurityAuditFinding>) {
    if !ident_eq_raw(&st.ident, "TcpHandshake") {
        return;
    }
    let has_runtime_field = st.fields.iter().any(|f| {
        f.ident
            .as_ref()
            .is_some_and(|id| ident_in_raw(id, &["state", "next_expected_client_seq"]))
            || type_mentions_ident(&f.ty, "TcpState")
    });
    if has_runtime_field {
        findings.push(SecurityAuditFinding {
            audit: "transport_typestate",
            kind: "transport_runtime_tcp_handshake_struct",
            line: st.ident.span().start().line.max(1),
            item_name: "TcpHandshake".to_owned(),
            detail: "typestate lint: runtime `struct TcpHandshake` is forbidden; use sealed `TcpConnection<S: TcpState>`".to_owned(),
        });
    }
}

fn collect_quic_param_pats<'a>(
    sig: &'a syn::Signature,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
    include_self: bool,
) -> Vec<(&'a syn::Pat, QuicAliasKind)> {
    sig.inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt)
                if is_quic_connection_type(&pt.ty, resolver, walk_ctx)
                    || (include_self
                        && resolver.type_resolves_to_ident_with_aliases(
                            &pt.ty,
                            "Self",
                            walk_ctx.mod_path,
                            walk_ctx.aliases,
                        )) =>
            {
                Some((pt.pat.as_ref(), QuicAliasKind::Conn))
            }
            _ => None,
        })
        .collect()
}

fn collect_quic_impl_methods(
    imp: &ItemImpl,
    skip_cfg_test: bool,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
    out: &mut Vec<QuicMethodInfo>,
) {
    if !is_quic_connection_type(&imp.self_ty, resolver, walk_ctx) {
        return;
    }
    let is_trait_impl = imp.trait_.is_some();
    for item in &imp.items {
        let ImplItem::Fn(m) = item else {
            continue;
        };
        if attrs_skipped_for_cfg(&m.attrs, skip_cfg_test) {
            continue;
        }
        let name = ident_to_owned(&m.sig.ident);
        let line = m.sig.ident.span().start().line.max(1);
        let is_private = !is_trait_impl && matches!(m.vis, Visibility::Inherited);
        let takes_mut_self = sig_takes_mut_quic_receiver(&m.sig, resolver, walk_ctx);
        let has_owned_path_challenged = sig_has_owned_path_challenged_param(&m.sig);
        let quic_pats = collect_quic_param_pats(&m.sig, resolver, walk_ctx, true);
        let initial_conns: &[&str] = if m.sig.receiver().is_some() {
            &["self"]
        } else {
            &[]
        };
        let (direct_mutates_peer_addr, callees) =
            analyze_quic_body(&m.block, initial_conns, &quic_pats);
        out.push(QuicMethodInfo {
            name,
            line,
            is_private,
            is_inherent: !is_trait_impl,
            takes_mut_self,
            has_owned_path_challenged,
            direct_mutates_peer_addr,
            callees,
        });
    }
}

fn collect_quic_trait_methods(
    tr: &ItemTrait,
    skip_cfg_test: bool,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
    quic_traits: &HashSet<String>,
    out: &mut Vec<QuicMethodInfo>,
) {
    let impl_for_quic = ident_in_stripped_string_set(&tr.ident, quic_traits);
    for item in &tr.items {
        let TraitItem::Fn(m) = item else {
            continue;
        };
        if attrs_skipped_for_cfg(&m.attrs, skip_cfg_test) {
            continue;
        }
        let Some(block) = &m.default else {
            continue;
        };
        let quic_pats = collect_quic_param_pats(&m.sig, resolver, walk_ctx, impl_for_quic);
        if !impl_for_quic && quic_pats.is_empty() {
            continue;
        }
        let initial_conns: &[&str] = if impl_for_quic && m.sig.receiver().is_some() {
            &["self"]
        } else {
            &[]
        };
        let name = ident_to_owned(&m.sig.ident);
        let line = m.sig.ident.span().start().line.max(1);
        let takes_mut_self = sig_takes_mut_quic_receiver(&m.sig, resolver, walk_ctx);
        let has_owned_path_challenged = sig_has_owned_path_challenged_param(&m.sig);
        let (direct_mutates_peer_addr, callees) =
            analyze_quic_body(block, initial_conns, &quic_pats);
        out.push(QuicMethodInfo {
            name,
            line,
            is_private: false,
            is_inherent: false,
            takes_mut_self,
            has_owned_path_challenged,
            direct_mutates_peer_addr,
            callees,
        });
    }
}

fn collect_quic_free_fn(
    func: &ItemFn,
    skip_cfg_test: bool,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
    out: &mut Vec<QuicMethodInfo>,
) {
    if attrs_skipped_for_cfg(&func.attrs, skip_cfg_test) {
        return;
    }
    let quic_pats = collect_quic_param_pats(&func.sig, resolver, walk_ctx, false);
    if quic_pats.is_empty() {
        return;
    }
    let name = ident_to_owned(&func.sig.ident);
    let line = func.sig.ident.span().start().line.max(1);
    let is_private = matches!(func.vis, Visibility::Inherited);
    let takes_mut_self = sig_takes_mut_quic_receiver(&func.sig, resolver, walk_ctx);
    let has_owned_path_challenged = sig_has_owned_path_challenged_param(&func.sig);
    let (direct_mutates_peer_addr, callees) = analyze_quic_body(&func.block, &[], &quic_pats);
    out.push(QuicMethodInfo {
        name,
        line,
        is_private,
        is_inherent: false,
        takes_mut_self,
        has_owned_path_challenged,
        direct_mutates_peer_addr,
        callees,
    });
}

fn evaluate_quic_methods(methods: Vec<QuicMethodInfo>, findings: &mut Vec<SecurityAuditFinding>) {
    // Fixed-point propagation across private and cross-module helper methods and free functions.
    let mut mutates_peer: Vec<bool> = methods
        .iter()
        .map(|m| m.direct_mutates_peer_addr && !m.has_owned_path_challenged)
        .collect();

    loop {
        let mut changed = false;
        for (idx, m) in methods.iter().enumerate() {
            if mutates_peer[idx] || m.has_owned_path_challenged {
                continue;
            }
            if methods.iter().enumerate().any(|(j, other)| {
                j != idx && mutates_peer[j] && m.callees.contains(other.name.as_str())
            }) {
                mutates_peer[idx] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (m, mutates_peer_addr) in methods.into_iter().zip(mutates_peer) {
        if m.is_private {
            continue;
        }
        if m.name == "migrate_path" {
            findings.push(SecurityAuditFinding {
                audit: "transport_typestate",
                kind: "transport_quic_public_migrate_path",
                line: m.line,
                item_name: m.name,
                detail: "typestate lint: `QuicConnection::migrate_path` must be private; use `complete_path_migration`".to_owned(),
            });
            continue;
        }
        if m.name == "complete_path_migration" {
            if !m.has_owned_path_challenged {
                findings.push(SecurityAuditFinding {
                    audit: "transport_typestate",
                    kind: "transport_quic_invalid_migration_signature",
                    line: m.line,
                    item_name: m.name,
                    detail: "typestate lint: public `QuicConnection::complete_path_migration` must accept an owned `QuicPathMigration<PathChallenged>` parameter".to_owned(),
                });
            }
            continue;
        }
        if m.is_inherent
            && ((QUIC_PEER_ADDR_CTORS.contains(&m.name.as_str()) && !m.takes_mut_self)
                || m.name == "validate_retry_token")
        {
            continue;
        }
        if mutates_peer_addr && !m.has_owned_path_challenged {
            let detail = format!(
                "typestate lint: public `QuicConnection::{}` mutates `self.peer_addr` without `QuicPathMigration<PathChallenged>`",
                m.name
            );
            findings.push(SecurityAuditFinding {
                audit: "transport_typestate",
                kind: "transport_quic_peer_addr_mutation",
                line: m.line,
                item_name: m.name,
                detail,
            });
        }
    }
}

fn sig_has_owned_path_challenged_param(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| match arg {
        FnArg::Typed(pat_ty) => is_owned_quic_path_challenged(&pat_ty.ty),
        FnArg::Receiver(_) => false,
    })
}

fn unwrap_transparent_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

fn is_owned_quic_path_challenged(ty: &Type) -> bool {
    let Type::Path(tp) = unwrap_transparent_type(ty) else {
        return false;
    };
    if tp.qself.is_some() {
        return false;
    }
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if last.ident != "QuicPathMigration" {
        return false;
    }
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    if ab.args.len() != 1 {
        return false;
    }
    let Some(GenericArgument::Type(state_ty)) = ab.args.first() else {
        return false;
    };
    let Type::Path(state_tp) = unwrap_transparent_type(state_ty) else {
        return false;
    };
    if state_tp.qself.is_some() {
        return false;
    }
    let Some(state_last) = state_tp.path.segments.last() else {
        return false;
    };
    state_last.ident == "PathChallenged" && matches!(state_last.arguments, PathArguments::None)
}
