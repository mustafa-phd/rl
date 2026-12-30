//! مدقّق ثوابت حالات أنواع النقل (`TcpState`، `TcpHandshake`، وهجرة مسار `QuicConnection`)
//! عبر `syn` 2 AST ورسم بياني للاستدعاءات داخل الملف.

mod body;

use std::collections::{HashMap, HashSet};

use syn::{
    FnArg, GenericArgument, ImplItem, Item, ItemEnum, ItemFn, ItemImpl, ItemStruct, PathArguments,
    Type, Visibility,
};

use ex_ast_core::ast::{
    ItemWalkOptions, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::shared::{
    extract_type_ident, ident_eq_raw, ident_in_raw, ident_to_owned, last_type_ident,
    with_stripped_ident,
};

use super::checks::type_mentions_ident;
use crate::security_audit::SecurityAuditFinding;
use body::{QuicAliasKind, analyze_quic_body};

const TCP_RUNTIME_STATE_VARIANTS: &[&str] =
    &["Listen", "SynReceived", "Established", "TimeWait", "Closed"];

const QUIC_PEER_ADDR_ALLOWED: &[&str] = &["new", "with_limits", "validate_retry_token"];

struct QuicMethodInfo {
    name: String,
    line: usize,
    is_private: bool,
    is_inherent: bool,
    has_owned_path_challenged: bool,
    direct_mutates_peer_addr: bool,
    callees: HashSet<String>,
}

/// يدقّق حواجز حالات أنواع النقل (`TcpState`/`TcpHandshake`/`QuicConnection`) في شجرة [`ParsedSource`].
#[must_use]
pub fn audit_transport_typestate(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let mut findings = Vec::new();
    let mut quic_methods_by_scope: HashMap<usize, Vec<QuicMethodInfo>> = HashMap::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);

    walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Enum(en) => check_runtime_tcp_enum(en, &mut findings),
        Item::Struct(st) => check_runtime_tcp_handshake(st, &mut findings),
        Item::Impl(imp) => collect_quic_impl_methods(imp, ctx.scope_id, &mut quic_methods_by_scope),
        Item::Fn(func) => collect_quic_free_fn(func, ctx.scope_id, &mut quic_methods_by_scope),
        _ => {}
    });

    let mut scope_ids: Vec<usize> = quic_methods_by_scope.keys().copied().collect();
    scope_ids.sort_unstable();
    for scope_id in scope_ids {
        if let Some(methods) = quic_methods_by_scope.remove(&scope_id) {
            evaluate_quic_scope_methods(methods, &mut findings);
        }
    }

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

fn collect_quic_param_pats(sig: &syn::Signature) -> Vec<(&syn::Pat, QuicAliasKind)> {
    sig.inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt)
                if extract_type_ident(&pt.ty).is_some_and(|id| id == "QuicConnection")
                    || extract_type_ident(&pt.ty).is_some_and(|id| id == "Self") =>
            {
                Some((pt.pat.as_ref(), QuicAliasKind::Conn))
            }
            _ => None,
        })
        .collect()
}

fn collect_quic_impl_methods(
    imp: &ItemImpl,
    scope_id: usize,
    by_scope: &mut HashMap<usize, Vec<QuicMethodInfo>>,
) {
    if last_type_ident(&imp.self_ty).is_none_or(|id| id != "QuicConnection") {
        return;
    }
    let is_trait_impl = imp.trait_.is_some();
    let bucket = by_scope.entry(scope_id).or_default();
    for item in &imp.items {
        let ImplItem::Fn(m) = item else {
            continue;
        };
        if attrs_is_test_only(&m.attrs) || attrs_is_false_in_prod(&m.attrs) {
            continue;
        }
        let name = ident_to_owned(&m.sig.ident);
        let line = m.sig.ident.span().start().line.max(1);
        let is_private = !is_trait_impl && matches!(m.vis, Visibility::Inherited);
        let has_owned_path_challenged = sig_has_owned_path_challenged_param(&m.sig);
        let quic_pats = collect_quic_param_pats(&m.sig);
        let initial_conns: &[&str] = if m.sig.receiver().is_some() {
            &["self"]
        } else {
            &[]
        };
        let (direct_mutates_peer_addr, callees) =
            analyze_quic_body(&m.block, initial_conns, &quic_pats);
        bucket.push(QuicMethodInfo {
            name,
            line,
            is_private,
            is_inherent: !is_trait_impl,
            has_owned_path_challenged,
            direct_mutates_peer_addr,
            callees,
        });
    }
}

fn collect_quic_free_fn(
    func: &ItemFn,
    scope_id: usize,
    by_scope: &mut HashMap<usize, Vec<QuicMethodInfo>>,
) {
    if attrs_is_test_only(&func.attrs) || attrs_is_false_in_prod(&func.attrs) {
        return;
    }
    let quic_pats: Vec<(&syn::Pat, QuicAliasKind)> = func
        .sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt)
                if extract_type_ident(&pt.ty).is_some_and(|id| id == "QuicConnection") =>
            {
                Some((pt.pat.as_ref(), QuicAliasKind::Conn))
            }
            _ => None,
        })
        .collect();
    if quic_pats.is_empty() {
        return;
    }
    let name = ident_to_owned(&func.sig.ident);
    let line = func.sig.ident.span().start().line.max(1);
    let is_private = matches!(func.vis, Visibility::Inherited);
    let has_owned_path_challenged = sig_has_owned_path_challenged_param(&func.sig);
    let (direct_mutates_peer_addr, callees) = analyze_quic_body(&func.block, &[], &quic_pats);
    by_scope.entry(scope_id).or_default().push(QuicMethodInfo {
        name,
        line,
        is_private,
        is_inherent: false,
        has_owned_path_challenged,
        direct_mutates_peer_addr,
        callees,
    });
}

fn evaluate_quic_scope_methods(
    methods: Vec<QuicMethodInfo>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut is_private_mutator: Vec<bool> = methods
        .iter()
        .map(|m| m.is_private && m.direct_mutates_peer_addr)
        .collect();

    // Fixed-point propagation across private QuicConnection helper methods and free functions.
    loop {
        let mut changed = false;
        for (idx, m) in methods.iter().enumerate() {
            if !m.is_private || is_private_mutator[idx] {
                continue;
            }
            if methods
                .iter()
                .enumerate()
                .any(|(j, other)| is_private_mutator[j] && m.callees.contains(other.name.as_str()))
            {
                is_private_mutator[idx] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mutates_via_private: Vec<bool> = methods
        .iter()
        .map(|m| {
            !m.is_private
                && (m.direct_mutates_peer_addr
                    || methods.iter().enumerate().any(|(j, other)| {
                        is_private_mutator[j] && m.callees.contains(other.name.as_str())
                    }))
        })
        .collect();

    for (m, mutates_peer_addr) in methods.into_iter().zip(mutates_via_private) {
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
        if m.is_inherent && QUIC_PEER_ADDR_ALLOWED.contains(&m.name.as_str()) {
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
