//! مدقّق ثوابت حالات أنواع النقل (`TcpState`، `TcpHandshake`، وهجرة مسار `QuicConnection`)
//! عبر `syn` 2 AST ورسم بياني للاستدعاءات داخل الملف.

use std::collections::{HashMap, HashSet};

use proc_macro2::TokenTree;
use syn::{
    BinOp, Expr, FnArg, GenericArgument, ImplItem, Item, ItemEnum, ItemImpl, ItemStruct, Member,
    PathArguments, PointerMutability, Type, UnOp, Visibility,
};

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::shared::{ident_to_owned, last_type_ident};

use super::checks::type_mentions_ident;
use crate::security_audit::SecurityAuditFinding;

const TCP_RUNTIME_STATE_VARIANTS: &[&str] =
    &["Listen", "SynReceived", "Established", "TimeWait", "Closed"];

const QUIC_PEER_ADDR_ALLOWED: &[&str] = &["new", "with_limits", "validate_retry_token"];

const SOCKET_ADDR_MUTATORS: &[&str] = &["set_ip", "set_port", "set_flowinfo", "set_scope_id"];

const MEM_OR_PTR_MUTATORS: &[&str] = &["replace", "swap", "write", "write_unaligned"];

struct QuicMethodInfo {
    name: String,
    line: usize,
    is_private: bool,
    has_owned_path_challenged: bool,
    direct_mutates_peer_addr: bool,
    callees: HashSet<String>,
}

/// يدقّق حواجز حالات أنواع النقل (`TcpState`/`TcpHandshake`/`QuicConnection`) في شجرة [`ParsedSource`].
#[must_use]
pub fn audit_transport_typestate(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_transport_typestate_with_cfg(parsed, true)
}

/// نسخة متوافقة مع `skip_cfg_test` من [`audit_transport_typestate`] تتخطى عناصر `#[cfg(test)]` دائمًا.
#[must_use]
pub fn audit_transport_typestate_with_cfg(
    parsed: &ParsedSource,
    _skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut quic_methods_by_scope: HashMap<usize, Vec<QuicMethodInfo>> = HashMap::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);

    walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Enum(en) => check_runtime_tcp_enum(en, &mut findings),
        Item::Struct(st) => check_runtime_tcp_handshake(st, &mut findings),
        Item::Impl(imp) => collect_quic_impl_methods(imp, ctx.scope_id, &mut quic_methods_by_scope),
        _ => {}
    });

    let mut scope_ids: Vec<usize> = quic_methods_by_scope.keys().copied().collect();
    scope_ids.sort_unstable();
    for scope_id in scope_ids {
        if let Some(methods) = quic_methods_by_scope.get(&scope_id) {
            evaluate_quic_scope_methods(methods, &mut findings);
        }
    }

    findings
}

fn check_runtime_tcp_enum(en: &ItemEnum, findings: &mut Vec<SecurityAuditFinding>) {
    let name = ident_to_owned(&en.ident);
    let runtime_variant_hits = en
        .variants
        .iter()
        .filter(|v| {
            let vname = ident_to_owned(&v.ident);
            TCP_RUNTIME_STATE_VARIANTS.contains(&vname.as_str())
        })
        .count();
    if name == "TcpState" || (name.contains("Tcp") && runtime_variant_hits >= 3) {
        findings.push(SecurityAuditFinding {
            audit: "transport_typestate",
            kind: "transport_runtime_tcp_state_enum",
            line: en.ident.span().start().line.max(1),
            item_name: name.clone(),
            detail: format!(
                "typestate lint: runtime TCP state enum `enum {name}` is forbidden; use sealed `TcpConnection<S: TcpState>`"
            ),
        });
    }
}

fn check_runtime_tcp_handshake(st: &ItemStruct, findings: &mut Vec<SecurityAuditFinding>) {
    let name = ident_to_owned(&st.ident);
    if name != "TcpHandshake" {
        return;
    }
    let has_runtime_field = st.fields.iter().any(|f| {
        f.ident.as_ref().is_some_and(|id| {
            let fname = ident_to_owned(id);
            fname == "state" || fname == "next_expected_client_seq"
        }) || type_mentions_ident(&f.ty, "TcpState")
    });
    if has_runtime_field {
        findings.push(SecurityAuditFinding {
            audit: "transport_typestate",
            kind: "transport_runtime_tcp_handshake_struct",
            line: st.ident.span().start().line.max(1),
            item_name: name,
            detail: "typestate lint: runtime `struct TcpHandshake` is forbidden; use sealed `TcpConnection<S: TcpState>`".to_owned(),
        });
    }
}

fn collect_quic_impl_methods(
    imp: &ItemImpl,
    scope_id: usize,
    by_scope: &mut HashMap<usize, Vec<QuicMethodInfo>>,
) {
    if imp.trait_.is_some() {
        return;
    }
    if last_type_ident(&imp.self_ty).is_none_or(|id| id != "QuicConnection") {
        return;
    }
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
        let is_private = matches!(m.vis, Visibility::Inherited);
        let has_owned_path_challenged = sig_has_owned_path_challenged_param(&m.sig);
        let (direct_mutates_peer_addr, callees) = analyze_quic_method_body(&m.block);
        bucket.push(QuicMethodInfo {
            name,
            line,
            is_private,
            has_owned_path_challenged,
            direct_mutates_peer_addr,
            callees,
        });
    }
}

fn evaluate_quic_scope_methods(
    methods: &[QuicMethodInfo],
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut private_mutators: HashSet<&str> = methods
        .iter()
        .filter(|m| m.is_private && m.direct_mutates_peer_addr)
        .map(|m| m.name.as_str())
        .collect();

    // Fixed-point propagation across private QuicConnection helper methods.
    loop {
        let mut changed = false;
        for m in methods {
            if !m.is_private || private_mutators.contains(m.name.as_str()) {
                continue;
            }
            if m.callees
                .iter()
                .any(|c| private_mutators.contains(c.as_str()))
            {
                private_mutators.insert(m.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for m in methods {
        if m.is_private {
            continue;
        }
        if m.name == "migrate_path" {
            findings.push(SecurityAuditFinding {
                audit: "transport_typestate",
                kind: "transport_quic_public_migrate_path",
                line: m.line,
                item_name: m.name.clone(),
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
                    item_name: m.name.clone(),
                    detail: "typestate lint: public `QuicConnection::complete_path_migration` must accept an owned `QuicPathMigration<PathChallenged>` parameter".to_owned(),
                });
            }
            continue;
        }
        if QUIC_PEER_ADDR_ALLOWED.contains(&m.name.as_str()) {
            continue;
        }
        let mutates_peer_addr = m.direct_mutates_peer_addr
            || m.callees
                .iter()
                .any(|c| private_mutators.contains(c.as_str()));
        if mutates_peer_addr && !m.has_owned_path_challenged {
            findings.push(SecurityAuditFinding {
                audit: "transport_typestate",
                kind: "transport_quic_peer_addr_mutation",
                line: m.line,
                item_name: m.name.clone(),
                detail: format!(
                    "typestate lint: public `QuicConnection::{}` mutates `self.peer_addr` without `QuicPathMigration<PathChallenged>`",
                    m.name
                ),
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

fn analyze_quic_method_body(block: &syn::Block) -> (bool, HashSet<String>) {
    let mut direct_mutates = false;
    let mut callees = HashSet::new();

    let _ = walk_block_prod_prunable(block, true, |ev, _ctx| {
        match ev {
            AstEvent::ExprAssign(ea) => {
                if is_self_peer_addr(&ea.left) {
                    direct_mutates = true;
                }
            }
            AstEvent::ExprBinary(eb) => {
                if is_compound_assign_op(&eb.op) && is_self_peer_addr(&eb.left) {
                    direct_mutates = true;
                }
            }
            AstEvent::ExprReference(er) => {
                if er.mutability.is_some() && is_self_peer_addr(&er.expr) {
                    direct_mutates = true;
                }
            }
            AstEvent::ExprRawAddr(er) => {
                if matches!(er.mutability, PointerMutability::Mut(_)) && is_self_peer_addr(&er.expr)
                {
                    direct_mutates = true;
                }
            }
            AstEvent::ExprMethodCall(mc) => {
                let mname = ident_to_owned(&mc.method);
                if is_self_peer_addr(&mc.receiver) && SOCKET_ADDR_MUTATORS.contains(&mname.as_str())
                {
                    direct_mutates = true;
                }
                if is_self_receiver(&mc.receiver) {
                    callees.insert(mname);
                }
            }
            AstEvent::ExprCall(ec) => {
                if let Some(callee) = quic_associated_callee(&ec.func) {
                    callees.insert(callee);
                }
                if call_is_mem_or_ptr_mutator(&ec.func)
                    && ec.args.iter().any(expr_references_self_peer_addr)
                {
                    direct_mutates = true;
                }
            }
            AstEvent::Macro(mac)
                if mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "addr_of_mut")
                    && tokens_mention_self_peer_addr(&mac.tokens) =>
            {
                direct_mutates = true;
            }
            _ => {}
        }
        WalkAction::Continue
    });

    (direct_mutates, callees)
}

fn unwrap_transparent_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn is_self_receiver(expr: &Expr) -> bool {
    let mut cur = unwrap_transparent_expr(expr);
    loop {
        match cur {
            Expr::Reference(r) => cur = unwrap_transparent_expr(&r.expr),
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => {
                cur = unwrap_transparent_expr(&u.expr);
            }
            Expr::Path(ep) => return ep.qself.is_none() && ep.path.is_ident("self"),
            _ => return false,
        }
    }
}

fn is_self_peer_addr(expr: &Expr) -> bool {
    let Expr::Field(ef) = unwrap_transparent_expr(expr) else {
        return false;
    };
    let Member::Named(ident) = &ef.member else {
        return false;
    };
    ident == "peer_addr" && is_self_receiver(&ef.base)
}

fn is_compound_assign_op(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}

fn quic_associated_callee(func: &Expr) -> Option<String> {
    let Expr::Path(ep) = unwrap_transparent_expr(func) else {
        return None;
    };
    if ep.qself.is_some() || ep.path.segments.len() < 2 {
        return None;
    }
    let len = ep.path.segments.len();
    let owner = &ep.path.segments[len - 2].ident;
    if owner == "Self" || owner == "QuicConnection" {
        Some(ident_to_owned(&ep.path.segments[len - 1].ident))
    } else {
        None
    }
}

fn call_is_mem_or_ptr_mutator(func: &Expr) -> bool {
    let Expr::Path(ep) = unwrap_transparent_expr(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let name = ident_to_owned(&last.ident);
    MEM_OR_PTR_MUTATORS.contains(&name.as_str())
}

fn expr_references_self_peer_addr(expr: &Expr) -> bool {
    if is_self_peer_addr(expr) {
        return true;
    }
    match unwrap_transparent_expr(expr) {
        Expr::Reference(r) => expr_references_self_peer_addr(&r.expr),
        Expr::RawAddr(r) => expr_references_self_peer_addr(&r.expr),
        Expr::Unary(u) => expr_references_self_peer_addr(&u.expr),
        Expr::Cast(c) => expr_references_self_peer_addr(&c.expr),
        Expr::Macro(m) => tokens_mention_self_peer_addr(&m.mac.tokens),
        _ => false,
    }
}

fn tokens_mention_self_peer_addr(tokens: &proc_macro2::TokenStream) -> bool {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    for win in flat.windows(3) {
        if let (TokenTree::Ident(a), TokenTree::Punct(dot), TokenTree::Ident(b)) =
            (&win[0], &win[1], &win[2])
            && a == "self"
            && dot.as_char() == '.'
            && b == "peer_addr"
        {
            return true;
        }
    }
    flat.iter().any(|tt| match tt {
        TokenTree::Group(g) => tokens_mention_self_peer_addr(&g.stream()),
        _ => false,
    })
}
