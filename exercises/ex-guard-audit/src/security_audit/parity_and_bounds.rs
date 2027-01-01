//! AST rules for bounded security maps, exercise security parity, and shared primitive deduplication.

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped, with_stripped_ident};
use quote::ToTokens;
use syn::{BinOp, Expr, GenericParam, Item, TypeParamBound, Visibility};

use super::SecurityAuditFinding;
use super::parity_l09::{
    check_fn_sig_parity, check_l09_impl_methods, check_l09_vm_indexing,
    check_token_primitives_passthrough,
};

const AUDIT: &str = "parity_and_bounds";

fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    out.push(SecurityAuditFinding {
        audit: AUDIT,
        kind,
        line: line.max(1),
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

fn path_last(path: &syn::Path) -> Option<&syn::Ident> {
    path.segments.last().map(|s| &s.ident)
}

fn is_single_ident(expr: &Expr, target: &str) -> bool {
    matches!(expr, Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 && ident_eq_raw(&ep.path.segments[0].ident, target))
}

fn is_self_field(expr: &Expr, field: &str) -> bool {
    matches!(
        expr,
        Expr::Field(ef)
            if is_single_ident(&ef.base, "self")
                && matches!(&ef.member, syn::Member::Named(id) if ident_eq_raw(id, field))
    )
}

fn is_self_field_len(expr: &Expr, field: &str) -> bool {
    matches!(
        expr,
        Expr::MethodCall(mc)
            if mc.args.is_empty()
                && ident_eq_raw(&mc.method, "len")
                && is_self_field(&mc.receiver, field)
    )
}

fn is_ident_len(expr: &Expr, ident: &str) -> bool {
    matches!(
        expr,
        Expr::MethodCall(mc)
            if mc.args.is_empty()
                && ident_eq_raw(&mc.method, "len")
                && is_single_ident(&mc.receiver, ident)
    )
}

fn check_self_map_ceiling_before_op(
    block: &syn::Block,
    map_field: &str,
    max_field: &str,
    op_method: &str,
    require_self_recv: bool,
) -> bool {
    let mut seq = 0usize;
    let mut ceiling_pos: Option<usize> = None;
    let mut op_pos: Option<usize> = None;
    walk_block_prod_prunable(block, false, |ev, _| {
        seq += 1;
        match ev {
            AstEvent::Expr(Expr::Binary(bin))
                if matches!(bin.op, BinOp::Ge(_))
                    && is_self_field_len(&bin.left, map_field)
                    && is_self_field(&bin.right, max_field) =>
            {
                ceiling_pos.get_or_insert(seq);
            }
            AstEvent::Expr(Expr::MethodCall(mc))
                if ident_eq_raw(&mc.method, op_method)
                    && (!require_self_recv || is_self_field(&mc.receiver, map_field)) =>
            {
                op_pos.get_or_insert(seq);
            }
            _ => {}
        }
        WalkAction::Continue
    });
    match (ceiling_pos, op_pos) {
        (Some(c), Some(o)) => c <= o,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn check_jwks_build_bounds(block: &syn::Block) -> bool {
    let mut seq = 0usize;
    let mut ceiling_pos: Option<usize> = None;
    let mut cap_pos: Option<usize> = None;
    walk_block_prod_prunable(block, false, |ev, _| {
        seq += 1;
        match ev {
            AstEvent::Expr(Expr::Binary(bin))
                if matches!(bin.op, BinOp::Gt(_))
                    && is_ident_len(&bin.left, "entries")
                    && (is_single_ident(&bin.right, "max_keys")
                        || is_single_ident(&bin.right, "MAX_JWKS_KEYS")) =>
            {
                ceiling_pos.get_or_insert(seq);
            }
            AstEvent::Expr(Expr::Call(call)) => {
                if let Expr::Path(ep) = call.func.as_ref()
                    && ep.path.segments.len() >= 2
                    && ident_eq_raw(
                        &ep.path.segments[ep.path.segments.len() - 1].ident,
                        "with_capacity",
                    )
                    && ident_eq_raw(
                        &ep.path.segments[ep.path.segments.len() - 2].ident,
                        "HashMap",
                    )
                    && call.args.len() == 1
                    && matches!(&call.args[0], Expr::MethodCall(mc) if ident_eq_raw(&mc.method, "len"))
                {
                    cap_pos.get_or_insert(seq);
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    match (ceiling_pos, cap_pos) {
        (Some(c), Some(a)) => c <= a,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn check_try_from_cidrs_bounds(block: &syn::Block) -> bool {
    let mut seq = 0usize;
    let mut ceiling_pos: Option<usize> = None;
    let mut alloc_pos: Option<usize> = None;
    walk_block_prod_prunable(block, false, |ev, _| {
        seq += 1;
        match ev {
            AstEvent::Expr(Expr::Binary(bin))
                if matches!(bin.op, BinOp::Gt(_))
                    && is_ident_len(&bin.left, "cidrs")
                    && (is_single_ident(&bin.right, "max_cidrs")
                        || is_single_ident(&bin.right, "MAX_SPLIT_CIDRS")) =>
            {
                ceiling_pos.get_or_insert(seq);
            }
            AstEvent::Expr(Expr::Call(call)) if call.args.is_empty() => {
                if let Expr::Path(ep) = call.func.as_ref()
                    && ep.path.segments.len() >= 2
                    && ident_eq_raw(&ep.path.segments[ep.path.segments.len() - 1].ident, "new")
                    && ident_eq_raw(
                        &ep.path.segments[ep.path.segments.len() - 2].ident,
                        "HashSet",
                    )
                {
                    alloc_pos.get_or_insert(seq);
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    match (ceiling_pos, alloc_pos) {
        (Some(c), Some(a)) => c <= a,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn check_bounded_fn_body(
    fn_name: &str,
    line: usize,
    block: &syn::Block,
    out: &mut Vec<SecurityAuditFinding>,
) {
    match fn_name {
        "build_validated_jwks_map" => {
            if !check_jwks_build_bounds(block) {
                push(
                    out,
                    "jwks_build_missing_ceiling",
                    line,
                    fn_name,
                    "missing ceiling before with_capacity",
                );
            }
        }
        "register" => {
            if !check_self_map_ceiling_before_op(
                block,
                "identities",
                "max_identities",
                "insert",
                false,
            ) {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    "register",
                    "missing identities ceiling",
                );
            }
        }
        "insert" => {
            if !check_self_map_ceiling_before_op(block, "rows", "max_incidents", "insert", false) {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    "insert",
                    "missing rows ceiling",
                );
            }
        }
        "observe" => {
            if !check_self_map_ceiling_before_op(
                block,
                "seen_votes",
                "max_seen_votes",
                "insert",
                true,
            ) {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    "observe_seen_votes",
                    "missing seen_votes ceiling",
                );
            }
            if !check_self_map_ceiling_before_op(block, "evidences", "max_evidences", "push", true)
            {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    "observe_evidences",
                    "missing evidences ceiling",
                );
            }
            let mut has_max_nodes = false;
            walk_block_prod_prunable(block, false, |ev, _| {
                if let AstEvent::Expr(Expr::Path(ep)) = ev
                    && ep.path.segments.len() >= 2
                    && ident_eq_raw(
                        &ep.path.segments[ep.path.segments.len() - 1].ident,
                        "MAX_NODES",
                    )
                    && ident_eq_raw(
                        &ep.path.segments[ep.path.segments.len() - 2].ident,
                        "SignerSet",
                    )
                {
                    has_max_nodes = true;
                }
                WalkAction::Continue
            });
            if !has_max_nodes {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    "observe_max_nodes",
                    "missing SignerSet::MAX_NODES",
                );
            }
        }
        "vote_prepare" | "vote_commit" => {
            if !check_self_map_ceiling_before_op(block, "voted_in", "max_voted_in", "insert", true)
            {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    fn_name,
                    "missing voted_in ceiling",
                );
            }
        }
        "observe_commit_qc" => {
            if !check_self_map_ceiling_before_op(
                block,
                "committed",
                "max_committed",
                "insert",
                true,
            ) {
                push(
                    out,
                    "bounded_fn_ceiling_missing",
                    line,
                    fn_name,
                    "missing committed ceiling",
                );
            }
        }
        "try_from_cidrs" if !check_try_from_cidrs_bounds(block) => {
            push(
                out,
                "bounded_fn_ceiling_missing",
                line,
                fn_name,
                "missing cidrs ceiling",
            );
        }
        _ => {}
    }
}

fn inspect_parity_call_or_method(
    expr: &Expr,
    findings: &mut Vec<SecurityAuditFinding>,
    has_disk_primitive: &mut bool,
) {
    match expr {
        Expr::Call(call) => {
            if let Expr::Path(ep) = call.func.as_ref()
                && let Some(last) = path_last(&ep.path)
            {
                with_stripped_ident(last, |cname| {
                    if matches!(
                        cname,
                        "try_as_str"
                            | "verify_volatile_read_write_guard"
                            | "verify_volatile_wait_ready_guard"
                    ) {
                        push(
                            findings,
                            "fn_call_site",
                            last.span().start().line,
                            cname,
                            "call",
                        );
                    }
                    if cname == "channel"
                        && call.args.is_empty()
                        && ep.path.segments.len() >= 2
                        && with_stripped_ident(
                            &ep.path.segments[ep.path.segments.len() - 2].ident,
                            |m| matches!(m, "mpsc" | "std_mpsc"),
                        )
                    {
                        push(
                            findings,
                            "unbounded_mpsc_channel",
                            last.span().start().line,
                            "mpsc::channel()",
                            "unbounded channel",
                        );
                    }
                    if matches!(cname, "sync_all" | "sync_data" | "fsync" | "fdatasync") {
                        *has_disk_primitive = true;
                    }
                });
            }
        }
        Expr::MethodCall(mc) => {
            with_stripped_ident(&mc.method, |mname| {
                if mname == "try_as_str" {
                    push(
                        findings,
                        "fn_call_site",
                        mc.method.span().start().line,
                        mname,
                        "call",
                    );
                }
                if mname == "saturating_add"
                    && is_single_ident(&mc.receiver, "now_unix")
                    && mc.args.len() == 1
                    && is_single_ident(&mc.args[0], "ttl_secs")
                {
                    push(
                        findings,
                        "saturating_add_ttl_secs",
                        mc.method.span().start().line,
                        "now_unix.saturating_add(ttl_secs)",
                        "unchecked ttl add",
                    );
                }
                if matches!(mname, "sync_all" | "sync_data" | "fsync" | "fdatasync") {
                    *has_disk_primitive = true;
                }
            });
        }
        Expr::Path(ep) => {
            for seg in &ep.path.segments {
                if with_stripped_ident(&seg.ident, |n| {
                    matches!(
                        n,
                        "sync_all"
                            | "sync_data"
                            | "fsync"
                            | "fdatasync"
                            | "libsql"
                            | "sqlx"
                            | "redb"
                            | "sled"
                    )
                }) {
                    *has_disk_primitive = true;
                }
            }
        }
        _ => {}
    }
}

/// Audits bounded security maps, exercise security parity, and shared primitive deduplication.
#[must_use]
pub fn audit_parity_and_bounds(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let skip_cfg_test = ctx.skip_cfg_test();
    let file = ctx.parsed.file();
    let mut has_disk_primitive = false;

    walk_file_prunable(file, false, |ev, _| {
        if skip_cfg_test && super::preauth_and_ssrf::is_test_only_event(&ev) {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Item(Item::Struct(st)) => {
                if ident_eq_raw(&st.ident, "Secret") {
                    let is_pub = matches!(st.vis, Visibility::Public(_));
                    let has_t_zeroize = st.generics.params.iter().any(|p| {
                        let GenericParam::Type(tp) = p else { return false };
                        ident_eq_raw(&tp.ident, "T")
                            && tp.bounds.iter().any(|b| {
                                matches!(b, TypeParamBound::Trait(tb) if path_last(&tb.path).is_some_and(|id| ident_eq_raw(id, "Zeroize")))
                            })
                    });
                    if is_pub && has_t_zeroize {
                        push(
                            &mut findings,
                            "secret_struct_valid",
                            st.ident.span().start().line,
                            "Secret",
                            "valid",
                        );
                    }
                }
            }
            AstEvent::Item(Item::Fn(f)) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                let line = f.sig.ident.span().start().line;
                check_fn_sig_parity(
                    &f.sig,
                    matches!(f.vis, Visibility::Public(_)),
                    &mut findings,
                );
                check_bounded_fn_body(&name, line, &f.block, &mut findings);
                check_token_primitives_passthrough(f, &mut findings);
                check_l09_vm_indexing(&name, &f.block, &mut findings);
            }
            AstEvent::ImplItemFn(m) => {
                let name = ident_to_owned_stripped(&m.sig.ident);
                let line = m.sig.ident.span().start().line;
                check_fn_sig_parity(
                    &m.sig,
                    matches!(m.vis, Visibility::Public(_)),
                    &mut findings,
                );
                check_bounded_fn_body(&name, line, &m.block, &mut findings);
                check_l09_vm_indexing(&name, &m.block, &mut findings);
            }
            AstEvent::Item(Item::Impl(imp)) => check_l09_impl_methods(imp, &mut findings),
            AstEvent::Item(Item::Use(iu)) => {
                let s = iu.tree.to_token_stream().to_string();
                if [
                    "sync_all",
                    "sync_data",
                    "fsync",
                    "fdatasync",
                    "libsql",
                    "sqlx",
                    "redb",
                    "sled",
                ]
                .iter()
                .any(|tok| s.contains(tok))
                {
                    has_disk_primitive = true;
                }
            }
            AstEvent::Expr(expr) => {
                inspect_parity_call_or_method(expr, &mut findings, &mut has_disk_primitive)
            }
            _ => {}
        }
        WalkAction::Continue
    });

    if has_disk_primitive {
        push(
            &mut findings,
            "disk_persistence_primitive",
            1,
            "",
            "present",
        );
    }
    findings
}
