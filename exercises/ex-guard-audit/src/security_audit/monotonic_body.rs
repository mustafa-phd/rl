//! Body inspector for `monotonic_replay` (saturating deadlines, horizon pruning, MQTT ACK order).

use std::collections::HashSet;

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_expr_prod_prunable,
};
use ex_ast_core::shared::ident_to_owned_stripped;
use syn::{BinOp, Block, Expr, Pat, Stmt};

const SATURATING_UFCS_TYPES: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i64", "i128", "Duration",
];

fn is_deadline_var(name: &str) -> bool {
    name.starts_with("expires_at")
        || name == "visible_at"
        || name == "grace_exp"
        || name.starts_with("deadline")
        || name.starts_with("expiry")
        || name.starts_with("valid_until")
}

fn is_clock_ident(name: &str) -> bool {
    name.starts_with("now")
        || name.starts_with("effective_now")
        || name.starts_with("watermark")
        || name.starts_with("candidate")
        || name.starts_with("clock_now")
        || name.starts_with("observed_now")
        || name.starts_with("clamped")
        || name.starts_with("timestamp")
        || name == "ts"
}

fn is_duration_ident(name: &str) -> bool {
    name.starts_with("ttl")
        || name.starts_with("idle_ttl")
        || name.starts_with("lease")
        || name.starts_with("grace")
        || name.starts_with("visibility_timeout")
        || name.starts_with("skew")
        || name.starts_with("window")
        || name.starts_with("valid_for")
        || name.starts_with("duration_secs")
}

fn expr_ident_or_field(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Paren(p) => expr_ident_or_field(&p.expr),
        Expr::Group(g) => expr_ident_or_field(&g.expr),
        Expr::Path(ep) => ep.path.get_ident().map(ident_to_owned_stripped),
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(id) => Some(ident_to_owned_stripped(id)),
            syn::Member::Unnamed(_) => None,
        },
        _ => None,
    }
}

fn is_clock_method_call(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_clock_method_call(&p.expr),
        Expr::Group(g) => is_clock_method_call(&g.expr),
        Expr::MethodCall(mc) => matches!(
            ident_to_owned_stripped(&mc.method).as_str(),
            "observe" | "effective_now" | "current"
        ),
        _ => false,
    }
}

fn expr_contains_saturating_add(expr: &Expr) -> bool {
    let mut found = false;
    let _ = walk_expr_prod_prunable(expr, false, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::MethodCall(n)) if n.method == "saturating_add" => {
                found = true;
                return WalkAction::Break;
            }
            AstEvent::Expr(Expr::Call(n)) => {
                if let Expr::Path(ep) = n.func.as_ref()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "saturating_add")
                {
                    found = true;
                    return WalkAction::Break;
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    found
}

fn expr_contains_clock_call(expr: &Expr) -> bool {
    let mut found = false;
    let _ = walk_expr_prod_prunable(expr, false, |ev, _| {
        if let AstEvent::Expr(Expr::MethodCall(n)) = ev
            && matches!(
                ident_to_owned_stripped(&n.method).as_str(),
                "observe" | "effective_now" | "current"
            )
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
}

fn pat_ident_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(ident_to_owned_stripped(&pi.ident)),
        Pat::Type(pt) => pat_ident_name(&pt.pat),
        Pat::Paren(pp) => pat_ident_name(&pp.pat),
        _ => None,
    }
}

pub(super) struct BodySummary {
    pub(super) has_observe: bool,
    pub(super) has_observe_time: bool,
    pub(super) has_try_observe_horizon: bool,
    pub(super) has_delegate_prune_horizon: bool,
    pub(super) has_readonly_wm_call: bool,
    pub(super) has_forbidden_observe_with_ttl: bool,
    pub(super) has_saturating_deadline: bool,
    pub(super) pkt_zero_ord: Option<usize>,
    pub(super) stage_ord: Option<usize>,
    pub(super) live_ord: Option<usize>,
    pub(super) deadline_ord: Option<usize>,
    pub(super) commit_ord: Option<usize>,
}

pub(super) fn inspect_monotonic_body(
    block: &Block,
    wm_fields: &HashSet<String>,
    skip_cfg_test: bool,
) -> BodySummary {
    let mut clock_locals: HashSet<String> = HashSet::new();
    let mut out = BodySummary {
        has_observe: false,
        has_observe_time: false,
        has_try_observe_horizon: false,
        has_delegate_prune_horizon: false,
        has_readonly_wm_call: false,
        has_forbidden_observe_with_ttl: false,
        has_saturating_deadline: false,
        pkt_zero_ord: None,
        stage_ord: None,
        live_ord: None,
        deadline_ord: None,
        commit_ord: None,
    };
    let mut seq = 0usize;
    let mut next_ord = || {
        seq += 1;
        seq
    };

    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        match ev {
            AstEvent::Stmt(Stmt::Local(loc)) => {
                if let Some(init) = &loc.init
                    && let Some(var) = pat_ident_name(&loc.pat)
                {
                    if is_deadline_var(&var) && expr_contains_saturating_add(&init.expr) {
                        out.has_saturating_deadline = true;
                    }
                    if expr_contains_clock_call(&init.expr) {
                        clock_locals.insert(var);
                    }
                }
            }
            AstEvent::Expr(Expr::Assign(node)) => {
                if let Some(lhs) = expr_ident_or_field(&node.left)
                    && is_deadline_var(&lhs)
                    && expr_contains_saturating_add(&node.right)
                {
                    out.has_saturating_deadline = true;
                }
            }
            AstEvent::Expr(Expr::Binary(node)) => {
                if matches!(node.op, BinOp::Eq(_))
                    && expr_ident_or_field(&node.left).as_deref() == Some("packet_id")
                    && matches!(
                        node.right.as_ref(),
                        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_digits() == "0"
                    )
                    && out.pkt_zero_ord.is_none()
                {
                    out.pkt_zero_ord = Some(next_ord());
                }
            }
            AstEvent::Expr(Expr::MethodCall(node)) => {
                let m = ident_to_owned_stripped(&node.method);
                let is_clock = |e: &Expr| {
                    is_clock_method_call(e)
                        || expr_ident_or_field(e)
                            .is_some_and(|id| is_clock_ident(&id) || clock_locals.contains(&id))
                };
                match m.as_str() {
                    "observe" => out.has_observe = true,
                    "observe_time" => out.has_observe_time = true,
                    "try_observe_with_horizon" => out.has_try_observe_horizon = true,
                    "prune_expired_with_horizon" => out.has_delegate_prune_horizon = true,
                    "observe_with_ttl" => out.has_forbidden_observe_with_ttl = true,
                    "stage" if out.stage_ord.is_none() => out.stage_ord = Some(next_ord()),
                    "get_live" if out.live_ord.is_none() => out.live_ord = Some(next_ord()),
                    "try_deadline" if out.deadline_ord.is_none() => {
                        out.deadline_ord = Some(next_ord());
                    }
                    "commit" if out.commit_ord.is_none() => out.commit_ord = Some(next_ord()),
                    "current" | "effective_now" => {
                        if let Some(recv) = expr_ident_or_field(&node.receiver)
                            && (wm_fields.contains(&recv)
                                || recv == "watermark"
                                || recv.starts_with("clock"))
                        {
                            out.has_readonly_wm_call = true;
                        }
                    }
                    "saturating_add"
                        if is_clock(&node.receiver)
                            || node
                                .args
                                .first()
                                .and_then(expr_ident_or_field)
                                .is_some_and(|a| is_duration_ident(&a)) =>
                    {
                        out.has_saturating_deadline = true;
                    }
                    _ => {}
                }
            }
            AstEvent::Expr(Expr::Call(node)) => {
                if let Expr::Path(ep) = node.func.as_ref() {
                    let segs = &ep.path.segments;
                    if segs.len() >= 2 && segs[segs.len() - 1].ident == "saturating_add" {
                        let ty = ident_to_owned_stripped(&segs[segs.len() - 2].ident);
                        if SATURATING_UFCS_TYPES.contains(&ty.as_str()) {
                            let arg0_clock = node.args.first().is_some_and(|a| {
                                is_clock_method_call(a)
                                    || expr_ident_or_field(a).is_some_and(|id| {
                                        is_clock_ident(&id) || clock_locals.contains(&id)
                                    })
                                    || expr_contains_clock_call(a)
                            });
                            let arg1_dur = node
                                .args
                                .iter()
                                .nth(1)
                                .and_then(expr_ident_or_field)
                                .is_some_and(|a| is_duration_ident(&a));
                            let any_clock_local = node
                                .args
                                .iter()
                                .filter_map(expr_ident_or_field)
                                .any(|a| clock_locals.contains(&a));
                            if arg0_clock || arg1_dur || any_clock_local {
                                out.has_saturating_deadline = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    out
}
