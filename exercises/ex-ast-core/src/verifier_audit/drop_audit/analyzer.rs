//! تحليل كتل وتعبيرات `Drop::drop` المستخرج من `verifier_audit/drop_audit.rs`.

use syn::{Block, Expr, Member, Stmt};

use super::branches::{analyze_for_loop, analyze_if, analyze_match, expr_is_proven_zero};
use super::{DropEnv, DropOutcome};
use crate::ast::{collect_pat_idents, ident_matches_with_aliases};
use crate::shared::strip_raw_ident;
use crate::verifier_audit::{expr_root_ident, unwrap_expr};

impl<'a> DropEnv<'a> {
    /// يعيد اسم الحقل السري الخام الذي يشير إليه التعبير (مباشرةً أو عبر تحويلات مؤشر/شريحة).
    pub(super) fn expr_secret_field(&self, expr: &Expr) -> Option<&'a str> {
        match unwrap_expr(expr) {
            Expr::Field(ef) => {
                let base_is_self =
                    expr_root_ident(&ef.base).is_some_and(|id| self.is_self_alias(&id));
                if !base_is_self {
                    return None;
                }
                let key = match &ef.member {
                    Member::Named(id) => strip_raw_ident(id),
                    Member::Unnamed(idx) => idx.index.to_string(),
                };
                self.owned_secret_field(&key)
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                let id = ep.path.get_ident()?.to_string();
                self.field_bindings
                    .iter()
                    .rev()
                    .find_map(|(k, v)| (k == &id).then_some(*v))
            }
            Expr::MethodCall(mc) => {
                let m = mc.method.to_string();
                if matches!(
                    m.as_str(),
                    "as_mut_slice"
                        | "as_mut_ptr"
                        | "as_bytes_mut"
                        | "as_mut"
                        | "as_mut_vec"
                        | "iter_mut"
                        | "deref_mut"
                        | "add"
                        | "offset"
                        | "wrapping_add"
                        | "cast"
                ) {
                    self.expr_secret_field(&mc.receiver)
                } else {
                    None
                }
            }
            Expr::Index(ei) => self.expr_secret_field(&ei.expr),
            Expr::Cast(ec) => self.expr_secret_field(&ec.expr),
            Expr::RawAddr(ra) => self.expr_secret_field(&ra.expr),
            Expr::Unsafe(eu) if eu.block.stmts.len() == 1 => {
                if let Some(Stmt::Expr(e, None)) = eu.block.stmts.first() {
                    self.expr_secret_field(e)
                } else {
                    None
                }
            }
            Expr::Block(eb) if eb.block.stmts.len() == 1 => {
                if let Some(Stmt::Expr(e, None)) = eb.block.stmts.first() {
                    self.expr_secret_field(e)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub(super) fn expr_is_self(&self, expr: &Expr) -> bool {
        expr_root_ident(expr).is_some_and(|id| self.is_self_alias(&id))
    }

    pub(super) fn path_matches(&self, path: &syn::Path, target: &str) -> bool {
        path.segments
            .last()
            .is_some_and(|s| ident_matches_with_aliases(&s.ident, target, self.aliases))
    }
}

pub(super) fn analyze_block<'a>(block: &Block, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut acc = DropOutcome::default();
    for stmt in &block.stmts {
        let so = match stmt {
            Stmt::Local(local) => {
                let mut init_out = DropOutcome::default();
                if let Some(init) = &local.init {
                    init_out = analyze_expr(&init.expr, env);
                    if env.expr_is_self(&init.expr) {
                        collect_pat_idents(&local.pat, &mut env.self_aliases);
                        env.bind_destructured_pat(&local.pat);
                    } else if let Some(field) = env.expr_secret_field(&init.expr) {
                        env.bind_pat_to_field(&local.pat, field);
                    } else if let Some(field) = env.expr_is_field_len(&init.expr) {
                        env.bind_pat_to_len(&local.pat, field);
                    } else if expr_is_proven_zero(&init.expr) {
                        collect_pat_idents(&local.pat, &mut env.zero_init_locals);
                    }
                    if let Some((_, div)) = &init.diverge {
                        let _ = analyze_expr(div, env);
                    }
                }
                init_out
            }
            Stmt::Expr(expr, _) => analyze_expr(expr, env),
            Stmt::Item(_) | Stmt::Macro(_) => DropOutcome::default(),
        };
        acc = acc.seq(so);
        if acc.exits_early {
            break;
        }
    }
    acc
}

pub(super) fn analyze_expr<'a>(expr: &Expr, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    match unwrap_expr(expr) {
        Expr::Return(_) => DropOutcome {
            exits_early: true,
            ..DropOutcome::default()
        },
        Expr::Block(eb) => env.in_scope(|sub| analyze_block(&eb.block, sub)),
        Expr::Unsafe(eu) => env.in_scope(|sub| analyze_block(&eu.block, sub)),
        Expr::MethodCall(mc) => analyze_method_call(mc, env),
        Expr::Call(ec) => analyze_call(ec, env),
        Expr::ForLoop(ef) => analyze_for_loop(ef, env),
        Expr::While(ew) => {
            let Some(field) = env.while_cond_full_field(&ew.cond) else {
                return DropOutcome::default();
            };
            let body_out = env.in_scope(|sub| analyze_block(&ew.body, sub));
            let mut out = DropOutcome::default();
            out.set_state(field, body_out.state(field));
            out
        }
        Expr::If(eif) => analyze_if(eif, env),
        Expr::Match(em) => analyze_match(em, env),
        _ => DropOutcome::default(),
    }
}

fn analyze_method_call<'a>(mc: &syn::ExprMethodCall, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut out = analyze_expr(&mc.receiver, env);
    for arg in &mc.args {
        out = out.seq(analyze_expr(arg, env));
    }
    let m = mc.method.to_string();
    if matches!(m.as_str(), "zeroize" | "zeroize_slice" | "volatile_zeroize") {
        if let Some(field) = env.expr_secret_field(&mc.receiver) {
            out.mark_scrubbed(field);
        } else if env.expr_is_self(&mc.receiver) && m == "zeroize" {
            for f in env.info.unwrapped_owned_fields() {
                out.mark_scrubbed(f);
            }
        }
    } else if m == "write_volatile"
        && mc.args.len() == 1
        && expr_is_proven_zero(&mc.args[0])
        && let Some(field) = env.expr_secret_field(&mc.receiver)
    {
        out.mark_pending_volatile(field);
    }
    out
}

fn analyze_call<'a>(ec: &syn::ExprCall, env: &mut DropEnv<'a>) -> DropOutcome<'a> {
    let mut out = DropOutcome::default();
    for arg in &ec.args {
        out = out.seq(analyze_expr(arg, env));
    }
    let Expr::Path(ep) = unwrap_expr(&ec.func) else {
        return out;
    };
    if env.path_matches(&ep.path, "compiler_fence") {
        out.promote_pending();
        out.has_fence = true;
        return out;
    }
    if env.path_matches(&ep.path, "zeroize")
        || env.path_matches(&ep.path, "zeroize_slice")
        || env.path_matches(&ep.path, "zeroize_bytes")
        || env.path_matches(&ep.path, "volatile_zeroize")
    {
        if let Some(first) = ec.args.first() {
            if let Some(field) = env.expr_secret_field(first) {
                out.mark_scrubbed(field);
            } else if env.expr_is_self(first) && env.path_matches(&ep.path, "zeroize") {
                for f in env.info.unwrapped_owned_fields() {
                    out.mark_scrubbed(f);
                }
            }
        }
        return out;
    }
    if env.path_matches(&ep.path, "write_volatile")
        && ec.args.len() == 2
        && expr_is_proven_zero(&ec.args[1])
        && let Some(field) = env.expr_secret_field(&ec.args[0])
    {
        out.mark_pending_volatile(field);
    }
    out
}
