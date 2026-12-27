//! مدقّق مواصفة W3C `traceparent` عبر `syn` 2 AST.

use ex_guard_kit::ast::ParsedSource;
use ex_guard_kit::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_guard_kit::shared::last_type_ident;
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ImplItem, Item, Lit, Member, Pat, Stmt, UnOp};

use super::{
    expr_last_ident, expr_simple_ident, line_of, pat_ident, unwrap_expr, walk_all_fn_bodies,
    walk_items_cfg,
};
use crate::security_audit::{SecurityAuditFinding, contains_ascii_case_insensitive};

const TRACEPARENT_CTX_NEEDLES: &[&str] = &[
    "traceparent",
    "parse_traceparent",
    "tracecontext",
    "trace_flags",
    "parent_id",
];

fn str_has_traceparent_ctx(s: &str) -> bool {
    TRACEPARENT_CTX_NEEDLES
        .iter()
        .any(|n| contains_ascii_case_insensitive(s, n))
}

fn has_traceparent_context(parsed: &ParsedSource, skip_cfg_test: bool) -> bool {
    let mut found = false;
    walk_items_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if found {
            return;
        }
        match item {
            Item::Fn(f) => {
                if str_has_traceparent_ctx(&f.sig.ident.to_string()) {
                    found = true;
                }
                for arg in &f.sig.inputs {
                    if let syn::FnArg::Typed(pt) = arg
                        && let Some(id) = pat_ident(&pt.pat)
                        && str_has_traceparent_ctx(&id)
                    {
                        found = true;
                    }
                }
            }
            Item::Struct(s) if str_has_traceparent_ctx(&s.ident.to_string()) => found = true,
            Item::Enum(e) if str_has_traceparent_ctx(&e.ident.to_string()) => found = true,
            Item::Mod(m) if str_has_traceparent_ctx(&m.ident.to_string()) => found = true,
            Item::Const(c) if str_has_traceparent_ctx(&c.ident.to_string()) => found = true,
            Item::Impl(imp) => {
                if let Some(id) = last_type_ident(&imp.self_ty)
                    && str_has_traceparent_ctx(&id.to_string())
                {
                    found = true;
                }
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && str_has_traceparent_ctx(&m.sig.ident.to_string())
                    {
                        found = true;
                    }
                }
            }
            _ => {}
        }
    });
    if found {
        return true;
    }
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |_sig, block| {
        if found {
            return;
        }
        let _ = walk_block_prunable(block, true, |ev, _| {
            if found {
                return WalkAction::SkipChildren;
            }
            match ev {
                AstEvent::Stmt(Stmt::Local(loc)) => {
                    if let Some(id) = pat_ident(&loc.pat)
                        && str_has_traceparent_ctx(&id)
                    {
                        found = true;
                    }
                }
                AstEvent::Expr(Expr::Path(ep)) => {
                    if ep
                        .path
                        .segments
                        .iter()
                        .any(|s| str_has_traceparent_ctx(&s.ident.to_string()))
                    {
                        found = true;
                    }
                }
                AstEvent::Expr(Expr::Field(ef)) => {
                    if let Member::Named(id) = &ef.member
                        && str_has_traceparent_ctx(&id.to_string())
                    {
                        found = true;
                    }
                }
                AstEvent::Expr(Expr::Lit(el)) => {
                    if let Lit::Str(ls) = &el.lit
                        && str_has_traceparent_ctx(&ls.value())
                    {
                        found = true;
                    }
                }
                _ => {}
            }
            WalkAction::Continue
        });
    });
    found
}

fn is_version_or_flags_ident(name: &str) -> bool {
    matches!(name, "version" | "ver" | "flags" | "trace_flags")
}

fn lit_is_zero_field(lit: &Lit) -> bool {
    match lit {
        Lit::Str(ls) => ls.value() == "00",
        Lit::ByteStr(lbs) => lbs.value() == b"00",
        Lit::Int(li) => li.base10_parse::<u128>().ok() == Some(0),
        _ => false,
    }
}

fn is_zero_field_lit(expr: &Expr) -> bool {
    matches!(unwrap_expr(expr), Expr::Lit(el) if lit_is_zero_field(&el.lit))
}

fn is_zero_char_or_byte_lit(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Char(c) => c.value() == '0',
            Lit::Byte(b) => b.value() == b'0' || b.value() == 0,
            Lit::Int(li) => li.base10_parse::<u128>().ok() == Some(0),
            _ => false,
        },
        _ => false,
    }
}

fn closure_checks_char_eq_zero(expr: &Expr, want_ne: bool) -> bool {
    let Expr::Closure(cl) = unwrap_expr(expr) else {
        return false;
    };
    let Expr::Binary(bin) = unwrap_expr(&cl.body) else {
        return false;
    };
    let op_ok = if want_ne {
        matches!(bin.op, BinOp::Ne(_))
    } else {
        matches!(bin.op, BinOp::Eq(_))
    };
    op_ok && (is_zero_char_or_byte_lit(&bin.left) || is_zero_char_or_byte_lit(&bin.right))
}

fn expr_is_all_zero_method_on(expr: &Expr, target: Option<&str>) -> bool {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return false;
    };
    if mc.method != "all" || mc.args.len() != 1 || !closure_checks_char_eq_zero(&mc.args[0], false)
    {
        return false;
    }
    let Expr::MethodCall(inner) = unwrap_expr(&mc.receiver) else {
        return false;
    };
    if !matches!(inner.method.to_string().as_str(), "bytes" | "chars") {
        return false;
    }
    match target {
        Some(t) => expr_last_ident(&inner.receiver).as_deref() == Some(t),
        None => expr_last_ident(&inner.receiver).is_some_and(|id| is_version_or_flags_ident(&id)),
    }
}

fn expr_is_any_nonzero_method_on(expr: &Expr, target: Option<&str>) -> bool {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return false;
    };
    if mc.method != "any" || mc.args.len() != 1 || !closure_checks_char_eq_zero(&mc.args[0], true) {
        return false;
    }
    let Expr::MethodCall(inner) = unwrap_expr(&mc.receiver) else {
        return false;
    };
    if !matches!(inner.method.to_string().as_str(), "bytes" | "chars") {
        return false;
    }
    match target {
        Some(t) => expr_last_ident(&inner.receiver).as_deref() == Some(t),
        None => expr_last_ident(&inner.receiver).is_some_and(|id| is_version_or_flags_ident(&id)),
    }
}

fn macro_matches_zero_field(mac: &syn::Macro) -> bool {
    if !mac.path.is_ident("matches") {
        return false;
    }
    let tokens = mac.tokens.to_string();
    let Some((lhs, rhs)) = tokens.split_once(',') else {
        return false;
    };
    let lhs_trimmed = lhs.trim();
    let lhs_ident = lhs_trimmed.rsplit('.').next().unwrap_or(lhs_trimmed).trim();
    if !is_version_or_flags_ident(lhs_ident) {
        return false;
    }
    rhs.contains("\"00\"")
        || rhs.contains("b\"00\"")
        || rhs.split('|').any(|p| {
            let p = p.trim();
            matches!(p, "0" | "0x00" | "0u8" | "0x00u8")
        })
}

fn cond_rejects_zero_field(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Binary(bin) => match bin.op {
            BinOp::Or(_) => {
                cond_rejects_zero_field(&bin.left) || cond_rejects_zero_field(&bin.right)
            }
            BinOp::And(_) => false,
            BinOp::Eq(_) => {
                (expr_last_ident(&bin.left).is_some_and(|id| is_version_or_flags_ident(&id))
                    && is_zero_field_lit(&bin.right))
                    || (expr_last_ident(&bin.right)
                        .is_some_and(|id| is_version_or_flags_ident(&id))
                        && is_zero_field_lit(&bin.left))
            }
            _ => false,
        },
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
            let inner = unwrap_expr(&u.expr);
            if expr_is_any_nonzero_method_on(inner, None) {
                return true;
            }
            if let Expr::Call(call) = inner
                && call.args.len() == 1
                && let Some(fname) = expr_last_ident(&call.func)
                && matches!(
                    fname.as_str(),
                    "is_non_zero" | "is_non_zero_hex" | "non_zero"
                )
                && expr_last_ident(&call.args[0]).is_some_and(|id| is_version_or_flags_ident(&id))
            {
                return true;
            }
            false
        }
        Expr::Call(call) if call.args.len() == 1 => {
            expr_last_ident(&call.func)
                .is_some_and(|f| matches!(f.as_str(), "is_all_zero" | "all_zero" | "is_zero"))
                && expr_last_ident(&call.args[0]).is_some_and(|id| is_version_or_flags_ident(&id))
        }
        Expr::MethodCall(_) => expr_is_all_zero_method_on(expr, None),
        Expr::Macro(em) => macro_matches_zero_field(&em.mac),
        _ => false,
    }
}

fn expr_is_reject_value(expr: &Expr, allow_bare_false: bool) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "None") => true,
        Expr::Call(c) if matches!(expr_last_ident(&c.func).as_deref(), Some("Err")) => true,
        Expr::Lit(el) if allow_bare_false => matches!(&el.lit, Lit::Bool(lb) if !lb.value),
        _ => false,
    }
}

fn block_has_reject_return(block: &Block) -> bool {
    let mut rejects = false;
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Item(_) | AstEvent::Expr(Expr::Closure(_)) => WalkAction::SkipChildren,
        AstEvent::Expr(Expr::Return(ret)) => {
            if ret
                .expr
                .as_deref()
                .is_some_and(|e| expr_is_reject_value(e, true))
            {
                rejects = true;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
    rejects
}

fn match_arm_rejects_header(body: &Expr) -> bool {
    match unwrap_expr(body) {
        Expr::Return(ret) => ret
            .expr
            .as_deref()
            .is_some_and(|e| expr_is_reject_value(e, true)),
        Expr::Block(eb) => {
            block_has_reject_return(&eb.block)
                || eb.block.stmts.last().is_some_and(
                    |s| matches!(s, Stmt::Expr(e, None) if expr_is_reject_value(e, false)),
                )
        }
        other => expr_is_reject_value(other, false),
    }
}

fn pat_matches_zero_field(pat: &Pat) -> bool {
    match pat {
        Pat::Lit(pl) => lit_is_zero_field(&pl.lit),
        Pat::Or(po) => po.cases.iter().any(pat_matches_zero_field),
        Pat::Reference(pr) => pat_matches_zero_field(&pr.pat),
        _ => false,
    }
}

fn closure_body_checks_part_nonzero(body: &Expr, param: &str) -> bool {
    match unwrap_expr(body) {
        Expr::Call(c) if c.args.len() == 1 => {
            expr_last_ident(&c.func).is_some_and(|f| {
                matches!(f.as_str(), "is_non_zero" | "is_non_zero_hex" | "non_zero")
            }) && expr_simple_ident(&c.args[0]).as_deref() == Some(param)
        }
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
            let inner = unwrap_expr(&u.expr);
            expr_is_all_zero_method_on(inner, Some(param))
                || matches!(inner, Expr::Call(c) if c.args.len() == 1
                    && expr_last_ident(&c.func).is_some_and(|f| matches!(f.as_str(), "is_all_zero" | "all_zero" | "is_zero"))
                    && expr_simple_ident(&c.args[0]).as_deref() == Some(param))
        }
        Expr::MethodCall(_) => expr_is_any_nonzero_method_on(body, Some(param)),
        Expr::Binary(b) if matches!(b.op, BinOp::Ne(_)) => {
            (expr_simple_ident(&b.left).as_deref() == Some(param) && is_zero_field_lit(&b.right))
                || (expr_simple_ident(&b.right).as_deref() == Some(param)
                    && is_zero_field_lit(&b.left))
        }
        _ => false,
    }
}

fn closure_body_checks_part_zero(body: &Expr, param: &str) -> bool {
    match unwrap_expr(body) {
        Expr::Call(c) if c.args.len() == 1 => {
            expr_last_ident(&c.func)
                .is_some_and(|f| matches!(f.as_str(), "is_all_zero" | "all_zero" | "is_zero"))
                && expr_simple_ident(&c.args[0]).as_deref() == Some(param)
        }
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
            expr_is_any_nonzero_method_on(&u.expr, Some(param))
        }
        Expr::MethodCall(_) => expr_is_all_zero_method_on(body, Some(param)),
        Expr::Binary(b) if matches!(b.op, BinOp::Eq(_)) => {
            (expr_simple_ident(&b.left).as_deref() == Some(param) && is_zero_field_lit(&b.right))
                || (expr_simple_ident(&b.right).as_deref() == Some(param)
                    && is_zero_field_lit(&b.left))
        }
        _ => false,
    }
}

fn is_parts_iter_receiver(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(_) => expr_simple_ident(expr).as_deref() == Some("parts"),
        Expr::MethodCall(mc) if matches!(mc.method.to_string().as_str(), "iter" | "into_iter") => {
            expr_simple_ident(&mc.receiver).as_deref() == Some("parts")
        }
        _ => false,
    }
}

fn expr_requires_all_parts_nonzero(expr: &Expr) -> bool {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return false;
    };
    let mname = mc.method.to_string();
    if !matches!(mname.as_str(), "all" | "any")
        || mc.args.len() != 1
        || !is_parts_iter_receiver(&mc.receiver)
    {
        return false;
    }
    let Expr::Closure(cl) = unwrap_expr(&mc.args[0]) else {
        return false;
    };
    let Some(param) = cl.inputs.first().and_then(pat_ident) else {
        return false;
    };
    if mname == "all" {
        closure_body_checks_part_nonzero(&cl.body, &param)
    } else {
        closure_body_checks_part_zero(&cl.body, &param)
    }
}

/// يدقّق مواصفة W3C `traceparent` عبر `syn` 2 AST.
#[must_use]
pub fn audit_level11_traceparent(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    if !has_traceparent_context(parsed, skip_cfg_test) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if !findings.is_empty() {
            return;
        }
        let fn_name = sig.ident.to_string();
        let mut hit_line: Option<usize> = None;
        let _ = walk_block_prunable(block, true, |ev, _| {
            if hit_line.is_some() {
                return WalkAction::SkipChildren;
            }
            if let AstEvent::Expr(expr) = ev {
                match expr {
                    Expr::If(eif) => {
                        if cond_rejects_zero_field(&eif.cond)
                            && block_has_reject_return(&eif.then_branch)
                        {
                            hit_line = Some(line_of(eif.if_token.span));
                        }
                    }
                    Expr::Match(em) => {
                        if expr_last_ident(&em.expr)
                            .is_some_and(|id| is_version_or_flags_ident(&id))
                            && em.arms.iter().any(|arm| {
                                arm.guard.is_none()
                                    && pat_matches_zero_field(&arm.pat)
                                    && match_arm_rejects_header(&arm.body)
                            })
                        {
                            hit_line = Some(line_of(em.match_token.span));
                        }
                    }
                    _ if expr_requires_all_parts_nonzero(expr) => {
                        hit_line = Some(line_of(expr.span()));
                    }
                    _ => {}
                }
            }
            WalkAction::Continue
        });
        if let Some(line) = hit_line {
            findings.push(SecurityAuditFinding {
                audit: "level11_traceparent",
                kind: "w3c_traceparent_reject_zero",
                line,
                item_name: fn_name,
                detail: "w3c-traceparent-spec lint: Rust `traceparent` code must not reject `version == \"00\"` or `trace_flags == \"00\"` (or require all 4 fields to be non-zero); per W3C Trace Context Level 1, only `trace_id` and `parent_id` must be non-zero".to_owned(),
            });
        }
    });
    findings
}
