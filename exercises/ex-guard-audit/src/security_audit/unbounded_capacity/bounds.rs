//! دوال مساعدة لاستخلاص قيود السعة العلوية من التعبيرات والشروط ومكالمات `?`.

use ex_ast_core::shared::{ident_in_raw, ident_to_owned_stripped, unwrap_expr_parens_groups};
use syn::{BinOp, Block, Expr, Stmt, UnOp};

pub(super) fn expr_last_ident_lower(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .map(|seg| ident_to_owned_stripped(&seg.ident).to_ascii_lowercase()),
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(id) => Some(ident_to_owned_stripped(id).to_ascii_lowercase()),
            syn::Member::Unnamed(_) => None,
        },
        _ => None,
    }
}

pub(super) fn expr_looks_like_bound_const_or_param(expr: &Expr) -> bool {
    expr_last_ident_lower(expr).is_some_and(|s| {
        !s.contains("stack")
            && (s.starts_with("min_")
                || s.starts_with("max_")
                || s.ends_with("_min")
                || s.ends_with("_max")
                || s.ends_with("_limit")
                || s.ends_with("_cap")
                || s.ends_with("_bound")
                || matches!(s.as_str(), "min" | "max" | "limit"))
    })
}

pub(super) fn extract_len_receiver_ident(expr: &Expr) -> Option<String> {
    let Expr::MethodCall(mc) = unwrap_expr_parens_groups(expr) else {
        return None;
    };
    if mc.method != "len" || !mc.args.is_empty() {
        return None;
    }
    let Expr::Path(ep) = unwrap_expr_parens_groups(&mc.receiver) else {
        return None;
    };
    (ep.qself.is_none())
        .then(|| ep.path.get_ident().map(ident_to_owned_stripped))
        .flatten()
}

fn expr_contains_clamp_min(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => mc.method == "min",
        Expr::Call(ec) => matches!(
            unwrap_expr_parens_groups(&ec.func),
            Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "min" || s.ident == "clamp")
        ),
        _ => false,
    }
}

pub(super) fn extract_unclamped_len_ident(expr: &Expr) -> Option<String> {
    let e = unwrap_expr_parens_groups(expr);
    if expr_contains_clamp_min(e) {
        return None;
    }
    if let Some(id) = extract_len_receiver_ident(e) {
        return Some(id);
    }
    if let Expr::Binary(eb) = e
        && matches!(
            eb.op,
            BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_)
        )
    {
        return extract_unclamped_len_ident(&eb.left)
            .or_else(|| extract_unclamped_len_ident(&eb.right));
    }
    None
}

fn expr_looks_like_lower_bound(expr: &Expr) -> bool {
    if let Some(s) = expr_last_ident_lower(expr) {
        return s == "min" || s.starts_with("min_") || s.ends_with("_min");
    }
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_parse::<usize>().is_ok_and(|v| v <= 1)
    )
}

#[derive(Default)]
pub(super) struct ScopedBoundedSet {
    names: Vec<String>,
}

impl ScopedBoundedSet {
    pub(super) fn insert(&mut self, name: String) {
        if !self.contains(&name) {
            self.names.push(name);
        }
    }

    pub(super) fn contains(&self, name: &str) -> bool {
        self.names.iter().any(|existing| existing == name)
    }

    pub(super) fn checkpoint(&self) -> usize {
        self.names.len()
    }

    pub(super) fn restore(&mut self, checkpoint: usize) {
        self.names.truncate(checkpoint);
    }
}

pub(super) fn cond_is_upper_bound_rejection(cond: &Expr, out: &mut ScopedBoundedSet) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::Or(_)) => {
            cond_is_upper_bound_rejection(&eb.left, out);
            cond_is_upper_bound_rejection(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_len_receiver_ident(&eb.left)
                && (matches!(eb.op, BinOp::Gt(_))
                    || (matches!(eb.op, BinOp::Ge(_)) && !expr_looks_like_lower_bound(&eb.right)))
            {
                out.insert(id);
            } else if let Some(id) = extract_len_receiver_ident(&eb.right)
                && (matches!(eb.op, BinOp::Lt(_))
                    || (matches!(eb.op, BinOp::Le(_)) && !expr_looks_like_lower_bound(&eb.left)))
            {
                out.insert(id);
            }
        }
        Expr::Unary(eu) if matches!(eu.op, UnOp::Not(_)) => {
            cond_is_upper_bound_acceptance(&eu.expr, out);
        }
        _ => {}
    }
}

pub(super) fn cond_is_upper_bound_acceptance(cond: &Expr, out: &mut ScopedBoundedSet) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            cond_is_upper_bound_acceptance(&eb.left, out);
            cond_is_upper_bound_acceptance(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_len_receiver_ident(&eb.left)
                && matches!(eb.op, BinOp::Le(_) | BinOp::Lt(_))
            {
                out.insert(id);
            } else if let Some(id) = extract_len_receiver_ident(&eb.right)
                && matches!(eb.op, BinOp::Ge(_) | BinOp::Gt(_))
            {
                out.insert(id);
            }
        }
        _ => {}
    }
}

fn macro_is_exit(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| ident_in_raw(&s.ident, &["panic", "unreachable", "bail"]))
}

pub(super) fn block_always_exits(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_is_exit(e),
        Stmt::Macro(sm) => macro_is_exit(&sm.mac),
        _ => false,
    })
}

pub(super) fn expr_is_exit(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_exit(&em.mac),
        Expr::Block(eb) => block_always_exits(&eb.block),
        _ => false,
    }
}

fn expr_looks_like_upper_bound_arg(expr: &Expr) -> bool {
    if let Some(s) = expr_last_ident_lower(expr) {
        return !s.contains("stack")
            && (s.starts_with("max_")
                || s.ends_with("_max")
                || s.ends_with("_limit")
                || s.ends_with("_cap")
                || s.ends_with("_bound")
                || s.ends_with("_budget")
                || matches!(s.as_str(), "max" | "limit" | "cap" | "bound" | "budget"));
    }
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_parse::<usize>().is_ok_and(|v| v > 1)
    )
}

fn callee_indicates_upper_bound(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const DIRECT_BOUND_HINTS: &[&str] = &[
        "bound", "limit", "cap", "max", "budget", "quota", "clamp", "ceiling", "within",
    ];
    if DIRECT_BOUND_HINTS.iter().any(|h| lower.contains(h)) {
        return true;
    }
    const VALIDATOR_VERBS: &[&str] = &[
        "check_",
        "validate_",
        "ensure_",
        "enforce_",
        "verify_",
        "require_",
        "guard_",
    ];
    const LEN_NOUNS: &[&str] = &["len", "size", "count", "entries", "items", "elems"];
    VALIDATOR_VERBS.iter().any(|v| lower.contains(v)) && LEN_NOUNS.iter().any(|n| lower.contains(n))
}

pub(super) fn record_try_validated_len_args(expr: &Expr, bounded: &mut ScopedBoundedSet) {
    let Expr::Try(et) = unwrap_expr_parens_groups(expr) else {
        return;
    };
    let (callee_name, args) = match unwrap_expr_parens_groups(&et.expr) {
        Expr::Call(ec) => {
            let name = match unwrap_expr_parens_groups(&ec.func) {
                Expr::Path(ep) => ep
                    .path
                    .segments
                    .last()
                    .map(|s| ident_to_owned_stripped(&s.ident)),
                _ => None,
            };
            (name, Some(&ec.args))
        }
        Expr::MethodCall(mc) => (Some(ident_to_owned_stripped(&mc.method)), Some(&mc.args)),
        _ => (None, None),
    };
    let Some(args) = args else {
        return;
    };
    let callee_is_bound = callee_name
        .as_deref()
        .is_some_and(callee_indicates_upper_bound);
    for (idx, arg) in args.iter().enumerate() {
        if let Some(id) = extract_len_receiver_ident(arg) {
            let has_bound_sibling = args
                .iter()
                .enumerate()
                .any(|(j, other)| j != idx && expr_looks_like_upper_bound_arg(other));
            if callee_is_bound || has_bound_sibling {
                bounded.insert(id);
            }
        }
    }
}

pub(super) fn record_assert_upper_bound(mac: &syn::Macro, bounded: &mut ScopedBoundedSet) {
    if mac
        .path
        .segments
        .last()
        .is_some_and(|s| s.ident == "assert" || s.ident == "debug_assert")
        && let Ok(expr) = mac.parse_body::<Expr>()
    {
        cond_is_upper_bound_acceptance(&expr, bounded);
    }
}
