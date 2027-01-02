//! دوال مساعدة لاستخلاص قيود السعة العلوية من التعبيرات والشروط ومكالمات `?`.

use ex_ast_core::shared::{
    ident_in_raw, ident_to_owned_stripped, unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::{BinOp, Block, Expr, Stmt, UnOp};

use crate::security_audit::contains_ascii_case_insensitive;
use crate::security_audit::helpers::expr_single_ident;

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len()
        .checked_sub(suffix.len())
        .and_then(|start| s.as_bytes().get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

fn with_expr_last_ident(expr: &Expr, f: impl FnOnce(&str) -> bool) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|seg| with_stripped_ident(&seg.ident, f)),
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(id) => with_stripped_ident(id, f),
            syn::Member::Unnamed(_) => false,
        },
        _ => false,
    }
}

pub(super) fn expr_looks_like_bound_const_or_param(expr: &Expr) -> bool {
    with_expr_last_ident(expr, |s| {
        !contains_ascii_case_insensitive(s, "stack")
            && (starts_with_ascii_ci(s, "min_")
                || starts_with_ascii_ci(s, "max_")
                || ends_with_ascii_ci(s, "_min")
                || ends_with_ascii_ci(s, "_max")
                || ends_with_ascii_ci(s, "_limit")
                || ends_with_ascii_ci(s, "_cap")
                || ends_with_ascii_ci(s, "_bound")
                || s.eq_ignore_ascii_case("min")
                || s.eq_ignore_ascii_case("max")
                || s.eq_ignore_ascii_case("limit"))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CapacityArg {
    LenReceiver(String),
    DirectIdent(String),
}

impl CapacityArg {
    pub(super) fn ident(&self) -> &str {
        match self {
            Self::LenReceiver(id) | Self::DirectIdent(id) => id.as_str(),
        }
    }
}

fn peel_expr_casts(mut expr: &Expr) -> &Expr {
    loop {
        expr = unwrap_expr_parens_groups(expr);
        if let Expr::Cast(ec) = expr {
            expr = &ec.expr;
        } else {
            return expr;
        }
    }
}

pub(crate) fn extract_subject_ident(expr: &Expr) -> Option<&syn::Ident> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep.path.get_ident(),
        Expr::Reference(er) => extract_subject_ident(&er.expr),
        Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty() => {
            extract_subject_ident(&mc.receiver)
        }
        Expr::Cast(ec) => extract_subject_ident(&ec.expr),
        _ => None,
    }
}

fn extract_bare_ident_ref(expr: &Expr) -> Option<&syn::Ident> {
    let id = expr_single_ident(peel_expr_casts(expr))?;
    with_stripped_ident(id, |s| s.chars().any(|c| c.is_ascii_lowercase())).then_some(id)
}

pub(super) fn extract_bare_ident(expr: &Expr) -> Option<String> {
    extract_bare_ident_ref(expr).map(ident_to_owned_stripped)
}

fn extract_len_receiver_ident_ref(expr: &Expr) -> Option<&syn::Ident> {
    let Expr::MethodCall(mc) = peel_expr_casts(expr) else {
        return None;
    };
    if mc.method != "len" || !mc.args.is_empty() {
        return None;
    }
    expr_single_ident(&mc.receiver)
}

fn extract_capacity_subject_ident_ref(expr: &Expr) -> Option<&syn::Ident> {
    let mut e = unwrap_expr_parens_groups(expr);
    while let Expr::Reference(er) = e {
        e = unwrap_expr_parens_groups(&er.expr);
    }
    extract_len_receiver_ident_ref(e).or_else(|| extract_bare_ident_ref(e))
}

pub(super) fn extract_capacity_subject_ident(expr: &Expr) -> Option<String> {
    extract_capacity_subject_ident_ref(expr).map(ident_to_owned_stripped)
}

pub(super) fn extract_local_alias_source(expr: &Expr) -> Option<(String, bool)> {
    let mut e = peel_expr_casts(expr);
    while let Expr::Reference(er) = e {
        e = peel_expr_casts(&er.expr);
    }
    if let Expr::MethodCall(mc) = e
        && mc.args.is_empty()
    {
        let matched = with_stripped_ident(&mc.method, |method| match method {
            "len" => Some(true),
            "as_bytes" | "as_slice" | "as_str" => Some(false),
            _ => None,
        });
        if let Some(is_len) = matched {
            return extract_bare_ident(&mc.receiver).map(|src| (src, is_len));
        }
    }
    extract_bare_ident(e).map(|src| (src, false))
}

pub(crate) fn expr_is_clamped(expr: &Expr) -> bool {
    match peel_expr_casts(expr) {
        Expr::MethodCall(mc) => mc.method == "min" || mc.method == "clamp",
        Expr::Call(ec) => matches!(
            unwrap_expr_parens_groups(&ec.func),
            Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "min" || s.ident == "clamp")
        ),
        _ => false,
    }
}

pub(super) fn extract_unclamped_capacity_arg(expr: &Expr) -> Option<CapacityArg> {
    let e = peel_expr_casts(expr);
    if expr_is_clamped(e) {
        return None;
    }
    if let Some(id) = extract_len_receiver_ident_ref(e) {
        return Some(CapacityArg::LenReceiver(ident_to_owned_stripped(id)));
    }
    if let Some(id) = extract_bare_ident_ref(e) {
        return Some(CapacityArg::DirectIdent(ident_to_owned_stripped(id)));
    }
    if let Expr::Binary(eb) = e
        && matches!(
            eb.op,
            BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_)
        )
    {
        return extract_unclamped_capacity_arg(&eb.left)
            .or_else(|| extract_unclamped_capacity_arg(&eb.right));
    }
    None
}

fn expr_looks_like_lower_bound(expr: &Expr, max_small_int: usize) -> bool {
    if with_expr_last_ident(expr, |s| {
        s.eq_ignore_ascii_case("min")
            || starts_with_ascii_ci(s, "min_")
            || ends_with_ascii_ci(s, "_min")
    }) {
        return true;
    }
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. })
            if li.base10_parse::<usize>().is_ok_and(|v| v <= max_small_int)
    )
}

#[derive(Default)]
pub(crate) struct ScopedBoundedSet {
    names: Vec<String>,
}

impl ScopedBoundedSet {
    pub(crate) fn insert_ident(&mut self, ident: &syn::Ident) {
        if !self.contains_ident(ident) {
            self.names.push(ident_to_owned_stripped(ident));
        }
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.names.iter().any(|existing| existing == name)
    }

    pub(crate) fn contains_ident(&self, ident: &syn::Ident) -> bool {
        with_stripped_ident(ident, |name| self.contains(name))
    }

    pub(crate) fn checkpoint(&self) -> usize {
        self.names.len()
    }

    pub(crate) fn restore(&mut self, checkpoint: usize) {
        self.names.truncate(checkpoint);
    }
}

pub(crate) fn cond_is_upper_bound_rejection_with_lower_limit(
    cond: &Expr,
    out: &mut ScopedBoundedSet,
    max_small_int: usize,
) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::Or(_)) => {
            cond_is_upper_bound_rejection_with_lower_limit(&eb.left, out, max_small_int);
            cond_is_upper_bound_rejection_with_lower_limit(&eb.right, out, max_small_int);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_capacity_subject_ident_ref(&eb.left)
                && (matches!(eb.op, BinOp::Gt(_))
                    || (matches!(eb.op, BinOp::Ge(_))
                        && !expr_looks_like_lower_bound(&eb.right, max_small_int)))
            {
                out.insert_ident(id);
            } else if let Some(id) = extract_capacity_subject_ident_ref(&eb.right)
                && (matches!(eb.op, BinOp::Lt(_))
                    || (matches!(eb.op, BinOp::Le(_))
                        && !expr_looks_like_lower_bound(&eb.left, max_small_int)))
            {
                out.insert_ident(id);
            }
        }
        Expr::Unary(eu) if matches!(eu.op, UnOp::Not(_)) => {
            cond_is_upper_bound_acceptance(&eu.expr, out);
        }
        _ => {}
    }
}

pub(crate) fn cond_is_upper_bound_rejection(cond: &Expr, out: &mut ScopedBoundedSet) {
    cond_is_upper_bound_rejection_with_lower_limit(cond, out, 1);
}

pub(crate) fn cond_is_upper_bound_acceptance(cond: &Expr, out: &mut ScopedBoundedSet) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            cond_is_upper_bound_acceptance(&eb.left, out);
            cond_is_upper_bound_acceptance(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_capacity_subject_ident_ref(&eb.left)
                && matches!(eb.op, BinOp::Le(_) | BinOp::Lt(_))
            {
                out.insert_ident(id);
            } else if let Some(id) = extract_capacity_subject_ident_ref(&eb.right)
                && matches!(eb.op, BinOp::Ge(_) | BinOp::Gt(_))
            {
                out.insert_ident(id);
            }
        }
        Expr::MethodCall(mc)
            if mc.method == "contains"
                && mc.args.len() == 1
                && matches!(
                    unwrap_expr_parens_groups(&mc.receiver),
                    Expr::Range(er) if er.end.is_some()
                ) =>
        {
            if let Some(id) = extract_capacity_subject_ident_ref(&mc.args[0]) {
                out.insert_ident(id);
            }
        }
        _ => {}
    }
}

fn macro_is_exit(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| ident_in_raw(&s.ident, &["panic", "unreachable", "bail", "todo"]))
}

pub(crate) fn block_always_exits(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_is_exit(e),
        Stmt::Macro(sm) => macro_is_exit(&sm.mac),
        _ => false,
    })
}

pub(crate) fn expr_is_exit(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_exit(&em.mac),
        Expr::Block(eb) => block_always_exits(&eb.block),
        _ => false,
    }
}

fn expr_looks_like_upper_bound_arg(expr: &Expr) -> bool {
    if with_expr_last_ident(expr, |s| {
        !contains_ascii_case_insensitive(s, "stack")
            && (starts_with_ascii_ci(s, "max_")
                || ends_with_ascii_ci(s, "_max")
                || ends_with_ascii_ci(s, "_limit")
                || ends_with_ascii_ci(s, "_cap")
                || ends_with_ascii_ci(s, "_bound")
                || ends_with_ascii_ci(s, "_budget")
                || s.eq_ignore_ascii_case("max")
                || s.eq_ignore_ascii_case("limit")
                || s.eq_ignore_ascii_case("cap")
                || s.eq_ignore_ascii_case("bound")
                || s.eq_ignore_ascii_case("budget"))
    }) {
        return true;
    }
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_parse::<usize>().is_ok_and(|v| v > 1)
    )
}

fn callee_indicates_upper_bound(name: &str) -> bool {
    const DIRECT_BOUND_HINTS: &[&str] = &[
        "bound", "limit", "cap", "max", "budget", "quota", "clamp", "ceiling", "within",
    ];
    if DIRECT_BOUND_HINTS
        .iter()
        .any(|h| contains_ascii_case_insensitive(name, h))
    {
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
    VALIDATOR_VERBS
        .iter()
        .any(|v| contains_ascii_case_insensitive(name, v))
        && LEN_NOUNS
            .iter()
            .any(|n| contains_ascii_case_insensitive(name, n))
}

pub(super) fn record_try_validated_len_args(expr: &Expr, bounded: &mut ScopedBoundedSet) {
    let Expr::Try(et) = unwrap_expr_parens_groups(expr) else {
        return;
    };
    let (callee_is_bound, args) = match unwrap_expr_parens_groups(&et.expr) {
        Expr::Call(ec) => {
            let is_bound =
                match unwrap_expr_parens_groups(&ec.func) {
                    Expr::Path(ep) => ep.path.segments.last().is_some_and(|s| {
                        with_stripped_ident(&s.ident, callee_indicates_upper_bound)
                    }),
                    _ => false,
                };
            (is_bound, Some(&ec.args))
        }
        Expr::MethodCall(mc) => (
            with_stripped_ident(&mc.method, callee_indicates_upper_bound),
            Some(&mc.args),
        ),
        _ => (false, None),
    };
    let Some(args) = args else {
        return;
    };
    for (idx, arg) in args.iter().enumerate() {
        if let Some(id) = extract_capacity_subject_ident_ref(arg) {
            let has_bound_sibling = args
                .iter()
                .enumerate()
                .any(|(j, other)| j != idx && expr_looks_like_upper_bound_arg(other));
            if callee_is_bound || has_bound_sibling {
                bounded.insert_ident(id);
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
