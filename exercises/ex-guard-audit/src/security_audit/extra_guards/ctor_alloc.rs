//! فحص التخصيصات غير المقيّدة المدفوعة بمعاملات المستدعي داخل المنشئات العامة (`ctor_safety`).

use std::collections::HashSet;

use ex_ast_core::ast::item_walker::normalize_method_or_ufcs_call;
use ex_ast_core::ast::{MacroExpandConfig, MacroExpandingWalker};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_in_raw, ident_in_stripped_string_set,
    ident_to_owned_stripped, item_attrs, last_type_ident, unwrap_expr_parens_groups,
    with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, Item, Macro, Stmt};

use super::line_of;
use crate::security_audit::SecurityAuditFinding;
use crate::security_audit::unbounded_capacity::bounds::{
    ScopedBoundedSet, block_always_exits, cond_is_upper_bound_acceptance,
    cond_is_upper_bound_rejection_with_lower_limit, expr_is_clamped, expr_is_exit,
    extract_subject_ident,
};

const ALLOC_COLLECTIONS: &[&str] = &[
    "Vec",
    "VecDeque",
    "String",
    "HashMap",
    "HashSet",
    "BinaryHeap",
    "IndexMap",
    "IndexSet",
];

fn collect_param_idents(sig: &syn::Signature) -> HashSet<String> {
    let mut params = HashSet::new();
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let syn::Pat::Ident(pi) = pt.pat.as_ref()
        {
            let is_raw_size_int = matches!(
                pt.ty.as_ref(),
                syn::Type::Path(tp)
                    if tp.path.segments.last().is_some_and(|s| {
                        with_stripped_ident(&s.ident, |name| {
                            matches!(name, "usize" | "u64" | "u32" | "u16" | "isize")
                        })
                    })
            );
            if is_raw_size_int {
                params.insert(ident_to_owned_stripped(&pi.ident));
            }
        }
    }
    params
}

fn find_unclamped_param<'a>(
    expr: &'a Expr,
    params: &HashSet<String>,
    bounded: &ScopedBoundedSet,
) -> Option<&'a syn::Ident> {
    let e = unwrap_expr_parens_groups(expr);
    if expr_is_clamped(e) {
        return None;
    }
    if let Some(id) = extract_subject_ident(e) {
        return (ident_in_stripped_string_set(id, params) && !bounded.contains_ident(id))
            .then_some(id);
    }
    match e {
        Expr::Binary(eb)
            if matches!(
                eb.op,
                BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_)
            ) =>
        {
            find_unclamped_param(&eb.left, params, bounded)
                .or_else(|| find_unclamped_param(&eb.right, params, bounded))
        }
        Expr::MethodCall(mc)
            if ident_in_raw(
                &mc.method,
                &[
                    "saturating_add",
                    "saturating_sub",
                    "saturating_mul",
                    "wrapping_add",
                    "next_power_of_two",
                ],
            ) =>
        {
            find_unclamped_param(&mc.receiver, params, bounded)
        }
        _ => None,
    }
}

fn extract_range_end_param<'a>(
    expr: &'a Expr,
    params: &HashSet<String>,
    bounded: &ScopedBoundedSet,
) -> Option<&'a syn::Ident> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Range(er) => er
            .end
            .as_deref()
            .and_then(|end| find_unclamped_param(end, params, bounded)),
        Expr::MethodCall(mc) => {
            if ident_eq_raw(&mc.method, "take")
                && mc.args.len() == 1
                && let Some(arg0) = mc.args.first()
            {
                return (!expr_is_clamped(arg0))
                    .then(|| find_unclamped_param(arg0, params, bounded))
                    .flatten();
            }
            if ident_in_raw(
                &mc.method,
                &[
                    "map",
                    "filter",
                    "filter_map",
                    "enumerate",
                    "into_iter",
                    "rev",
                    "step_by",
                ],
            ) {
                return extract_range_end_param(&mc.receiver, params, bounded);
            }
            None
        }
        _ => None,
    }
}

struct CtorAllocScanner<'a> {
    item_name: &'a str,
    allow_direct_with_capacity: bool,
    params: &'a HashSet<String>,
    bounded: ScopedBoundedSet,
    macro_depth: usize,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl CtorAllocScanner<'_> {
    fn push_alloc_finding(&mut self, line: usize, detail: String) {
        crate::security_audit::FindingSink::new("ctor_safety", self.findings).push(
            "ctor_unbounded_alloc",
            line,
            self.item_name,
            detail,
        );
    }

    fn check_with_capacity_call(&mut self, ec: &syn::ExprCall) {
        if self.allow_direct_with_capacity {
            return;
        }
        let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
            return;
        };
        let Some(last) = ep.path.segments.last() else {
            return;
        };
        let ctor_name = with_stripped_ident(&last.ident, |name| match name {
            "with_capacity" if ec.args.len() == 1 => Some("with_capacity"),
            "with_capacity_and_hasher" if ec.args.len() == 2 => Some("with_capacity_and_hasher"),
            _ => None,
        });
        let Some(ctor_name) = ctor_name else {
            return;
        };
        let coll_ident = ep
            .path
            .segments
            .iter()
            .rev()
            .nth(1)
            .map(|s| &s.ident)
            .or_else(|| ep.qself.as_ref().and_then(|q| last_type_ident(&q.ty)));
        let Some(coll_ident) = coll_ident else {
            return;
        };
        if ident_in_raw(coll_ident, ALLOC_COLLECTIONS)
            && let Some(arg0) = ec.args.first()
            && let Some(param) = find_unclamped_param(arg0, self.params, &self.bounded)
        {
            let detail = with_stripped_ident(coll_ident, |coll| {
                with_stripped_ident(param, |param_name| {
                    format!(
                        "public constructor `{}` passes unclamped `{param_name}` to `{coll}::{ctor_name}`; enforce an explicit upper bound before allocating",
                        self.item_name
                    )
                })
            });
            self.push_alloc_finding(line_of(ec.func.span()), detail);
        }
    }

    fn check_normalized_alloc_call(&mut self, expr: &Expr) {
        let Some(call) = normalize_method_or_ufcs_call(expr) else {
            return;
        };
        if call.arg_len() == 1
            && call.method_in(&["reserve", "reserve_exact"])
            && let Some(cap_arg) = call.arg(0)
            && let Some(param) = find_unclamped_param(cap_arg, self.params, &self.bounded)
        {
            let detail = with_stripped_ident(call.method, |method| {
                with_stripped_ident(param, |param_name| {
                    format!(
                        "public constructor `{}` passes unclamped `{param_name}` to `.{method}(...)`; enforce an explicit upper bound before allocating",
                        self.item_name
                    )
                })
            });
            self.push_alloc_finding(line_of(call.method.span()), detail);
        } else if call.arg_len() == 0
            && call.method_eq("collect")
            && let Some(param) = extract_range_end_param(call.receiver, self.params, &self.bounded)
        {
            let detail = with_stripped_ident(param, |param_name| {
                format!(
                    "public constructor `{}` allocates via unbounded iterator `.collect()` driven by `{param_name}`; enforce an explicit upper bound before allocating",
                    self.item_name
                )
            });
            self.push_alloc_finding(line_of(call.method.span()), detail);
        }
    }

    fn try_check_vec_repeat_macro(&mut self, mac: &Macro) -> bool {
        let is_vec = mac
            .path
            .segments
            .last()
            .is_some_and(|s| ident_eq_raw(&s.ident, "vec"));
        if !is_vec {
            return false;
        }
        let parsed =
            ex_ast_core::ast::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
                let elem: Expr = input.parse()?;
                let _semi: syn::Token![;] = input.parse()?;
                let len: Expr = input.parse()?;
                if input.is_empty() {
                    Ok((elem, len))
                } else {
                    Err(input.error("unexpected trailing tokens in vec! repeat"))
                }
            });
        let Ok((elem, len)) = parsed else {
            return false;
        };
        if let Some(param) = find_unclamped_param(&len, self.params, &self.bounded) {
            let detail = with_stripped_ident(param, |param_name| {
                format!(
                    "public constructor `{}` passes unclamped `{param_name}` to `vec![elem; len]`; enforce an explicit upper bound before allocating",
                    self.item_name
                )
            });
            self.push_alloc_finding(line_of(mac.path.span()), detail);
        }
        self.visit_expr(&elem, ());
        self.visit_expr(&len, ());
        true
    }
}

impl MacroExpandingWalker<'_> for CtorAllocScanner<'_> {
    type Ctx = ();

    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::default()
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn with_lexical_scope(&mut self, f: impl FnOnce(&mut Self)) {
        ex_ast_core::ast::with_owner_scope(self, |s| &mut s.bounded, f);
    }

    fn visit_stmt(&mut self, stmt: &Stmt, (): (), is_tail: bool) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if let syn::Pat::Ident(pi) = &local.pat
                        && expr_is_clamped(&init.expr)
                    {
                        self.bounded.bind_ident(&pi.ident, ());
                    }
                    self.visit_expr(&init.expr, ());
                    if let Some((_, diverge)) = &init.diverge {
                        self.with_lexical_scope(|this| this.visit_expr(diverge, ()));
                    }
                }
            }
            _ => self.walk_stmt_default(stmt, (), is_tail),
        }
    }

    fn visit_item(&mut self, item: &Item, (): ()) {
        if attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        self.with_lexical_scope(|this| this.walk_item_default(item, ()));
    }

    fn visit_macro(&mut self, mac: &Macro, (): ()) {
        if self.try_check_vec_repeat_macro(mac) {
            return;
        }
        let _ = self.walk_macro_tokens_default(mac, ());
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        match expr {
            Expr::Const(_) => {}
            Expr::If(eif) => {
                self.visit_expr(&eif.cond, ());
                self.with_lexical_scope(|this| {
                    cond_is_upper_bound_acceptance(&eif.cond, &mut this.bounded);
                    this.walk_block_default(&eif.then_branch, ());
                });
                if let Some((_, else_expr)) = &eif.else_branch {
                    self.with_lexical_scope(|this| {
                        cond_is_upper_bound_rejection_with_lower_limit(
                            &eif.cond,
                            &mut this.bounded,
                            2,
                        );
                        this.visit_expr(else_expr, ());
                    });
                    if expr_is_exit(else_expr) {
                        cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
                    }
                }
                if block_always_exits(&eif.then_branch) {
                    cond_is_upper_bound_rejection_with_lower_limit(&eif.cond, &mut self.bounded, 2);
                }
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, ());
                self.with_lexical_scope(|this| {
                    cond_is_upper_bound_acceptance(&ew.cond, &mut this.bounded);
                    this.walk_block_default(&ew.body, ());
                });
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr, ());
                for arm in &em.arms {
                    self.with_lexical_scope(|this| {
                        if let Some((_, guard)) = &arm.guard {
                            this.visit_expr(guard, ());
                        }
                        this.visit_expr(&arm.body, ());
                    });
                }
            }
            Expr::Closure(ec) => {
                self.with_lexical_scope(|this| this.visit_expr(&ec.body, ()));
            }
            Expr::Call(ec) => {
                self.check_with_capacity_call(ec);
                self.check_normalized_alloc_call(expr);
                self.walk_expr_default(expr, ());
            }
            Expr::MethodCall(_) => {
                self.check_normalized_alloc_call(expr);
                self.walk_expr_default(expr, ());
            }
            _ => self.walk_expr_default(expr, ()),
        }
    }
}

pub(super) fn scan_ctor_unbounded_allocs(
    item_name: &str,
    fn_name: &str,
    sig: &syn::Signature,
    block: &Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let params = collect_param_idents(sig);
    if params.is_empty() {
        return;
    }
    let mut scanner = CtorAllocScanner {
        item_name,
        allow_direct_with_capacity: fn_name == "with_capacity",
        params: &params,
        bounded: ScopedBoundedSet::default(),
        macro_depth: 0,
        findings,
    };
    scanner.walk_block(block, ());
}
