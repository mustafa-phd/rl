//! مدقّق الزمن الثابت لدوّال التحقق من MAC/HMAC/التوقيع (`mac_verifier_ct`).

use std::collections::HashSet;

use ex_ast_core::ast::symbol_resolver::parsed_shadows_value_or_type;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, collect_pat_idents,
    has_reachable_short_circuit_on_tainted_bindings_with_source, walk_expanded_items,
};
use ex_ast_core::shared::{attrs_have_test_fn_attr, strip_raw_ident, unwrap_expr_parens_groups};
use syn::{Attribute, BinOp, Block, Expr, FnArg, ImplItem, Item, Signature, Stmt, TraitItem};

use super::scan_helpers::block_is_pure_stub;
use crate::security_audit::SecurityAuditFinding;

const MAC_VERIFIER_PREFIXES: &[&str] = &[
    "verify_hmac",
    "verify_signature",
    "verify_mac",
    "verify_tag",
];

const SAFE_CT_CALLS: &[&str] = &[
    "ct_eq",
    "constant_time_eq",
    "constant_time_eq_choice",
    "verify_slice",
    "verify_mac",
    "verify_bytes",
    "verify_tag",
];

fn expr_is_ct_cmp_result(expr: &Expr, ct_calls: &[&str], ct_locals: &HashSet<String>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Unary(eu) => expr_is_ct_cmp_result(&eu.expr, ct_calls, ct_locals),
        Expr::Reference(er) => expr_is_ct_cmp_result(&er.expr, ct_calls, ct_locals),
        Expr::Cast(ec) => expr_is_ct_cmp_result(&ec.expr, ct_calls, ct_locals),
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| ct_locals.contains(&strip_raw_ident(id))),
        Expr::Call(ec) => {
            let direct = matches!(
                unwrap_expr_parens_groups(&ec.func),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                    let name = strip_raw_ident(&s.ident);
                    ct_calls.contains(&name.as_str())
                })
            );
            direct
                || ec
                    .args
                    .iter()
                    .any(|a| expr_is_ct_cmp_result(a, ct_calls, ct_locals))
        }
        Expr::MethodCall(mc) => {
            let m = strip_raw_ident(&mc.method);
            ct_calls.contains(&m.as_str())
                || (matches!(m.as_str(), "into" | "unwrap_u8" | "is_ok")
                    && expr_is_ct_cmp_result(&mc.receiver, ct_calls, ct_locals))
        }
        Expr::Binary(eb)
            if matches!(
                eb.op,
                BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::And(_) | BinOp::Or(_)
            ) =>
        {
            expr_is_ct_cmp_result(&eb.left, ct_calls, ct_locals)
                || expr_is_ct_cmp_result(&eb.right, ct_calls, ct_locals)
        }
        Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_is_ct_cmp_result(e, ct_calls, ct_locals),
            _ => false,
        }),
        _ => false,
    }
}

fn expr_has_ct_short_circuit(expr: &Expr, ct_calls: &[&str], ct_locals: &HashSet<String>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Binary(eb) => {
            if matches!(eb.op, BinOp::And(_) | BinOp::Or(_))
                && expr_is_ct_cmp_result(&eb.left, ct_calls, ct_locals)
                && expr_is_ct_cmp_result(&eb.right, ct_calls, ct_locals)
            {
                return true;
            }
            expr_has_ct_short_circuit(&eb.left, ct_calls, ct_locals)
                || expr_has_ct_short_circuit(&eb.right, ct_calls, ct_locals)
        }
        Expr::Unary(eu) => expr_has_ct_short_circuit(&eu.expr, ct_calls, ct_locals),
        Expr::Reference(er) => expr_has_ct_short_circuit(&er.expr, ct_calls, ct_locals),
        Expr::Cast(ec) => expr_has_ct_short_circuit(&ec.expr, ct_calls, ct_locals),
        Expr::Return(er) => er
            .expr
            .as_deref()
            .is_some_and(|e| expr_has_ct_short_circuit(e, ct_calls, ct_locals)),
        Expr::Block(eb) => block_has_ct_short_circuit(&eb.block, ct_calls, ct_locals),
        Expr::If(ei) => {
            if matches!(
                unwrap_expr_parens_groups(&ei.cond),
                Expr::Lit(syn::ExprLit { lit: syn::Lit::Bool(b), .. }) if !b.value
            ) {
                return ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_ct_short_circuit(e, ct_calls, ct_locals));
            }
            expr_has_ct_short_circuit(&ei.cond, ct_calls, ct_locals)
                || block_has_ct_short_circuit(&ei.then_branch, ct_calls, ct_locals)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_ct_short_circuit(e, ct_calls, ct_locals))
        }
        Expr::Match(em) => {
            expr_has_ct_short_circuit(&em.expr, ct_calls, ct_locals)
                || em.arms.iter().any(|arm| {
                    arm.guard
                        .as_ref()
                        .is_some_and(|(_, g)| expr_has_ct_short_circuit(g, ct_calls, ct_locals))
                        || expr_has_ct_short_circuit(&arm.body, ct_calls, ct_locals)
                })
        }
        Expr::Call(ec) => ec
            .args
            .iter()
            .any(|a| expr_has_ct_short_circuit(a, ct_calls, ct_locals)),
        Expr::MethodCall(mc) => {
            expr_has_ct_short_circuit(&mc.receiver, ct_calls, ct_locals)
                || mc
                    .args
                    .iter()
                    .any(|a| expr_has_ct_short_circuit(a, ct_calls, ct_locals))
        }
        _ => false,
    }
}

fn block_has_ct_short_circuit(
    block: &Block,
    ct_calls: &[&str],
    outer_locals: &HashSet<String>,
) -> bool {
    let mut locals = outer_locals.clone();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    if expr_has_ct_short_circuit(&init.expr, ct_calls, &locals)
                        || init
                            .diverge
                            .as_ref()
                            .is_some_and(|(_, d)| expr_has_ct_short_circuit(d, ct_calls, &locals))
                    {
                        return true;
                    }
                    let mut idents = Vec::new();
                    collect_pat_idents(&loc.pat, &mut idents);
                    if expr_is_ct_cmp_result(&init.expr, ct_calls, &locals) {
                        locals.extend(idents);
                    } else {
                        for id in idents {
                            locals.remove(&id);
                        }
                    }
                }
            }
            Stmt::Expr(expr, _) if expr_has_ct_short_circuit(expr, ct_calls, &locals) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_mac_verifier_fn_name(name: &str) -> bool {
    MAC_VERIFIER_PREFIXES.iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
    })
}

fn is_non_secret_time_or_meta_ident(ident: &str) -> bool {
    ex_ast_core::secret_taxonomy::is_non_secret_metadata_or_public_field(ident)
        || ident.eq_ignore_ascii_case("now")
        || ident.split('_').any(|seg| {
            seg.eq_ignore_ascii_case("now")
                || seg.eq_ignore_ascii_case("unix")
                || seg.eq_ignore_ascii_case("epoch")
        })
}

fn collect_sig_seed_idents(sig: &Signature) -> Vec<String> {
    let mut seeds = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(_) => {
                if !seeds.iter().any(|s| s == "self") {
                    seeds.push("self".to_string());
                }
            }
            FnArg::Typed(pat_ty) => {
                let mut param_idents = Vec::new();
                collect_pat_idents(&pat_ty.pat, &mut param_idents);
                for id in param_idents {
                    if !is_non_secret_time_or_meta_ident(&id) {
                        seeds.push(id);
                    }
                }
            }
        }
    }
    seeds
}

fn check_mac_verifier_fn(
    sig: &Signature,
    attrs: &[Attribute],
    block: &Block,
    parsed: &ParsedSource,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let name = strip_raw_ident(&sig.ident);
    if attrs_have_test_fn_attr(attrs)
        || !is_mac_verifier_fn_name(&name)
        || block_is_pure_stub(block)
    {
        return;
    }
    let seeds = collect_sig_seed_idents(sig);
    let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
    let unshadowed_ct_calls: Vec<&str> = SAFE_CT_CALLS
        .iter()
        .copied()
        .filter(|&c| !parsed_shadows_value_or_type(parsed, c))
        .collect();
    if has_reachable_short_circuit_on_tainted_bindings_with_source(
        block,
        Some(parsed),
        &seed_refs,
        &[],
        &[],
        &unshadowed_ct_calls,
    ) {
        let line = sig.ident.span().start().line;
        let detail = format!(
            "mac-verifier-ct lint: `{name}` compares MAC/signature with short-circuiting `==`/`!=` without constant-time delegation (`ct_eq` / `subtle::ConstantTimeEq` / `verify_slice`)"
        );
        findings.push(SecurityAuditFinding {
            audit: "mac_verifier_ct",
            kind: "mac_verifier_short_circuit_eq",
            line,
            item_name: name,
            detail,
        });
    } else if block_has_ct_short_circuit(block, &unshadowed_ct_calls, &HashSet::new()) {
        let line = sig.ident.span().start().line;
        let detail = format!(
            "mac-verifier-ct lint: `{name}` combines two constant-time equality checks with short-circuiting `&&`/`||`; combine `subtle::Choice` values with bitwise `&`/`|` (e.g. `constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d)`)"
        );
        findings.push(SecurityAuditFinding {
            audit: "mac_verifier_ct",
            kind: "mac_verifier_short_circuit_ct",
            line,
            item_name: name,
            detail,
        });
    }
}

/// يدقّق دوال التحقق من MAC/HMAC/التوقيع (`verify_hmac*`, `verify_signature*`, `verify_mac*`, `verify_tag*`)
/// لضمان عدم استخدام مقارنات قصيرة الدائرة على المعاملات دون تفويض إلى مقارنة بالزمن الثابت.
#[must_use]
pub fn audit_mac_verifier_ct(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_mac_verifier_ct_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_mac_verifier_ct`].
#[must_use]
pub fn audit_mac_verifier_ct_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Fn(f) => check_mac_verifier_fn(&f.sig, &f.attrs, &f.block, parsed, &mut findings),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_mac_verifier_fn(&m.sig, &m.attrs, &m.block, parsed, &mut findings);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(blk) = &m.default
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_mac_verifier_fn(&m.sig, &m.attrs, blk, parsed, &mut findings);
                }
            }
        }
        _ => {}
    });
    findings
}
