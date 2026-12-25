//! مدقّق دوال الزمن الثابت (`ct_eq*`, `ct_select*`, `ct_swap*`) وترويسات الهوية الخام في `FromRequestParts`.

mod scan_helpers;
use scan_helpers::{CtImports, block_is_pure_stub, item_shadows_black_box, walk_ct_use};

use std::collections::{HashMap, HashSet};

use syn::{Attribute, BinOp, Block, Expr, ImplItem, Item, Path, Stmt, TraitItem};

use super::{SecurityAuditFinding, impl_is_from_request_parts, visit_impls};
use ex_guard_kit::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_block_prunable, walk_expr_prod_prunable,
};
use ex_guard_kit::ast::{
    ConstBoolScope, ItemWalkOptions, ParsedSource, alias_resolves_to, bind_local_const_bool,
    expr_const_bool_in, expr_const_val_in, pat_binds_ident, pat_matches_const_val,
    walk_expanded_items,
};
use ex_guard_kit::shared::{attrs_have_test_fn_attr, last_type_ident};

// ---------------------------------------------------------------------------
// 2. Constant-time helper guardrails
// ---------------------------------------------------------------------------

/// يتحقق من مطابقة اسم الدالة لمساعدات المساواة بالزمن الثابت.
#[must_use]
pub fn is_ct_equality_helper_name(name: &str) -> bool {
    if name == "ct_eq" || name == "constant_time_eq" || name == "verify_pinned_fingerprint" {
        return true;
    }
    if name.starts_with("ct_eq_") {
        return true;
    }
    if let Some((_, tail)) = name.split_once('_')
        && !tail.is_empty()
        && is_ct_equality_helper_name(tail)
    {
        return true;
    }
    false
}

/// يتحقق من مطابقة اسم الدالة لمساعدات الانتقاء/التبديل بالزمن الثابت.
#[must_use]
pub fn is_ct_select_swap_helper_name(name: &str) -> bool {
    if name == "array_index_mask_nospec" {
        return true;
    }
    matches!(name, "ct_select" | "ct_swap" | "ct_lookup")
        || name.starts_with("ct_select_")
        || name.starts_with("ct_swap_")
        || name.starts_with("ct_lookup_")
}

#[derive(Default)]
struct CtBodySignals {
    is_stub: bool,
    local_black_box_shadowed: bool,
    has_std_hint_black_box: bool,
    has_hint_black_box: bool,
    has_bare_black_box: bool,
    has_subtle_ct_eq_path: bool,
    has_method_ct_eq: bool,
    has_subtle_select_path: bool,
    has_conditional_select_call: bool,
    has_xor: bool,
    direct_ct_calls: Vec<&'static str>,
}

fn handle_ct_event(
    ev: AstEvent<'_>,
    aliases: &HashMap<String, Vec<String>>,
    const_bools: &mut ConstBoolScope,
    sig: &mut CtBodySignals,
) -> WalkAction {
    match ev {
        // Do NOT descend into nested `fn` bodies so a compliant nested fn cannot hide an unhardened outer helper,
        // but detect local items that shadow `black_box`.
        AstEvent::Stmt(Stmt::Item(item)) => {
            if item_shadows_black_box(item) {
                sig.local_black_box_shadowed = true;
            }
            WalkAction::SkipChildren
        }
        AstEvent::Local(loc) => {
            if pat_binds_ident(&loc.pat, "black_box") {
                sig.local_black_box_shadowed = true;
            }
            if let Some(init) = &loc.init {
                scan_ct_expr(&init.expr, aliases, const_bools, sig);
                if let Some((_, diverge)) = &init.diverge {
                    scan_ct_expr(diverge, aliases, const_bools, sig);
                }
            }
            bind_local_const_bool(
                const_bools,
                &loc.pat,
                loc.init.as_ref().map(|i| i.expr.as_ref()),
            );
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::If(eif)) => {
            scan_ct_expr(&eif.cond, aliases, const_bools, sig);
            match expr_const_bool_in(&eif.cond, const_bools) {
                Some(true) => scan_ct_block(&eif.then_branch, aliases, const_bools, sig),
                Some(false) => {
                    if let Some((_, eb)) = &eif.else_branch {
                        scan_ct_expr(eb, aliases, const_bools, sig);
                    }
                }
                None => {
                    scan_ct_block(&eif.then_branch, aliases, const_bools, sig);
                    if let Some((_, eb)) = &eif.else_branch {
                        scan_ct_expr(eb, aliases, const_bools, sig);
                    }
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::While(ew)) => {
            scan_ct_expr(&ew.cond, aliases, const_bools, sig);
            if expr_const_bool_in(&ew.cond, const_bools) != Some(false) {
                scan_ct_block(&ew.body, aliases, const_bools, sig);
            }
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::Match(em)) => {
            scan_ct_expr(&em.expr, aliases, const_bools, sig);
            let scrutinee_val = expr_const_val_in(&em.expr, const_bools);
            for arm in &em.arms {
                if let Some(ref sv) = scrutinee_val
                    && pat_matches_const_val(&arm.pat, sv) == Some(false)
                {
                    continue;
                }
                if let Some((_, guard)) = &arm.guard {
                    scan_ct_expr(guard, aliases, const_bools, sig);
                    if expr_const_bool_in(guard, const_bools) == Some(false) {
                        continue;
                    }
                }
                scan_ct_expr(&arm.body, aliases, const_bools, sig);
                if let Some(ref sv) = scrutinee_val
                    && arm.guard.is_none()
                    && pat_matches_const_val(&arm.pat, sv) == Some(true)
                {
                    break;
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::ExprBinary(b) => {
            if matches!(b.op, BinOp::BitXor(_) | BinOp::BitXorAssign(_)) {
                sig.has_xor = true;
            }
            WalkAction::Continue
        }
        AstEvent::ExprCall(c) => {
            if let Expr::Path(ep) = c.func.as_ref() {
                classify_ct_call_path(&ep.path, aliases, sig);
            }
            WalkAction::Continue
        }
        AstEvent::ExprMethodCall(mc) => {
            let mname = mc.method.to_string();
            if mname == "ct_eq" {
                sig.has_method_ct_eq = true;
            } else if mname == "conditional_select" || mname == "conditional_swap" {
                sig.has_conditional_select_call = true;
            }
            WalkAction::Continue
        }
        AstEvent::ExprPath(ep) => {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if segs.len() >= 2 && segs[0] == "subtle" {
                if segs[1] == "ConstantTimeEq" {
                    sig.has_subtle_ct_eq_path = true;
                } else if segs[1] == "ConditionallySelectable"
                    || segs
                        .last()
                        .is_some_and(|l| l == "conditional_select" || l == "conditional_swap")
                {
                    sig.has_subtle_select_path = true;
                }
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    }
}

fn scan_ct_block(
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    const_bools: &mut ConstBoolScope,
    sig: &mut CtBodySignals,
) {
    let cp = const_bools.enter_scope();
    let _ = walk_block_prod_prunable(block, true, |ev, _| {
        handle_ct_event(ev, aliases, const_bools, sig)
    });
    const_bools.leave_scope(cp);
}

fn scan_ct_expr(
    expr: &Expr,
    aliases: &HashMap<String, Vec<String>>,
    const_bools: &mut ConstBoolScope,
    sig: &mut CtBodySignals,
) {
    let cp = const_bools.enter_scope();
    let _ = walk_expr_prod_prunable(expr, true, |ev, _| {
        handle_ct_event(ev, aliases, const_bools, sig)
    });
    const_bools.leave_scope(cp);
}

fn classify_ct_call_path(
    path: &Path,
    aliases: &HashMap<String, Vec<String>>,
    sig: &mut CtBodySignals,
) {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if segs.len() >= 3
        && matches!(segs[segs.len() - 3].as_str(), "std" | "core")
        && segs[segs.len() - 2] == "hint"
        && segs[segs.len() - 1] == "black_box"
    {
        sig.has_std_hint_black_box = true;
    } else if segs.len() == 2
        && (segs[0] == "hint" || alias_resolves_to(&segs[0], "hint", aliases))
        && segs[1] == "black_box"
    {
        sig.has_hint_black_box = true;
    } else if segs.len() == 1
        && (segs[0] == "black_box" || alias_resolves_to(&segs[0], "black_box", aliases))
    {
        sig.has_bare_black_box = true;
    }

    if let Some(last) = segs.last() {
        if last == "conditional_select" || last == "conditional_swap" {
            sig.has_conditional_select_call = true;
            if segs.first().map(String::as_str) == Some("subtle") {
                sig.has_subtle_select_path = true;
            }
        }
        if segs.len() == 1 || (segs.len() == 2 && segs[0] == "self") {
            if last == "ct_eq" {
                sig.direct_ct_calls.push("ct_eq");
            } else if last == "constant_time_eq" {
                sig.direct_ct_calls.push("constant_time_eq");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_ct_fn(
    name: String,
    line: usize,
    is_test: bool,
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    imports: &CtImports,
    ct_eq_count: usize,
    constant_time_eq_count: usize,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if is_test {
        return;
    }
    let is_ct_eq = is_ct_equality_helper_name(&name);
    let is_ct_select = is_ct_select_swap_helper_name(&name);
    if !is_ct_eq && !is_ct_select {
        return;
    }

    if block_is_pure_stub(block) {
        return;
    }
    let mut sig = CtBodySignals::default();
    let mut const_bools = ConstBoolScope::new();
    scan_ct_block(block, aliases, &mut const_bools, &mut sig);
    if sig.is_stub {
        return;
    }

    let bare_black_box_valid =
        imports.black_box && !imports.black_box_shadowed && !sig.local_black_box_shadowed;
    let uses_black_box = sig.has_std_hint_black_box
        || (imports.hint_mod && sig.has_hint_black_box)
        || (bare_black_box_valid && sig.has_bare_black_box);

    if is_ct_eq {
        let uses_subtle =
            sig.has_subtle_ct_eq_path || (imports.subtle_ct_eq && sig.has_method_ct_eq);
        let delegates = !sig.has_xor
            && sig.direct_ct_calls.iter().any(|&target| {
                let count = if target == "ct_eq" {
                    ct_eq_count
                } else {
                    constant_time_eq_count
                };
                (target != name && count >= 1) || (target == name && count >= 2)
            });
        if !(uses_black_box || uses_subtle || delegates) {
            let detail = format!(
                "security-drift lint: constant-time helper `fn {name}` must use `std::hint::black_box` (Lesson 9.2 pattern) or `subtle::ConstantTimeEq`"
            );
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "ct_eq_unhardened",
                line,
                item_name: name,
                detail,
            });
        }
    } else {
        let uses_subtle_select = sig.has_subtle_select_path
            || (imports.subtle_select && sig.has_conditional_select_call);
        if !(uses_black_box || uses_subtle_select) {
            let detail = format!(
                "security-drift lint: constant-time helper `fn {name}` must use `std::hint::black_box` (Lesson 9.2 pattern) or `subtle::ConditionallySelectable`"
            );
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "ct_select_unhardened",
                line,
                item_name: name,
                detail,
            });
        }
    }
}

/// يدقّق دوال الزمن الثابت (`ct_eq*`, `constant_time_eq`, `ct_select*`, `ct_swap*`, `ct_lookup*`).
#[must_use]
pub fn audit_constant_time_helpers(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut imports = CtImports::default();
    let mut ct_eq_count = 0usize;
    let mut constant_time_eq_count = 0usize;

    let count_fn = |ident: &syn::Ident,
                    attrs: &[Attribute],
                    ct_eq_count: &mut usize,
                    constant_time_eq_count: &mut usize| {
        if !attrs_have_test_fn_attr(attrs) {
            if ident == "ct_eq" {
                *ct_eq_count += 1;
            } else if ident == "constant_time_eq" {
                *constant_time_eq_count += 1;
            }
        }
    };

    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, _ctx| match item {
            Item::Use(u) => walk_ct_use(&u.tree, &mut Vec::new(), &mut imports),
            Item::Fn(f) => {
                if f.sig.ident == "black_box" {
                    imports.black_box_shadowed = true;
                }
                count_fn(
                    &f.sig.ident,
                    &f.attrs,
                    &mut ct_eq_count,
                    &mut constant_time_eq_count,
                );
            }
            other if item_shadows_black_box(other) => {
                imports.black_box_shadowed = true;
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        count_fn(
                            &m.sig.ident,
                            &m.attrs,
                            &mut ct_eq_count,
                            &mut constant_time_eq_count,
                        );
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && m.default.is_some()
                    {
                        count_fn(
                            &m.sig.ident,
                            &m.attrs,
                            &mut ct_eq_count,
                            &mut constant_time_eq_count,
                        );
                    }
                }
            }
            _ => {}
        },
    );

    let mut findings = Vec::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, ctx| match item {
            Item::Fn(f) => check_ct_fn(
                f.sig.ident.to_string(),
                f.sig.ident.span().start().line,
                attrs_have_test_fn_attr(&f.attrs),
                &f.block,
                ctx.aliases,
                &imports,
                ct_eq_count,
                constant_time_eq_count,
                &mut findings,
            ),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        check_ct_fn(
                            m.sig.ident.to_string(),
                            m.sig.ident.span().start().line,
                            attrs_have_test_fn_attr(&m.attrs),
                            &m.block,
                            ctx.aliases,
                            &imports,
                            ct_eq_count,
                            constant_time_eq_count,
                            &mut findings,
                        );
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        check_ct_fn(
                            m.sig.ident.to_string(),
                            m.sig.ident.span().start().line,
                            attrs_have_test_fn_attr(&m.attrs),
                            blk,
                            ctx.aliases,
                            &imports,
                            ct_eq_count,
                            constant_time_eq_count,
                            &mut findings,
                        );
                    }
                }
            }
            _ => {}
        },
    );
    findings
}

// ---------------------------------------------------------------------------
// 6. `impl FromRequestParts` trusting raw identity headers
// ---------------------------------------------------------------------------

const RAW_IDENTITY_HEADERS: &[&str] = &["x-user-id", "x-tenant-id", "x-role"];

/// يرفض كتل `impl FromRequestParts` التي تقرأ ترويسات هوية خام دون استدعاء `Actor::authenticate`/`AuthIssuer`.
#[must_use]
pub fn audit_from_request_parts_raw_headers(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    visit_impls(parsed, &mut |imp, ctx| {
        if !impl_is_from_request_parts(imp, ctx.aliases) {
            return;
        }
        let Some(extractor_ident) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let extractor_name = extractor_ident.to_string();
        let mut found_headers: HashSet<&'static str> = HashSet::new();
        let mut has_auth_call = false;
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii {
                scan_from_request_parts_block(
                    &m.block,
                    ctx.aliases,
                    &mut found_headers,
                    &mut has_auth_call,
                );
            }
        }
        if !found_headers.is_empty() && !has_auth_call {
            let mut sorted: Vec<&str> = found_headers.into_iter().collect();
            sorted.sort_unstable();
            let headers_str = sorted
                .iter()
                .map(|h| format!("`{h}`"))
                .collect::<Vec<_>>()
                .join(", ");
            let detail = format!(
                "security-drift lint: `impl FromRequestParts` for `{extractor_name}` trusts raw identity header(s) ({headers_str}) without calling `Actor::authenticate` / `Actor::authenticate_at` / `AuthIssuer` verification"
            );
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "from_request_parts_raw_header",
                line: imp.impl_token.span.start().line,
                item_name: extractor_name,
                detail,
            });
        }
    });
    findings
}

fn scan_from_request_parts_block(
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    found_headers: &mut HashSet<&'static str>,
    has_auth_call: &mut bool,
) {
    let _ = walk_block_prunable(block, false, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::Macro(m)
            if m.path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "stringify") =>
        {
            WalkAction::SkipChildren
        }
        AstEvent::LitStr(ls) => {
            let val = ls.value();
            for &hdr in RAW_IDENTITY_HEADERS {
                if super::contains_ascii_case_insensitive(&val, hdr) {
                    found_headers.insert(hdr);
                }
            }
            WalkAction::Continue
        }
        AstEvent::TokenTrees(trees) => {
            for tt in trees {
                if let proc_macro2::TokenTree::Literal(lit) = tt {
                    let text = lit.to_string();
                    for &hdr in RAW_IDENTITY_HEADERS {
                        if super::contains_ascii_case_insensitive(&text, hdr) {
                            found_headers.insert(hdr);
                        }
                    }
                }
            }
            WalkAction::Continue
        }
        AstEvent::ExprPath(ep) => {
            let len = ep.path.segments.len();
            if len >= 2 {
                let prev = ep.path.segments[len - 2].ident.to_string();
                let last = &ep.path.segments[len - 1].ident;
                let is_actor = prev == "Actor" || alias_resolves_to(&prev, "Actor", aliases);
                let is_issuer = ep.path.segments.iter().any(|s| {
                    let name = s.ident.to_string();
                    name == "AuthIssuer" || alias_resolves_to(&name, "AuthIssuer", aliases)
                });
                if (is_actor && (last == "authenticate" || last == "authenticate_at")) || is_issuer
                {
                    *has_auth_call = true;
                }
            }
            WalkAction::Continue
        }
        AstEvent::ExprMethodCall(mc) => {
            if mc.method == "authenticate" || mc.method == "authenticate_at" {
                *has_auth_call = true;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}
