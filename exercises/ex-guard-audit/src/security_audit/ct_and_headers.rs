//! مدقّق دوال الزمن الثابت (`ct_eq*`, `ct_select*`, `ct_swap*`) وترويسات الهوية الخام في `FromRequestParts`.

mod closure_ct;
mod mac_verifier;
mod raw_headers;
mod scan_helpers;
#[cfg(feature = "cli")]
pub use mac_verifier::MAC_VERIFIER_CT_RULE;
pub use mac_verifier::audit_mac_verifier_ct;
#[cfg(feature = "cli")]
pub use raw_headers::FROM_REQUEST_PARTS_RAW_HEADERS_RULE;
pub use raw_headers::audit_from_request_parts_raw_headers;
use scan_helpers::{
    CtImports, ShadowFlags, block_is_pure_stub, call_is_black_box_path, expr_is_pure_literal,
    item_shadow_flags, pat_discards_value, walk_ct_use,
};
pub use scan_helpers::{is_ct_equality_helper_name, is_ct_select_swap_helper_name};

use std::collections::HashMap;

use syn::{Attribute, BinOp, Block, Expr, ImplItem, Item, Path, Stmt, TraitItem};

use super::SecurityAuditFinding;
use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    ItemWalkOptions, ReachableEvent, alias_resolves_to, pat_binds_ident, walk_expanded_items,
    walk_reachable_block,
};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, attrs_is_skipped_in_prod as is_skipped_prod_attrs, ident_eq_raw,
    ident_in_raw, unwrap_expr, with_stripped_ident,
};

// ---------------------------------------------------------------------------
// 2. Constant-time helper guardrails
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CtBodySignals {
    is_stub: bool,
    local_shadows: ShadowFlags,
    has_abs_std_or_core_black_box: bool,
    has_std_hint_black_box: bool,
    has_core_hint_black_box: bool,
    has_hint_black_box: bool,
    has_bare_black_box: bool,
    has_subtle_ct_eq_path: bool,
    has_method_ct_eq: bool,
    has_subtle_select_path: bool,
    has_conditional_select_call: bool,
    has_xor: bool,
    direct_ct_calls: Vec<&'static str>,
}

fn scan_ct_block(block: &Block, aliases: &HashMap<String, Vec<String>>, sig: &mut CtBodySignals) {
    let _ = walk_reachable_block(block, 0, |ev, _| match ev {
        // Do NOT descend into nested `fn` bodies so a compliant nested fn cannot hide an unhardened
        // outer helper, but detect local items that shadow `black_box`/`std`/`core`/`hint` and allow `Item::Const`
        // so `walk_reachable_block` binds local const booleans.
        ReachableEvent::Stmt(Stmt::Item(item)) => {
            if is_skipped_prod_attrs(ex_ast_core::shared::item_attrs(item)) {
                return WalkAction::SkipChildren;
            }
            sig.local_shadows.merge(item_shadow_flags(item));
            if matches!(item, Item::Const(_)) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        ReachableEvent::Stmt(Stmt::Local(loc)) => {
            if is_skipped_prod_attrs(&loc.attrs) {
                return WalkAction::SkipChildren;
            }
            if pat_binds_ident(&loc.pat, "black_box") {
                sig.local_shadows.black_box = true;
            }
            if pat_discards_value(&loc.pat)
                && let Some(init) = &loc.init
                && let Expr::Call(c) = unwrap_expr(&init.expr)
                && let Expr::Path(ep) = unwrap_expr(&c.func)
                && call_is_black_box_path(&ep.path, aliases)
            {
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        ReachableEvent::Stmt(Stmt::Expr(expr, Some(_))) => {
            if let Expr::Call(c) = unwrap_expr(expr)
                && let Expr::Path(ep) = unwrap_expr(&c.func)
                && call_is_black_box_path(&ep.path, aliases)
            {
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        ReachableEvent::Stmt(Stmt::Macro(sm)) => {
            if is_skipped_prod_attrs(&sm.attrs) {
                WalkAction::SkipChildren
            } else {
                WalkAction::Continue
            }
        }
        ReachableEvent::Expr(Expr::Binary(b)) => {
            if matches!(b.op, BinOp::BitXor(_) | BinOp::BitXorAssign(_)) {
                sig.has_xor = true;
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::Call(c)) => {
            if let Expr::Path(ep) = unwrap_expr(&c.func) {
                classify_ct_call(c, &ep.path, aliases, sig);
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::MethodCall(mc)) => {
            with_stripped_ident(&mc.method, |mname| {
                if mname == "ct_eq" {
                    sig.has_method_ct_eq = true;
                } else if mname == "conditional_select" || mname == "conditional_swap" {
                    sig.has_conditional_select_call = true;
                }
            });
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::Path(ep)) => {
            let segs = &ep.path.segments;
            if segs.len() >= 2 && ident_eq_raw(&segs[0].ident, "subtle") {
                if ident_eq_raw(&segs[1].ident, "ConstantTimeEq") {
                    sig.has_subtle_ct_eq_path = true;
                } else if ident_eq_raw(&segs[1].ident, "ConditionallySelectable")
                    || segs.last().is_some_and(|l| {
                        ident_in_raw(&l.ident, &["conditional_select", "conditional_swap"])
                    })
                {
                    sig.has_subtle_select_path = true;
                }
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}

fn classify_ct_call(
    call: &syn::ExprCall,
    path: &Path,
    aliases: &HashMap<String, Vec<String>>,
    sig: &mut CtBodySignals,
) {
    let segs = &path.segments;
    let len = segs.len();
    let has_non_literal_arg =
        call.args.len() == 1 && call.args.first().is_some_and(|a| !expr_is_pure_literal(a));
    if has_non_literal_arg {
        let mut rev = segs.iter().rev();
        let last = rev.next();
        let prev = rev.next();
        let prev2 = rev.next();
        if let (Some(s_last), Some(s_prev), Some(s_prev2)) = (last, prev, prev2)
            && ident_in_raw(&s_prev2.ident, &["std", "core"])
            && ident_eq_raw(&s_prev.ident, "hint")
            && ident_eq_raw(&s_last.ident, "black_box")
        {
            if path.leading_colon.is_some() && len == 3 {
                sig.has_abs_std_or_core_black_box = true;
            } else if ident_eq_raw(&s_prev2.ident, "std") {
                sig.has_std_hint_black_box = true;
            } else {
                sig.has_core_hint_black_box = true;
            }
        } else if len == 2
            && let (Some(s_last), Some(s_prev)) = (last, prev)
            && with_stripped_ident(&s_prev.ident, |s| {
                s == "hint" || alias_resolves_to(s, "hint", aliases)
            })
            && ident_eq_raw(&s_last.ident, "black_box")
        {
            sig.has_hint_black_box = true;
        } else if len == 1
            && let Some(s_last) = last
            && with_stripped_ident(&s_last.ident, |s| {
                s == "black_box" || alias_resolves_to(s, "black_box", aliases)
            })
        {
            sig.has_bare_black_box = true;
        }
    }

    if let Some(last) = segs.last() {
        with_stripped_ident(&last.ident, |last_str| {
            if last_str == "conditional_select" || last_str == "conditional_swap" {
                sig.has_conditional_select_call = true;
                if segs
                    .first()
                    .is_some_and(|s| ident_eq_raw(&s.ident, "subtle"))
                {
                    sig.has_subtle_select_path = true;
                }
            }
            if len == 1
                || (len == 2 && segs.first().is_some_and(|s| ident_eq_raw(&s.ident, "self")))
            {
                if last_str == "ct_eq" {
                    sig.direct_ct_calls.push("ct_eq");
                } else if last_str == "constant_time_eq" {
                    sig.direct_ct_calls.push("constant_time_eq");
                }
            }
        });
    }
}

fn signals_use_valid_black_box(sig: &CtBodySignals, imports: &CtImports) -> bool {
    let std_valid =
        sig.has_std_hint_black_box && !imports.std_shadowed && !sig.local_shadows.std_mod;
    let core_valid =
        sig.has_core_hint_black_box && !imports.core_shadowed && !sig.local_shadows.core_mod;
    let hint_valid = imports.hint_mod
        && sig.has_hint_black_box
        && !imports.hint_shadowed
        && !sig.local_shadows.hint_mod;
    let bare_valid = imports.black_box
        && sig.has_bare_black_box
        && !imports.black_box_shadowed
        && !sig.local_shadows.black_box;
    sig.has_abs_std_or_core_black_box || std_valid || core_valid || hint_valid || bare_valid
}

#[allow(clippy::too_many_arguments)]
fn check_ct_fn(
    name: &str,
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
    let is_ct_eq = is_ct_equality_helper_name(name);
    let is_ct_select = is_ct_select_swap_helper_name(name);
    if !is_ct_eq && !is_ct_select {
        return;
    }

    if block_is_pure_stub(block) {
        return;
    }
    let mut sig = CtBodySignals::default();
    scan_ct_block(block, aliases, &mut sig);
    if sig.is_stub {
        return;
    }

    let uses_black_box = signals_use_valid_black_box(&sig, imports);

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
                audit: "ct_helpers",
                kind: "ct_eq_unhardened",
                line,
                item_name: name.to_owned(),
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
                audit: "ct_helpers",
                kind: "ct_select_unhardened",
                line,
                item_name: name.to_owned(),
                detail,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_ct_item_fn(
    ident: &syn::Ident,
    attrs: &[Attribute],
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    imports: &CtImports,
    ct_eq_count: usize,
    constant_time_eq_count: usize,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let is_test = attrs_have_test_fn_attr(attrs);
    with_stripped_ident(ident, |name| {
        check_ct_fn(
            name,
            ident.span().start().line,
            is_test,
            block,
            aliases,
            imports,
            ct_eq_count,
            constant_time_eq_count,
            findings,
        );
    });
    if !is_test {
        closure_ct::check_ct_closures_in_block(block, aliases, imports, findings);
    }
}

/// يدقّق دوال الزمن الثابت (`ct_eq*`, `constant_time_eq`, `ct_select*`, `ct_swap*`, `ct_lookup*`).
#[must_use]
pub fn audit_constant_time_helpers(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut imports = CtImports::default();
    let mut ct_eq_count = 0usize;
    let mut constant_time_eq_count = 0usize;
    let walk_opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);

    let mut count_fn = |ident: &syn::Ident, attrs: &[Attribute]| {
        if !attrs_have_test_fn_attr(attrs) {
            if ex_ast_core::shared::ident_eq_raw(ident, "ct_eq") {
                ct_eq_count += 1;
            } else if ex_ast_core::shared::ident_eq_raw(ident, "constant_time_eq") {
                constant_time_eq_count += 1;
            }
        }
    };

    walk_expanded_items(parsed, walk_opts, &mut |item, _ctx| match item {
        Item::Use(u) => walk_ct_use(&u.tree, &mut Vec::new(), &mut imports),
        Item::Fn(f) => {
            if ex_ast_core::shared::ident_eq_raw(&f.sig.ident, "black_box") {
                imports.black_box_shadowed = true;
            }
            count_fn(&f.sig.ident, &f.attrs);
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    count_fn(&m.sig.ident, &m.attrs);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && m.default.is_some()
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    count_fn(&m.sig.ident, &m.attrs);
                }
            }
        }
        other => {
            let sf = item_shadow_flags(other);
            imports.black_box_shadowed |= sf.black_box;
            imports.std_shadowed |= sf.std_mod;
            imports.core_shadowed |= sf.core_mod;
            imports.hint_shadowed |= sf.hint_mod;
        }
    });

    let mut findings = Vec::new();
    walk_expanded_items(parsed, walk_opts, &mut |item, ctx| match item {
        Item::Fn(f) => check_ct_item_fn(
            &f.sig.ident,
            &f.attrs,
            &f.block,
            ctx.aliases,
            &imports,
            ct_eq_count,
            constant_time_eq_count,
            &mut findings,
        ),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_ct_item_fn(
                        &m.sig.ident,
                        &m.attrs,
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
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_ct_item_fn(
                        &m.sig.ident,
                        &m.attrs,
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
    });
    findings
}

/// قاعدة تمرير سياقيّة موحّدة لفحص دوال الزمن الثابت (`ct_eq*`, `ct_select*`, `ct_swap*`).
#[cfg(feature = "cli")]
pub const CONSTANT_TIME_HELPERS_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_constant_time_helpers,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
