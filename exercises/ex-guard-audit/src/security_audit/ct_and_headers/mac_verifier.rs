//! مدقّق الزمن الثابت لدوّال التحقق من MAC/HMAC/التوقيع (`mac_verifier_ct`).

use std::collections::HashMap;

use ex_guard_kit::ast::walker::WalkAction;
use ex_guard_kit::ast::{
    ItemWalkOptions, ParsedSource, ReachableEvent, alias_resolves_to, walk_expanded_items,
    walk_reachable_block,
};
use ex_guard_kit::shared::attrs_have_test_fn_attr;
use syn::{BinOp, Block, Expr, ImplItem, Item, Stmt, TraitItem};

use super::scan_helpers::block_is_pure_stub;
use crate::security_audit::SecurityAuditFinding;

const MAC_VERIFIER_PREFIXES: &[&str] = &[
    "verify_hmac",
    "verify_signature",
    "verify_mac",
    "verify_tag",
];

const CT_DELEGATE_METHODS: &[&str] = &[
    "ct_eq",
    "constant_time_eq",
    "verify_slice",
    "verify_mac",
    "verify_bytes",
    "verify_tag",
];

const CT_DELEGATE_FREE_FNS: &[&str] = &[
    "ct_eq",
    "constant_time_eq",
    "black_box",
    "verify_slice",
    "verify_mac",
];

fn is_mac_verifier_fn_name(name: &str) -> bool {
    MAC_VERIFIER_PREFIXES.iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
    })
}

#[derive(Default)]
struct MacVerifierSignals {
    has_short_circuit_eq: bool,
    has_ct_delegation: bool,
}

fn scan_mac_verifier_block(
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    sig: &mut MacVerifierSignals,
) {
    let _ = walk_reachable_block(block, 0, |ev, _| match ev {
        ReachableEvent::Stmt(Stmt::Item(item)) => {
            if matches!(item, Item::Const(_)) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        ReachableEvent::Expr(Expr::Binary(b)) => {
            if matches!(b.op, BinOp::Eq(_) | BinOp::Ne(_)) {
                sig.has_short_circuit_eq = true;
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::MethodCall(mc)) => {
            let m = mc.method.to_string();
            if CT_DELEGATE_METHODS.contains(&m.as_str()) {
                sig.has_ct_delegation = true;
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = ec.func.as_ref()
                && let Some(last) = ep.path.segments.last()
            {
                let name = last.ident.to_string();
                if CT_DELEGATE_FREE_FNS.contains(&name.as_str())
                    || alias_resolves_to(&name, "black_box", aliases)
                    || alias_resolves_to(&name, "ct_eq", aliases)
                    || alias_resolves_to(&name, "constant_time_eq", aliases)
                    || ep.path.segments.iter().any(|s| {
                        let sname = s.ident.to_string();
                        sname == "subtle" || sname == "ConstantTimeEq"
                    })
                {
                    sig.has_ct_delegation = true;
                }
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::Path(ep)) => {
            if ep
                .path
                .segments
                .iter()
                .any(|s| s.ident == "subtle" || s.ident == "ConstantTimeEq")
            {
                sig.has_ct_delegation = true;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}

fn check_mac_verifier_fn(
    name: String,
    line: usize,
    is_test: bool,
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if is_test || !is_mac_verifier_fn_name(&name) || block_is_pure_stub(block) {
        return;
    }
    let mut sig = MacVerifierSignals::default();
    scan_mac_verifier_block(block, aliases, &mut sig);
    if sig.has_short_circuit_eq && !sig.has_ct_delegation {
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
    }
}

/// يدقّق دوال التحقق من MAC/HMAC/التوقيع (`verify_hmac*`, `verify_signature*`, `verify_mac*`, `verify_tag*`)
/// لضمان عدم استخدام `==`/`!=` قصير الدائرة دون تفويض إلى مقارنة بالزمن الثابت.
#[must_use]
pub fn audit_mac_verifier_ct(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default(),
        &mut |item, ctx| match item {
            Item::Fn(f) => check_mac_verifier_fn(
                f.sig.ident.to_string(),
                f.sig.ident.span().start().line,
                attrs_have_test_fn_attr(&f.attrs),
                &f.block,
                ctx.aliases,
                &mut findings,
            ),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        check_mac_verifier_fn(
                            m.sig.ident.to_string(),
                            m.sig.ident.span().start().line,
                            attrs_have_test_fn_attr(&m.attrs),
                            &m.block,
                            ctx.aliases,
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
                        check_mac_verifier_fn(
                            m.sig.ident.to_string(),
                            m.sig.ident.span().start().line,
                            attrs_have_test_fn_attr(&m.attrs),
                            blk,
                            ctx.aliases,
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
