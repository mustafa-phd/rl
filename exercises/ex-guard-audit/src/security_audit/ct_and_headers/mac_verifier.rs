//! مدقّق الزمن الثابت لدوّال التحقق من MAC/HMAC/التوقيع (`mac_verifier_ct`).

use ex_ast_core::ast::symbol_resolver::parsed_shadows_value_or_type;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, has_reachable_short_circuit_on_tainted_bindings_with_source,
    walk_expanded_items,
};
use ex_ast_core::shared::{attrs_have_test_fn_attr, strip_raw_ident};
use syn::{Attribute, Block, FnArg, ImplItem, Item, Pat, Signature, TraitItem};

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
    "verify_slice",
    "verify_mac",
    "verify_bytes",
    "verify_tag",
];

fn is_mac_verifier_fn_name(name: &str) -> bool {
    MAC_VERIFIER_PREFIXES.iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
    })
}

fn collect_pat_seed_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.push(strip_raw_ident(&pi.ident));
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_seed_idents(sub, out);
            }
        }
        Pat::Reference(pr) => collect_pat_seed_idents(&pr.pat, out),
        Pat::Type(pt) => collect_pat_seed_idents(&pt.pat, out),
        Pat::Paren(pp) => collect_pat_seed_idents(&pp.pat, out),
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_seed_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_pat_seed_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for field in &ps.fields {
                collect_pat_seed_idents(&field.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_pat_seed_idents(elem, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_seed_idents(case, out);
            }
        }
        _ => {}
    }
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
            FnArg::Typed(pat_ty) => collect_pat_seed_idents(&pat_ty.pat, &mut seeds),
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
