//! مدقّق دوال الزمن الثابت (`ct_eq*`, `ct_select*`, `ct_swap*`) وترويسات الهوية الخام في `FromRequestParts`.

use std::collections::{HashMap, HashSet};

use syn::{Attribute, BinOp, Block, Expr, ImplItem, Item, Path, Stmt, UseTree};

use super::{
    SecurityAuditFinding, impl_is_from_request_parts, last_type_ident, visit_impls_in_items,
};
use crate::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use crate::ast::{ParsedSource, alias_resolves_to};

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
struct CtImports {
    hint_mod: bool,
    black_box: bool,
    subtle_ct_eq: bool,
    subtle_select: bool,
}

fn collect_ct_imports(items: &[Item], out: &mut CtImports) {
    for item in items {
        match item {
            Item::Use(u) => walk_ct_use(&u.tree, &mut Vec::new(), out),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_ct_imports(inner, out);
                }
            }
            Item::Fn(f) => collect_ct_imports_in_block(&f.block, out),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        collect_ct_imports_in_block(&m.block, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_ct_imports_in_block(block: &Block, out: &mut CtImports) {
    for stmt in &block.stmts {
        if let Stmt::Item(item) = stmt {
            collect_ct_imports(std::slice::from_ref(item), out);
        }
    }
}

fn walk_ct_use(tree: &UseTree, prefix: &mut Vec<String>, out: &mut CtImports) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            walk_ct_use(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_ct_use(item, prefix, out);
            }
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            classify_ct_import(prefix, &name, out);
        }
        UseTree::Rename(r) => {
            if r.rename != "_" {
                let name = r.ident.to_string();
                classify_ct_import(prefix, &name, out);
            }
        }
        UseTree::Glob(_) => {
            if is_std_or_core_hint(prefix) {
                out.black_box = true;
            }
            if prefix.first().map(String::as_str) == Some("subtle") {
                out.subtle_ct_eq = true;
                out.subtle_select = true;
            }
        }
    }
}

fn is_std_or_core_hint(prefix: &[String]) -> bool {
    prefix.len() == 2 && matches!(prefix[0].as_str(), "std" | "core") && prefix[1] == "hint"
}

fn classify_ct_import(prefix: &[String], leaf: &str, out: &mut CtImports) {
    if prefix.len() == 1 && matches!(prefix[0].as_str(), "std" | "core") && leaf == "hint" {
        out.hint_mod = true;
    } else if is_std_or_core_hint(prefix) {
        if leaf == "self" {
            out.hint_mod = true;
        } else if leaf == "black_box" {
            out.black_box = true;
        }
    } else if prefix.first().map(String::as_str) == Some("subtle") {
        if leaf == "ConstantTimeEq" {
            out.subtle_ct_eq = true;
        } else if leaf == "ConditionallySelectable" {
            out.subtle_select = true;
        }
    }
}

struct FnEntry<'a> {
    name: String,
    line: usize,
    is_test: bool,
    block: &'a Block,
}

fn collect_all_fns<'a>(items: &'a [Item], out: &mut Vec<FnEntry<'a>>) {
    for item in items {
        match item {
            Item::Fn(f) => {
                out.push(FnEntry {
                    name: f.sig.ident.to_string(),
                    line: f.sig.ident.span().start().line,
                    is_test: attrs_have_test(&f.attrs),
                    block: &f.block,
                });
                collect_nested_fns_in_block(&f.block, out);
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        out.push(FnEntry {
                            name: m.sig.ident.to_string(),
                            line: m.sig.ident.span().start().line,
                            is_test: attrs_have_test(&m.attrs),
                            block: &m.block,
                        });
                        collect_nested_fns_in_block(&m.block, out);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        out.push(FnEntry {
                            name: m.sig.ident.to_string(),
                            line: m.sig.ident.span().start().line,
                            is_test: attrs_have_test(&m.attrs),
                            block: blk,
                        });
                        collect_nested_fns_in_block(blk, out);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_all_fns(inner, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_nested_fns_in_block<'a>(block: &'a Block, out: &mut Vec<FnEntry<'a>>) {
    for stmt in &block.stmts {
        if let Stmt::Item(item) = stmt {
            collect_all_fns(std::slice::from_ref(item), out);
        }
    }
}

fn attrs_have_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

#[derive(Default)]
struct CtBodySignals {
    is_stub: bool,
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

fn scan_ct_block(block: &Block, aliases: &HashMap<String, Vec<String>>, sig: &mut CtBodySignals) {
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        // Do NOT descend into nested `fn` bodies so a compliant nested fn cannot hide an unhardened outer helper.
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::Macro(m) => {
            check_ct_macro(&m.path, sig);
            WalkAction::Continue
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
    });
}

fn check_ct_macro(path: &Path, sig: &mut CtBodySignals) {
    if let Some(last) = path.segments.last()
        && matches!(last.ident.to_string().as_str(), "todo" | "unimplemented")
    {
        sig.is_stub = true;
    }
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
    } else if segs.len() == 2 && segs[0] == "hint" && segs[1] == "black_box" {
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

/// يدقّق دوال الزمن الثابت (`ct_eq*`, `constant_time_eq`, `ct_select*`, `ct_swap*`, `ct_lookup*`).
#[must_use]
pub fn audit_constant_time_helpers(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut imports = CtImports::default();
    collect_ct_imports(&parsed.file().items, &mut imports);
    let mut fns = Vec::new();
    collect_all_fns(&parsed.file().items, &mut fns);

    let mut ct_eq_count = 0usize;
    let mut constant_time_eq_count = 0usize;
    for f in &fns {
        if !f.is_test {
            if f.name == "ct_eq" {
                ct_eq_count += 1;
            } else if f.name == "constant_time_eq" {
                constant_time_eq_count += 1;
            }
        }
    }

    let aliases = parsed.use_aliases();
    let mut findings = Vec::new();
    for f in fns {
        if f.is_test {
            continue;
        }
        let is_ct_eq = is_ct_equality_helper_name(&f.name);
        let is_ct_select = is_ct_select_swap_helper_name(&f.name);
        if !is_ct_eq && !is_ct_select {
            continue;
        }

        let mut sig = CtBodySignals::default();
        scan_ct_block(f.block, aliases, &mut sig);
        if sig.is_stub {
            continue;
        }

        let uses_black_box = sig.has_std_hint_black_box
            || (imports.hint_mod && sig.has_hint_black_box)
            || (imports.black_box && sig.has_bare_black_box);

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
                    (target != f.name && count >= 1) || (target == f.name && count >= 2)
                });
            if !(uses_black_box || uses_subtle || delegates) {
                let detail = format!(
                    "security-drift lint: constant-time helper `fn {}` must use `std::hint::black_box` (Lesson 9.2 pattern) or `subtle::ConstantTimeEq`",
                    f.name
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "ct_eq_unhardened",
                    line: f.line,
                    item_name: f.name,
                    detail,
                });
            }
        } else {
            let uses_subtle_select = sig.has_subtle_select_path
                || (imports.subtle_select && sig.has_conditional_select_call);
            if !(uses_black_box || uses_subtle_select) {
                let detail = format!(
                    "security-drift lint: constant-time helper `fn {}` must use `std::hint::black_box` (Lesson 9.2 pattern) or `subtle::ConditionallySelectable`",
                    f.name
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "ct_select_unhardened",
                    line: f.line,
                    item_name: f.name,
                    detail,
                });
            }
        }
    }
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
    visit_impls_in_items(&parsed.file().items, &mut |imp| {
        if !impl_is_from_request_parts(imp) {
            return;
        }
        let Some(extractor_name) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let mut found_headers: HashSet<&'static str> = HashSet::new();
        let mut has_auth_call = false;
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii {
                scan_from_request_parts_block(&m.block, &mut found_headers, &mut has_auth_call);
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
            let lower = ls.value().to_ascii_lowercase();
            for &hdr in RAW_IDENTITY_HEADERS {
                if lower.contains(hdr) {
                    found_headers.insert(hdr);
                }
            }
            WalkAction::Continue
        }
        AstEvent::TokenTrees(trees) => {
            for tt in trees {
                if let proc_macro2::TokenTree::Literal(lit) = tt {
                    let lower = lit.to_string().to_ascii_lowercase();
                    for &hdr in RAW_IDENTITY_HEADERS {
                        if lower.contains(hdr) {
                            found_headers.insert(hdr);
                        }
                    }
                }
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
            if segs.len() >= 2
                && ((segs[segs.len() - 2] == "Actor"
                    && matches!(
                        segs[segs.len() - 1].as_str(),
                        "authenticate" | "authenticate_at"
                    ))
                    || segs.iter().any(|s| s == "AuthIssuer"))
            {
                *has_auth_call = true;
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
