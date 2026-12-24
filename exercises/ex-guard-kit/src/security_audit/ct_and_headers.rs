//! مدقّق دوال الزمن الثابت (`ct_eq*`, `ct_select*`, `ct_swap*`) وترويسات الهوية الخام في `FromRequestParts`.

use std::collections::{HashMap, HashSet};

use syn::{Attribute, BinOp, Block, Expr, ImplItem, Item, Lit, Path, Stmt, UseTree};

use super::{
    SecurityAuditFinding, impl_is_from_request_parts, last_type_ident, visit_impls_in_items,
};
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
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    scan_ct_expr(&init.expr, aliases, sig);
                    if let Some((_, div)) = &init.diverge {
                        scan_ct_expr(div, aliases, sig);
                    }
                }
            }
            Stmt::Expr(expr, _) => scan_ct_expr(expr, aliases, sig),
            Stmt::Macro(m) => check_ct_macro(&m.mac.path, sig),
            // Do NOT descend into nested `fn` bodies so a compliant nested fn cannot hide an unhardened outer helper.
            Stmt::Item(_) => {}
        }
    }
}

fn check_ct_macro(path: &Path, sig: &mut CtBodySignals) {
    if let Some(last) = path.segments.last()
        && matches!(last.ident.to_string().as_str(), "todo" | "unimplemented")
    {
        sig.is_stub = true;
    }
}

fn scan_ct_expr(expr: &Expr, aliases: &HashMap<String, Vec<String>>, sig: &mut CtBodySignals) {
    match expr {
        Expr::Macro(m) => check_ct_macro(&m.mac.path, sig),
        Expr::Binary(b) => {
            if matches!(b.op, BinOp::BitXor(_) | BinOp::BitXorAssign(_)) {
                sig.has_xor = true;
            }
            scan_ct_expr(&b.left, aliases, sig);
            scan_ct_expr(&b.right, aliases, sig);
        }
        Expr::Call(c) => {
            if let Expr::Path(ep) = c.func.as_ref() {
                classify_ct_call_path(&ep.path, aliases, sig);
            }
            scan_ct_expr(&c.func, aliases, sig);
            for arg in &c.args {
                scan_ct_expr(arg, aliases, sig);
            }
        }
        Expr::MethodCall(mc) => {
            let mname = mc.method.to_string();
            if mname == "ct_eq" {
                sig.has_method_ct_eq = true;
            } else if mname == "conditional_select" || mname == "conditional_swap" {
                sig.has_conditional_select_call = true;
            }
            scan_ct_expr(&mc.receiver, aliases, sig);
            for arg in &mc.args {
                scan_ct_expr(arg, aliases, sig);
            }
        }
        Expr::Path(ep) => {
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
        }
        Expr::Block(b) => scan_ct_block(&b.block, aliases, sig),
        Expr::Unsafe(u) => scan_ct_block(&u.block, aliases, sig),
        Expr::If(i) => {
            scan_ct_expr(&i.cond, aliases, sig);
            scan_ct_block(&i.then_branch, aliases, sig);
            if let Some((_, eb)) = &i.else_branch {
                scan_ct_expr(eb, aliases, sig);
            }
        }
        Expr::Match(m) => {
            scan_ct_expr(&m.expr, aliases, sig);
            for arm in &m.arms {
                if let Some((_, g)) = &arm.guard {
                    scan_ct_expr(g, aliases, sig);
                }
                scan_ct_expr(&arm.body, aliases, sig);
            }
        }
        Expr::Loop(l) => scan_ct_block(&l.body, aliases, sig),
        Expr::While(w) => {
            scan_ct_expr(&w.cond, aliases, sig);
            scan_ct_block(&w.body, aliases, sig);
        }
        Expr::ForLoop(f) => {
            scan_ct_expr(&f.expr, aliases, sig);
            scan_ct_block(&f.body, aliases, sig);
        }
        Expr::Closure(cl) => scan_ct_expr(&cl.body, aliases, sig),
        Expr::Unary(u) => scan_ct_expr(&u.expr, aliases, sig),
        Expr::Reference(r) => scan_ct_expr(&r.expr, aliases, sig),
        Expr::Paren(p) => scan_ct_expr(&p.expr, aliases, sig),
        Expr::Group(g) => scan_ct_expr(&g.expr, aliases, sig),
        Expr::Cast(c) => scan_ct_expr(&c.expr, aliases, sig),
        Expr::Try(t) => scan_ct_expr(&t.expr, aliases, sig),
        Expr::Await(a) => scan_ct_expr(&a.base, aliases, sig),
        Expr::Field(f) => scan_ct_expr(&f.base, aliases, sig),
        Expr::Index(ix) => {
            scan_ct_expr(&ix.expr, aliases, sig);
            scan_ct_expr(&ix.index, aliases, sig);
        }
        Expr::Assign(a) => {
            scan_ct_expr(&a.left, aliases, sig);
            scan_ct_expr(&a.right, aliases, sig);
        }
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                scan_ct_expr(e, aliases, sig);
            }
        }
        Expr::Break(b) => {
            if let Some(e) = &b.expr {
                scan_ct_expr(e, aliases, sig);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elems {
                scan_ct_expr(e, aliases, sig);
            }
        }
        Expr::Array(a) => {
            for e in &a.elems {
                scan_ct_expr(e, aliases, sig);
            }
        }
        Expr::Repeat(r) => {
            scan_ct_expr(&r.expr, aliases, sig);
            scan_ct_expr(&r.len, aliases, sig);
        }
        Expr::Struct(s) => {
            for f in &s.fields {
                scan_ct_expr(&f.expr, aliases, sig);
            }
            if let Some(rest) = &s.rest {
                scan_ct_expr(rest, aliases, sig);
            }
        }
        Expr::Let(l) => scan_ct_expr(&l.expr, aliases, sig),
        Expr::Range(r) => {
            if let Some(s) = &r.start {
                scan_ct_expr(s, aliases, sig);
            }
            if let Some(e) = &r.end {
                scan_ct_expr(e, aliases, sig);
            }
        }
        Expr::Async(a) => scan_ct_block(&a.block, aliases, sig),
        _ => {}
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
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    scan_frp_expr(&init.expr, found_headers, has_auth_call);
                    if let Some((_, d)) = &init.diverge {
                        scan_frp_expr(d, found_headers, has_auth_call);
                    }
                }
            }
            Stmt::Expr(e, _) => scan_frp_expr(e, found_headers, has_auth_call),
            Stmt::Macro(m) => {
                let _ = m.mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
                    scan_frp_parse_stream(input, found_headers);
                    Ok(())
                });
            }
            Stmt::Item(_) => {}
        }
    }
}

fn scan_frp_parse_stream(
    input: syn::parse::ParseStream<'_>,
    found_headers: &mut HashSet<&'static str>,
) {
    while !input.is_empty() {
        let Ok(tt) = input.parse::<proc_macro2::TokenTree>() else {
            break;
        };
        match tt {
            proc_macro2::TokenTree::Group(g) => {
                let _ = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        scan_frp_parse_stream(inner, found_headers);
                        Ok(())
                    },
                    g.stream(),
                );
            }
            proc_macro2::TokenTree::Literal(lit) => {
                let lower = lit.to_string().to_ascii_lowercase();
                for &hdr in RAW_IDENTITY_HEADERS {
                    if lower.contains(hdr) {
                        found_headers.insert(hdr);
                    }
                }
            }
            _ => {}
        }
    }
}

fn scan_frp_expr(expr: &Expr, found_headers: &mut HashSet<&'static str>, has_auth_call: &mut bool) {
    match expr {
        Expr::Lit(el) => {
            if let Lit::Str(ls) = &el.lit {
                let lower = ls.value().to_ascii_lowercase();
                for &hdr in RAW_IDENTITY_HEADERS {
                    if lower.contains(hdr) {
                        found_headers.insert(hdr);
                    }
                }
            }
        }
        Expr::Path(ep) => {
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
        }
        Expr::MethodCall(mc) => {
            if mc.method == "authenticate" || mc.method == "authenticate_at" {
                *has_auth_call = true;
            }
            scan_frp_expr(&mc.receiver, found_headers, has_auth_call);
            for arg in &mc.args {
                scan_frp_expr(arg, found_headers, has_auth_call);
            }
        }
        Expr::Call(c) => {
            scan_frp_expr(&c.func, found_headers, has_auth_call);
            for arg in &c.args {
                scan_frp_expr(arg, found_headers, has_auth_call);
            }
        }
        Expr::Macro(m) => {
            let _ = m.mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
                scan_frp_parse_stream(input, found_headers);
                Ok(())
            });
        }
        Expr::Block(b) => scan_from_request_parts_block(&b.block, found_headers, has_auth_call),
        Expr::Async(a) => scan_from_request_parts_block(&a.block, found_headers, has_auth_call),
        Expr::Unsafe(u) => scan_from_request_parts_block(&u.block, found_headers, has_auth_call),
        Expr::If(i) => {
            scan_frp_expr(&i.cond, found_headers, has_auth_call);
            scan_from_request_parts_block(&i.then_branch, found_headers, has_auth_call);
            if let Some((_, eb)) = &i.else_branch {
                scan_frp_expr(eb, found_headers, has_auth_call);
            }
        }
        Expr::Match(m) => {
            scan_frp_expr(&m.expr, found_headers, has_auth_call);
            for arm in &m.arms {
                if let Some((_, g)) = &arm.guard {
                    scan_frp_expr(g, found_headers, has_auth_call);
                }
                scan_frp_expr(&arm.body, found_headers, has_auth_call);
            }
        }
        Expr::Closure(cl) => scan_frp_expr(&cl.body, found_headers, has_auth_call),
        Expr::Try(t) => scan_frp_expr(&t.expr, found_headers, has_auth_call),
        Expr::Await(a) => scan_frp_expr(&a.base, found_headers, has_auth_call),
        Expr::Reference(r) => scan_frp_expr(&r.expr, found_headers, has_auth_call),
        Expr::Unary(u) => scan_frp_expr(&u.expr, found_headers, has_auth_call),
        Expr::Paren(p) => scan_frp_expr(&p.expr, found_headers, has_auth_call),
        Expr::Group(g) => scan_frp_expr(&g.expr, found_headers, has_auth_call),
        Expr::Binary(b) => {
            scan_frp_expr(&b.left, found_headers, has_auth_call);
            scan_frp_expr(&b.right, found_headers, has_auth_call);
        }
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                scan_frp_expr(e, found_headers, has_auth_call);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elems {
                scan_frp_expr(e, found_headers, has_auth_call);
            }
        }
        Expr::Struct(s) => {
            for f in &s.fields {
                scan_frp_expr(&f.expr, found_headers, has_auth_call);
            }
            if let Some(r) = &s.rest {
                scan_frp_expr(r, found_headers, has_auth_call);
            }
        }
        Expr::Field(f) => scan_frp_expr(&f.base, found_headers, has_auth_call),
        Expr::Index(ix) => {
            scan_frp_expr(&ix.expr, found_headers, has_auth_call);
            scan_frp_expr(&ix.index, found_headers, has_auth_call);
        }
        Expr::Let(l) => scan_frp_expr(&l.expr, found_headers, has_auth_call),
        _ => {}
    }
}
