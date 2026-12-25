//! فحوصات أمنية إضافية مبنية على AST لتغطية القواعد المنقولة من Python regex
//! (`app_state_and_order_by`, `primitive_policy_enums`, `ttl_store_hygiene`,
//! `prod_panics`, `stack_buf_zeroize`) دون استخدام `syn::visit::Visit`.

use std::collections::HashSet;

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Stmt, Type};

use crate::ast::{ParsedSource, attrs_is_false_in_prod, attrs_is_test_only};
use crate::security_audit::SecurityAuditFinding;

fn line_of(span: proc_macro2::Span) -> usize {
    span.start().line.max(1)
}

fn type_root_ident_str(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(r) => type_root_ident_str(&r.elem),
        Type::Group(g) => type_root_ident_str(&g.elem),
        Type::Paren(p) => type_root_ident_str(&p.elem),
        _ => None,
    }
}

fn has_derive_ident(attrs: &[syn::Attribute], target: &str) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.segments.last().is_some_and(|s| s.ident == target) {
                found = true;
            }
            Ok(())
        });
        if found {
            return true;
        }
    }
    false
}

fn has_test_fn_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

fn walk_items_prod(items: &[Item], f: &mut impl FnMut(&Item)) {
    for item in items {
        let attrs: &[syn::Attribute] = match item {
            Item::Const(x) => &x.attrs,
            Item::Enum(x) => &x.attrs,
            Item::ExternCrate(x) => &x.attrs,
            Item::Fn(x) => &x.attrs,
            Item::ForeignMod(x) => &x.attrs,
            Item::Impl(x) => &x.attrs,
            Item::Macro(x) => &x.attrs,
            Item::Mod(x) => &x.attrs,
            Item::Static(x) => &x.attrs,
            Item::Struct(x) => &x.attrs,
            Item::Trait(x) => &x.attrs,
            Item::TraitAlias(x) => &x.attrs,
            Item::Type(x) => &x.attrs,
            Item::Union(x) => &x.attrs,
            Item::Use(x) => &x.attrs,
            _ => &[],
        };
        if attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || has_test_fn_attr(attrs) {
            continue;
        }
        f(item);
        if let Item::Mod(m) = item
            && let Some((_, sub)) = &m.content
        {
            walk_items_prod(sub, f);
        }
    }
}

enum WalkNode<'a> {
    Expr(&'a Expr),
    Macro(&'a syn::Macro),
}

fn walk_block_nodes(block: &Block, f: &mut impl FnMut(WalkNode<'_>)) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if attrs_is_false_in_prod(&l.attrs) || attrs_is_test_only(&l.attrs) {
                    continue;
                }
                if let Some(init) = &l.init {
                    walk_expr(&init.expr, f);
                    if let Some((_, div)) = &init.diverge {
                        walk_expr(div, f);
                    }
                }
            }
            Stmt::Expr(e, _) => walk_expr(e, f),
            Stmt::Item(it) => {
                if let Item::Fn(inner) = it
                    && !attrs_is_false_in_prod(&inner.attrs)
                    && !attrs_is_test_only(&inner.attrs)
                    && !has_test_fn_attr(&inner.attrs)
                {
                    walk_block_nodes(&inner.block, f);
                }
            }
            Stmt::Macro(sm) => f(WalkNode::Macro(&sm.mac)),
        }
    }
}

fn walk_expr(expr: &Expr, f: &mut impl FnMut(WalkNode<'_>)) {
    if let Expr::Macro(em) = expr {
        f(WalkNode::Macro(&em.mac));
        return;
    }
    f(WalkNode::Expr(expr));
    match expr {
        Expr::Array(e) => e.elems.iter().for_each(|x| walk_expr(x, f)),
        Expr::Assign(e) => {
            walk_expr(&e.left, f);
            walk_expr(&e.right, f);
        }
        Expr::Async(e) => walk_block_nodes(&e.block, f),
        Expr::Await(e) => walk_expr(&e.base, f),
        Expr::Binary(e) => {
            walk_expr(&e.left, f);
            walk_expr(&e.right, f);
        }
        Expr::Block(e) => walk_block_nodes(&e.block, f),
        Expr::Break(e) => {
            if let Some(x) = &e.expr {
                walk_expr(x, f);
            }
        }
        Expr::Call(e) => {
            walk_expr(&e.func, f);
            e.args.iter().for_each(|x| walk_expr(x, f));
        }
        Expr::Cast(e) => walk_expr(&e.expr, f),
        Expr::Closure(e) => walk_expr(&e.body, f),
        Expr::Const(e) => walk_block_nodes(&e.block, f),
        Expr::Field(e) => walk_expr(&e.base, f),
        Expr::ForLoop(e) => {
            walk_expr(&e.expr, f);
            walk_block_nodes(&e.body, f);
        }
        Expr::Group(e) => walk_expr(&e.expr, f),
        Expr::If(e) => {
            walk_expr(&e.cond, f);
            walk_block_nodes(&e.then_branch, f);
            if let Some((_, eb)) = &e.else_branch {
                walk_expr(eb, f);
            }
        }
        Expr::Index(e) => {
            walk_expr(&e.expr, f);
            walk_expr(&e.index, f);
        }
        Expr::Let(e) => walk_expr(&e.expr, f),
        Expr::Loop(e) => walk_block_nodes(&e.body, f),
        Expr::Match(e) => {
            walk_expr(&e.expr, f);
            for arm in &e.arms {
                if let Some((_, g)) = &arm.guard {
                    walk_expr(g, f);
                }
                walk_expr(&arm.body, f);
            }
        }
        Expr::MethodCall(e) => {
            walk_expr(&e.receiver, f);
            e.args.iter().for_each(|x| walk_expr(x, f));
        }
        Expr::Paren(e) => walk_expr(&e.expr, f),
        Expr::Range(e) => {
            if let Some(x) = &e.start {
                walk_expr(x, f);
            }
            if let Some(x) = &e.end {
                walk_expr(x, f);
            }
        }
        Expr::Reference(e) => walk_expr(&e.expr, f),
        Expr::Repeat(e) => {
            walk_expr(&e.expr, f);
            walk_expr(&e.len, f);
        }
        Expr::Return(e) => {
            if let Some(x) = &e.expr {
                walk_expr(x, f);
            }
        }
        Expr::Struct(e) => {
            for fld in &e.fields {
                walk_expr(&fld.expr, f);
            }
            if let Some(r) = &e.rest {
                walk_expr(r, f);
            }
        }
        Expr::Try(e) => walk_expr(&e.expr, f),
        Expr::TryBlock(e) => walk_block_nodes(&e.block, f),
        Expr::Tuple(e) => e.elems.iter().for_each(|x| walk_expr(x, f)),
        Expr::Unary(e) => walk_expr(&e.expr, f),
        Expr::Unsafe(e) => walk_block_nodes(&e.block, f),
        Expr::While(e) => {
            walk_expr(&e.cond, f);
            walk_block_nodes(&e.body, f);
        }
        Expr::Yield(e) => {
            if let Some(x) = &e.expr {
                walk_expr(x, f);
            }
        }
        _ => {}
    }
}

fn walk_prod_fn_blocks(items: &[Item], f: &mut impl FnMut(&Block)) {
    walk_items_prod(items, &mut |item| match item {
        Item::Fn(func) => f(&func.block),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !attrs_is_test_only(&m.attrs)
                {
                    f(&m.block);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let syn::TraitItem::Fn(m) = ti
                    && !attrs_is_false_in_prod(&m.attrs)
                    && !attrs_is_test_only(&m.attrs)
                    && let Some(b) = &m.default
                {
                    f(b);
                }
            }
        }
        _ => {}
    });
}

/// 1) فحص `AppState` (حقول عامة + حقول سرّية عارية) وحقن `ORDER BY` عبر `format!`.
#[must_use]
pub fn audit_app_state_and_order_by(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();

    walk_items_prod(&parsed.file().items, &mut |item| {
        if let Item::Struct(node) = item {
            let name = node.ident.to_string();
            if name == "AppState" || name.ends_with("AppState") {
                let mut has_pub_field = false;
                if let syn::Fields::Named(named) = &node.fields {
                    for f in &named.named {
                        if matches!(f.vis, syn::Visibility::Public(_)) {
                            has_pub_field = true;
                        }
                        if let Some(ident) = &f.ident {
                            let fname = ident.to_string();
                            let is_secret_name = [
                                "secret",
                                "hmac",
                                "signing",
                                "private_key",
                                "api_key",
                                "pepper",
                                "password",
                            ]
                            .iter()
                            .any(|kw| fname.contains(kw));
                            if is_secret_name {
                                let ty_str = f.ty.to_token_stream().to_string();
                                let is_raw = matches!(
                                    ty_str.as_str(),
                                    "String" | "Vec < u8 >" | "& 'static str" | "& 'static [u8]"
                                ) || ty_str.starts_with("[u8 ;");
                                if is_raw {
                                    findings.push(SecurityAuditFinding {
                                        line: line_of(f.span()),
                                        kind: "app_state_raw_secret_field",
                                        item_name: format!("{name}::{fname}"),
                                        detail: format!(
                                            "`{name}::{fname}` stores secret material in raw `{ty_str}`"
                                        ),
                                        audit: "app_state_and_order_by",
                                    });
                                }
                            }
                        }
                    }
                }
                if has_pub_field {
                    findings.push(SecurityAuditFinding {
                        line: line_of(node.ident.span()),
                        kind: "app_state_pub_fields",
                        item_name: name,
                        detail: "AppState has public fields".to_owned(),
                        audit: "app_state_and_order_by",
                    });
                }
            }
        }
    });

    walk_prod_fn_blocks(&parsed.file().items, &mut |block| {
        walk_block_nodes(block, &mut |node| {
            if let WalkNode::Macro(mac) = node
                && mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "format")
            {
                let tokens = mac.tokens.to_string();
                let upper = tokens.to_ascii_uppercase();
                if upper.contains("ORDER BY") && tokens.contains('{') {
                    findings.push(SecurityAuditFinding {
                        line: line_of(mac.path.span()),
                        kind: "order_by_format_interpolation",
                        item_name: "format!".to_owned(),
                        detail: "dynamic `ORDER BY` interpolation inside `format!`".to_owned(),
                        audit: "app_state_and_order_by",
                    });
                }
            }
        });
    });

    findings
}

/// 2) فحص تعدادات السياسة الأمنية المغلقة (`#[non_exhaustive]`, `Serialize/Deserialize`) وتفادي أسرار `Issuer`.
#[must_use]
pub fn audit_primitive_policy_enums(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    const POLICY_ENUMS: &[&str] = &[
        "VerificationPolicy",
        "TokenPolicy",
        "ReplayPolicy",
        "PasswordPolicy",
        "CookiePolicy",
        "RateLimitPolicy",
        "SessionPolicy",
    ];

    walk_items_prod(&parsed.file().items, &mut |item| match item {
        Item::Enum(node) => {
            let name = node.ident.to_string();
            if POLICY_ENUMS.contains(&name.as_str()) {
                let missing_ne = !node
                    .attrs
                    .iter()
                    .any(|a| a.path().is_ident("non_exhaustive"));
                let derives_de = has_derive_ident(&node.attrs, "Deserialize");
                match (missing_ne, derives_de) {
                    (true, true) => {
                        let detail = format!("policy enum `{name}` missing `#[non_exhaustive]`");
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "policy_enum_missing_non_exhaustive",
                            item_name: node.ident.to_string(),
                            detail,
                            audit: "primitive_policy_enums",
                        });
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "policy_enum_derives_deserialize",
                            item_name: name,
                            detail: "policy enum derives `Deserialize`".to_owned(),
                            audit: "primitive_policy_enums",
                        });
                    }
                    (true, false) => {
                        let detail = format!("policy enum `{name}` missing `#[non_exhaustive]`");
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "policy_enum_missing_non_exhaustive",
                            item_name: name,
                            detail,
                            audit: "primitive_policy_enums",
                        });
                    }
                    (false, true) => {
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "policy_enum_derives_deserialize",
                            item_name: name,
                            detail: "policy enum derives `Deserialize`".to_owned(),
                            audit: "primitive_policy_enums",
                        });
                    }
                    (false, false) => {}
                }
            }
        }
        Item::Struct(node) => {
            let name = node.ident.to_string();
            if name.ends_with("Issuer") {
                let derives_debug = has_derive_ident(&node.attrs, "Debug");
                let derives_clone = has_derive_ident(&node.attrs, "Clone");
                match (derives_debug, derives_clone) {
                    (true, true) => {
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "issuer_derives_debug",
                            item_name: node.ident.to_string(),
                            detail: "Issuer struct derives `Debug`".to_owned(),
                            audit: "primitive_policy_enums",
                        });
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "issuer_derives_clone",
                            item_name: name,
                            detail: "Issuer struct derives `Clone`".to_owned(),
                            audit: "primitive_policy_enums",
                        });
                    }
                    (true, false) => {
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "issuer_derives_debug",
                            item_name: name,
                            detail: "Issuer struct derives `Debug`".to_owned(),
                            audit: "primitive_policy_enums",
                        });
                    }
                    (false, true) => {
                        findings.push(SecurityAuditFinding {
                            line: line_of(node.ident.span()),
                            kind: "issuer_derives_clone",
                            item_name: name,
                            detail: "Issuer struct derives `Clone`".to_owned(),
                            audit: "primitive_policy_enums",
                        });
                    }
                    (false, false) => {}
                }
            }
        }
        _ => {}
    });

    findings
}

/// 3) فحص نظافة مستهلكي `KeyedTtlStore` (`ttl_store_hygiene`).
#[must_use]
pub fn audit_ttl_store_hygiene(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut manual_drop_types: HashSet<String> = HashSet::new();
    let mut is_consumer = false;

    walk_items_prod(&parsed.file().items, &mut |item| match item {
        Item::Impl(imp) => {
            if let Some((_, tp, _)) = &imp.trait_
                && tp.segments.last().is_some_and(|s| s.ident == "Drop")
                && let Some(tname) = type_root_ident_str(&imp.self_ty)
            {
                manual_drop_types.insert(tname);
            }
        }
        Item::Use(u) => {
            let s = u.to_token_stream().to_string();
            if s.contains("KeyedTtlStore")
                || s.contains("KeyBlinder")
                || s.contains("ttl_store :: keyed")
            {
                is_consumer = true;
            }
        }
        Item::Struct(st) => {
            let s = st.to_token_stream().to_string();
            if s.contains("KeyedTtlStore") || s.contains("KeyBlinder") {
                is_consumer = true;
            }
        }
        _ => {}
    });

    if !is_consumer {
        return Vec::new();
    }

    let mut findings = Vec::new();
    walk_items_prod(&parsed.file().items, &mut |item| {
        if let Item::Struct(node) = item {
            let name = node.ident.to_string();
            let has_zeroize_on_drop =
                has_derive_ident(&node.attrs, "ZeroizeOnDrop") || manual_drop_types.contains(&name);
            if let syn::Fields::Named(named) = &node.fields {
                for f in &named.named {
                    let Some(ident) = &f.ident else {
                        continue;
                    };
                    let fname = ident.to_string();
                    let ty_str = f.ty.to_token_stream().to_string();
                    if ty_str.contains("KeyBlinder") && !has_zeroize_on_drop {
                        findings.push(SecurityAuditFinding {
                            line: line_of(f.span()),
                            kind: "ttl_key_blinder_missing_zeroize_on_drop",
                            item_name: format!("{name}::{fname}"),
                            detail: format!(
                                "struct `{name}` holds `KeyBlinder` without `ZeroizeOnDrop`/`Drop`"
                            ),
                            audit: "ttl_store_hygiene",
                        });
                    }
                    if matches!(f.vis, syn::Visibility::Public(_))
                        && (ty_str.contains("KeyedTtlStore") || ty_str.contains("KeyBlinder"))
                    {
                        findings.push(SecurityAuditFinding {
                            line: line_of(f.span()),
                            kind: "ttl_store_pub_field",
                            item_name: format!("{name}::{fname}"),
                            detail: format!("`{name}::{fname}` exposes TTL store field publicly"),
                            audit: "ttl_store_hygiene",
                        });
                    }
                }
            }
        }
    });

    findings
}

/// 4) فحص `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!` في الشيفرة الإنتاجية (`prod_panics`).
#[must_use]
pub fn audit_prod_panics(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    walk_prod_fn_blocks(&parsed.file().items, &mut |block| {
        walk_block_nodes(block, &mut |node| match node {
            WalkNode::Expr(Expr::MethodCall(mc)) => {
                let m = mc.method.to_string();
                if matches!(m.as_str(), "unwrap" | "expect") {
                    findings.push(SecurityAuditFinding {
                        line: line_of(mc.method.span()),
                        kind: if m == "unwrap" {
                            "prod_unwrap"
                        } else {
                            "prod_expect"
                        },
                        item_name: m,
                        detail: "production panic-prone method call".to_owned(),
                        audit: "prod_panics",
                    });
                }
            }
            WalkNode::Macro(mac) => {
                if let Some(last) = mac.path.segments.last() {
                    let name = last.ident.to_string();
                    if matches!(
                        name.as_str(),
                        "panic" | "todo" | "unimplemented" | "unreachable" | "assert_eq"
                    ) {
                        findings.push(SecurityAuditFinding {
                            line: line_of(last.ident.span()),
                            kind: "prod_panic_macro",
                            item_name: format!("{name}!"),
                            detail: format!("production `{name}!` macro call"),
                            audit: "prod_panics",
                        });
                    }
                }
            }
            _ => {}
        });
    });
    findings
}

/// 5) فحص تصفير المخازن المؤقتة على المكدس (`stack_buf_zeroize`).
#[must_use]
pub fn audit_stack_buf_zeroize(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    walk_prod_fn_blocks(&parsed.file().items, &mut |block| {
        walk_block_nodes(block, &mut |node| {
            if let WalkNode::Expr(Expr::MethodCall(mc)) = node
                && mc.method == "fill"
                && mc.args.len() == 1
                && let Expr::Lit(lit) = &mc.args[0]
                && let syn::Lit::Int(li) = &lit.lit
                && li.base10_digits() == "0"
            {
                let recv = mc.receiver.to_token_stream().to_string();
                if [
                    "secret", "key", "token", "digest", "nonce", "mac", "buf", "hash",
                ]
                .iter()
                .any(|kw| recv.contains(kw))
                {
                    findings.push(SecurityAuditFinding {
                        line: line_of(mc.method.span()),
                        kind: "non_volatile_fill_zero",
                        item_name: recv,
                        detail: "secret buffer cleared with `.fill(0)` instead of `Zeroizing` / volatile zeroize".to_owned(),
                        audit: "stack_buf_zeroize",
                    });
                }
            }
        });
    });
    findings
}
