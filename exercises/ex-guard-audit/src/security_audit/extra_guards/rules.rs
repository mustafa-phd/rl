//! وحدة فرعية مستخرجة من `extra_guards.rs` للحفاظ على حدّ 600 سطر.

use super::policy_ttl::{
    audit_policy_bool_and_issuer_expect, audit_ttl_consumer_hygiene,
    scan_empty_zeroize_on_drop_without_drop,
};
use super::raw_secret::RawSecretTypeIndex;
use super::*;
use ex_guard_kit::ast::{ItemWalkOptions, walk_expanded_items};

/// 1) فحص `AppState` (حقول عامة + حقول سرّية عارية) وحقن `ORDER BY` عبر `format!`.
#[must_use]
pub fn audit_app_state_and_order_by(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let type_index = RawSecretTypeIndex::from_parsed(parsed);

    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Struct(node) = item {
            let name = node.ident.to_string();
            if name == "AppState" || name.ends_with("AppState") {
                let mut has_pub_field = false;
                for f in &node.fields {
                    if !matches!(f.vis, syn::Visibility::Inherited) {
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
                        if is_secret_name && type_index.type_contains_raw_secret(&f.ty, ctx.aliases)
                        {
                            let ty_str = f.ty.to_token_stream().to_string();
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

    walk_prod_nodes(&parsed.file().items, &mut |node| {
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

    ex_guard_kit::ast::walk_expanded_items(
        parsed,
        ex_guard_kit::ast::ItemWalkOptions::default(),
        &mut |item, ctx| {
            let aliases = ctx.aliases;
            match item {
                Item::Enum(node) => {
                    let name = node.ident.to_string();
                    if POLICY_ENUMS.contains(&name.as_str()) {
                        let missing_ne = !node
                            .attrs
                            .iter()
                            .any(|a| a.path().is_ident("non_exhaustive"));
                        let derives_de = ex_guard_kit::ast::attrs_may_have_derive_with_aliases(
                            &node.attrs,
                            "Deserialize",
                            aliases,
                        );
                        match (missing_ne, derives_de) {
                            (true, true) => {
                                let detail =
                                    format!("policy enum `{name}` missing `#[non_exhaustive]`");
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
                                let detail =
                                    format!("policy enum `{name}` missing `#[non_exhaustive]`");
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
                        let derives_debug = ex_guard_kit::ast::attrs_may_have_derive_with_aliases(
                            &node.attrs,
                            "Debug",
                            aliases,
                        );
                        let derives_clone = ex_guard_kit::ast::attrs_may_have_derive_with_aliases(
                            &node.attrs,
                            "Clone",
                            aliases,
                        );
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
            }
        },
    );

    audit_policy_bool_and_issuer_expect(parsed, &mut findings);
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
        let mut findings = Vec::new();
        super::ttl_try_new::scan_ttl_try_new_in_items(&parsed.file().items, &mut findings);
        scan_empty_zeroize_on_drop_without_drop(parsed, &manual_drop_types, false, &mut findings);
        return findings;
    }

    let mut findings = Vec::new();
    walk_items_prod(&parsed.file().items, &mut |item| {
        if let Item::Struct(node) = item {
            let name = node.ident.to_string();
            let has_zeroize_on_drop =
                has_derive_ident(&node.attrs, "ZeroizeOnDrop") || manual_drop_types.contains(&name);
            let fields_iter: Vec<(String, &syn::Field)> = match &node.fields {
                syn::Fields::Named(named) => named
                    .named
                    .iter()
                    .filter_map(|f| f.ident.as_ref().map(|id| (id.to_string(), f)))
                    .collect(),
                syn::Fields::Unnamed(unnamed) => unnamed
                    .unnamed
                    .iter()
                    .enumerate()
                    .map(|(idx, f)| (idx.to_string(), f))
                    .collect(),
                syn::Fields::Unit => Vec::new(),
            };
            for (fname, f) in fields_iter {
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
    });

    audit_ttl_consumer_hygiene(parsed, &manual_drop_types, &mut findings);
    findings
}

fn ufcs_panic_call(ec: &syn::ExprCall) -> Option<(usize, &'static str, String)> {
    let Expr::Path(ep) = ec.func.as_ref() else {
        return None;
    };
    let last = ep.path.segments.last()?;
    let m = last.ident.to_string();
    if m == "panic_any" {
        return Some((line_of(last.ident.span()), "prod_panic_call", m));
    }
    let kind = match m.as_str() {
        "unwrap" | "unwrap_err" | "unwrap_unchecked" => "prod_unwrap",
        "expect" | "expect_err" => "prod_expect",
        _ => return None,
    };
    let is_option_or_result = ep.qself.is_some()
        || ep
            .path
            .segments
            .iter()
            .rev()
            .skip(1)
            .any(|seg| seg.ident == "Option" || seg.ident == "Result");
    if !is_option_or_result {
        return None;
    }
    Some((line_of(last.ident.span()), kind, m))
}

/// 4) فحص `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!` في الشيفرة الإنتاجية (`prod_panics`).
#[must_use]
pub fn audit_prod_panics(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    walk_prod_nodes(&parsed.file().items, &mut |node| match node {
        WalkNode::Expr(Expr::MethodCall(mc)) => {
            let m = mc.method.to_string();
            let kind = match m.as_str() {
                "unwrap" | "unwrap_err" | "unwrap_unchecked" => Some("prod_unwrap"),
                "expect" | "expect_err" => Some("prod_expect"),
                _ => None,
            };
            if let Some(kind) = kind {
                findings.push(SecurityAuditFinding {
                    line: line_of(mc.method.span()),
                    kind,
                    item_name: m,
                    detail: "production panic-prone method call".to_owned(),
                    audit: "prod_panics",
                });
            }
        }
        WalkNode::Expr(Expr::Call(ec)) => {
            if let Some((line, kind, item_name)) = ufcs_panic_call(ec) {
                findings.push(SecurityAuditFinding {
                    line,
                    kind,
                    item_name,
                    detail: "production panic-prone UFCS call".to_owned(),
                    audit: "prod_panics",
                });
            }
        }
        WalkNode::Macro(mac) => {
            if let Some(last) = mac.path.segments.last() {
                let name = last.ident.to_string();
                if matches!(
                    name.as_str(),
                    "panic"
                        | "todo"
                        | "unimplemented"
                        | "unreachable"
                        | "assert"
                        | "assert_eq"
                        | "assert_ne"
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
    findings
}
