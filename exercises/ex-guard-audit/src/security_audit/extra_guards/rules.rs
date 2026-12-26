//! وحدة فرعية مستخرجة من `extra_guards.rs` للحفاظ على حدّ 600 سطر.

use std::collections::HashMap;

use super::*;
use ex_guard_kit::ast::{ItemWalkOptions, alias_resolves_to, walk_expanded_items};

fn ident_is_or_aliases(ident: &str, target: &str, aliases: &HashMap<String, Vec<String>>) -> bool {
    ident == target || alias_resolves_to(ident, target, aliases)
}

enum AliasShape {
    U8,
    RawSecret,
    Ref(Box<AliasShape>),
    ByteSeq(Box<AliasShape>),
    VecArgs(Vec<AliasShape>),
    WrapperArgs(Vec<AliasShape>),
    Named(String),
    Other,
}

fn classify_type_shape(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> AliasShape {
    match ty {
        Type::Group(g) => classify_type_shape(&g.elem, aliases),
        Type::Paren(p) => classify_type_shape(&p.elem, aliases),
        Type::Reference(r) => AliasShape::Ref(Box::new(classify_type_shape(&r.elem, aliases))),
        Type::Array(arr) => AliasShape::ByteSeq(Box::new(classify_type_shape(&arr.elem, aliases))),
        Type::Slice(s) => AliasShape::ByteSeq(Box::new(classify_type_shape(&s.elem, aliases))),
        Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return AliasShape::Other;
            };
            let ident = last.ident.to_string();
            if ident_is_or_aliases(&ident, "u8", aliases) {
                return AliasShape::U8;
            }
            if ident_is_or_aliases(&ident, "String", aliases)
                || ident_is_or_aliases(&ident, "str", aliases)
            {
                return AliasShape::RawSecret;
            }
            let collect_type_args = || -> Vec<AliasShape> {
                match &last.arguments {
                    syn::PathArguments::AngleBracketed(ab) => ab
                        .args
                        .iter()
                        .filter_map(|arg| match arg {
                            syn::GenericArgument::Type(inner) => {
                                Some(classify_type_shape(inner, aliases))
                            }
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                }
            };
            if ident_is_or_aliases(&ident, "Vec", aliases) {
                return AliasShape::VecArgs(collect_type_args());
            }
            if ["Arc", "Box", "Option", "RwLock", "Mutex"]
                .iter()
                .any(|&w| ident_is_or_aliases(&ident, w, aliases))
            {
                return AliasShape::WrapperArgs(collect_type_args());
            }
            AliasShape::Named(ident)
        }
        _ => AliasShape::Other,
    }
}

fn shape_is_u8<'a>(
    shape: &AliasShape,
    type_aliases: &'a HashMap<String, AliasShape>,
    visited: &mut HashSet<&'a str>,
) -> bool {
    match shape {
        AliasShape::U8 => true,
        AliasShape::Named(name) => {
            if let Some((key, aliased)) = type_aliases.get_key_value(name)
                && visited.insert(key.as_str())
            {
                let hit = shape_is_u8(aliased, type_aliases, visited);
                visited.remove(key.as_str());
                return hit;
            }
            false
        }
        _ => false,
    }
}

fn shape_is_raw_secret<'a>(
    shape: &AliasShape,
    type_aliases: &'a HashMap<String, AliasShape>,
    visited: &mut HashSet<&'a str>,
) -> bool {
    match shape {
        AliasShape::RawSecret => true,
        AliasShape::Ref(inner) => shape_is_raw_secret(inner, type_aliases, visited),
        AliasShape::ByteSeq(inner) => shape_is_u8(inner, type_aliases, visited),
        AliasShape::VecArgs(args) => args.iter().any(|a| shape_is_u8(a, type_aliases, visited)),
        AliasShape::WrapperArgs(args) => args
            .iter()
            .any(|a| shape_is_raw_secret(a, type_aliases, visited)),
        AliasShape::Named(name) => {
            if let Some((key, aliased)) = type_aliases.get_key_value(name)
                && visited.insert(key.as_str())
            {
                let hit = shape_is_raw_secret(aliased, type_aliases, visited);
                visited.remove(key.as_str());
                return hit;
            }
            false
        }
        AliasShape::U8 | AliasShape::Other => false,
    }
}

/// 1) فحص `AppState` (حقول عامة + حقول سرّية عارية) وحقن `ORDER BY` عبر `format!`.
#[must_use]
pub fn audit_app_state_and_order_by(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut type_aliases: HashMap<String, AliasShape> = HashMap::new();

    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Type(ty_item) = item {
            type_aliases.insert(
                ty_item.ident.to_string(),
                classify_type_shape(&ty_item.ty, ctx.aliases),
            );
        }
    });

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
                        if is_secret_name {
                            let shape = classify_type_shape(&f.ty, ctx.aliases);
                            let mut visited = HashSet::new();
                            if shape_is_raw_secret(&shape, &type_aliases, &mut visited) {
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

    findings
}

/// 4) فحص `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!` في الشيفرة الإنتاجية (`prod_panics`).
#[must_use]
pub fn audit_prod_panics(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    walk_prod_nodes(&parsed.file().items, &mut |node| match node {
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
